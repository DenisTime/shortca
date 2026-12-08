// Package ca holds shortca's certificate authority: a root and an
// intermediate created on first start and persisted, so restarts never
// change the trust anchor; CSR policy; issuance; ARI renewal windows.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// CA is a loaded root and intermediate.
type CA struct {
	root     *x509.Certificate
	inter    *x509.Certificate
	interKey crypto.Signer
}

// Load opens the CA in dir, creating it on first use.
func Load(dir string, now time.Time) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	rootPath := filepath.Join(dir, "root.pem")
	if _, err := os.Stat(rootPath); errors.Is(err, os.ErrNotExist) {
		if err := create(dir, now); err != nil {
			return nil, err
		}
	}
	root, err := readCert(rootPath)
	if err != nil {
		return nil, err
	}
	inter, err := readCert(filepath.Join(dir, "intermediate.pem"))
	if err != nil {
		return nil, err
	}
	key, err := readKey(filepath.Join(dir, "intermediate.key"))
	if err != nil {
		return nil, err
	}
	if err := inter.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("intermediate is not signed by the root: %w", err)
	}
	return &CA{root: root, inter: inter, interKey: key}, nil
}

func create(dir string, now time.Time) error {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rootTpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "shortca Root CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, rootKey.Public(), rootKey)
	if err != nil {
		return err
	}
	root, _ := x509.ParseCertificate(rootDER)
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	interTpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "shortca Intermediate CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(3, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTpl, root, interKey.Public(), rootKey)
	if err != nil {
		return err
	}
	// Keys first, root.pem last: Load treats root.pem as "the CA exists".
	if err := writeKey(filepath.Join(dir, "root.key"), rootKey); err != nil {
		return err
	}
	if err := writeKey(filepath.Join(dir, "intermediate.key"), interKey); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, "intermediate.pem"), pemCert(interDER), 0o644); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "root.pem"), pemCert(rootDER), 0o644)
}

// Roots returns the trust anchor.
func (c *CA) Roots() []*x509.Certificate { return []*x509.Certificate{c.root} }

// Intermediate returns the issuing certificate.
func (c *CA) Intermediate() *x509.Certificate { return c.inter }

// Issue signs a certificate for names with the CSR's key. notAfter is
// clamped to the intermediate's validity. Returns [leaf, intermediate] DER.
func (c *CA) Issue(csr *x509.CertificateRequest, names []string, notBefore, notAfter time.Time) ([][]byte, error) {
	if notAfter.After(c.inter.NotAfter) {
		notAfter = c.inter.NotAfter
	}
	if !notAfter.After(notBefore) {
		return nil, errors.New("empty validity period")
	}
	ku := x509.KeyUsageDigitalSignature
	if _, ok := csr.PublicKey.(*rsa.PublicKey); ok {
		ku |= x509.KeyUsageKeyEncipherment // RSA key exchange in TLS 1.2
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              ku,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.inter, csr.PublicKey, c.interKey)
	if err != nil {
		return nil, err
	}
	return [][]byte{der, c.inter.Raw}, nil
}

// CheckCSR parses a CSR and enforces policy: valid self-signature, an
// acceptable key, only DNS names, and exactly the order's names (case and
// duplicates ignored; the CN, if any, must be one of them).
func CheckCSR(der []byte, orderNames []string) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("CSR does not parse: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature: %w", err)
	}
	if err := checkKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return nil, errors.New("CSR may only contain DNS names")
	}
	want := NormalizeNames(orderNames)
	got := NormalizeNames(csr.DNSNames)
	if cn := strings.ToLower(csr.Subject.CommonName); cn != "" {
		found := false
		for _, n := range want {
			if n == cn {
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("CSR common name %q is not in the order", csr.Subject.CommonName)
		}
		got = NormalizeNames(append(got, cn))
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		return nil, fmt.Errorf("CSR names %v do not match the order's %v", got, want)
	}
	return csr, nil
}

func checkKey(pub any) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return fmt.Errorf("unsupported curve %s", k.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("RSA key of %d bits is too small (minimum 2048)", k.N.BitLen())
		}
	case ed25519.PublicKey:
	default:
		return fmt.Errorf("unsupported key type %T", pub)
	}
	return nil
}

// NormalizeNames lower-cases, de-duplicates and sorts DNS names.
func NormalizeNames(names []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// CertID is the ARI certificate identifier (RFC 9773 §4.1):
// base64url(authority key identifier) "." base64url(serial DER content).
func CertID(c *x509.Certificate) string {
	s := c.SerialNumber.Bytes()
	if len(s) == 0 || s[0]&0x80 != 0 {
		s = append([]byte{0}, s...) // DER INTEGER keeps a leading zero for a positive number with the high bit set
	}
	return base64.RawURLEncoding.EncodeToString(c.AuthorityKeyId) + "." + base64.RawURLEncoding.EncodeToString(s)
}

// Window is the suggested renewal window: from 2/3 to 3/4 of the lifetime,
// so a client that renews inside it keeps a quarter of the lifetime spare
// for retries while the CA is down.
func Window(c *x509.Certificate) (start, end time.Time) {
	life := c.NotAfter.Sub(c.NotBefore)
	return c.NotBefore.Add(life * 2 / 3), c.NotBefore.Add(life * 3 / 4)
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func readCert(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no certificate", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func writeKey(path string, k crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	return writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

func readKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s: no key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: not a signing key", path)
	}
	return s, nil
}

// writeFile writes atomically: temp file, sync, rename.
func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
