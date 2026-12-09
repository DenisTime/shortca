// Package ca holds shortca's certificate authority: a root and an
// intermediate created on first start and persisted, so restarts never
// change the trust anchor; CSR policy; issuance; ARI renewal windows.
package ca

import (
	"bytes"
	"context"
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
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// CA is a loaded root and intermediate. The intermediate is rotated (see
// Rotate), so it is read under a lock.
type CA struct {
	rot      sync.Mutex // serialises Rotate and Reload in this process (a Dir's Lock does nothing)
	files    Files
	root     *x509.Certificate
	mu       sync.RWMutex
	inter    *x509.Certificate
	interKey crypto.Signer
	prev     *x509.Certificate // the intermediate before the last rotation, if any
}

// Load opens the CA in dir, creating it on first use, finishing a rotation
// a crash interrupted, and rotating the intermediate if it is due.
func Load(dir string, now time.Time) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return LoadFiles(Dir(dir), now)
}

// LoadFiles is Load on any Files. Creating the CA happens under the files'
// lock, so replicas starting together on an empty database create one root.
//
// Lock order, everywhere: the rotation mutex (this process), then the
// files' lock (across replicas), then the CA's mutex, and that one only for
// swapping in what was read: a slow database delays a rotation, never an
// issuance.
func LoadFiles(f Files, now time.Time) (*CA, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	unlock, err := f.Lock(ctx)
	if err != nil {
		return nil, fmt.Errorf("locking the CA: %w", err)
	}
	c, err := func() (*CA, error) {
		defer unlock()
		if _, err := f.Read("root.pem"); errors.Is(err, fs.ErrNotExist) {
			if err := create(f, now); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		}
		if err := promote(f); err != nil {
			return nil, fmt.Errorf("finishing an intermediate rotation: %w", err)
		}
		st, err := readState(f)
		if err != nil {
			return nil, err
		}
		c := &CA{files: f}
		return c, c.adopt(st)
	}()
	if err != nil {
		return nil, err
	}
	if _, err := c.Rotate(now); err != nil {
		return nil, err
	}
	return c, nil
}

// state is the CA's material as read from its files.
type state struct {
	root, inter, prev *x509.Certificate
	key               crypto.Signer
}

// readState reads the root and intermediates. Only an absent
// intermediate-prev.pem means "no previous intermediate"; any other read
// error is an error, so a transient failure never drops it.
func readState(f Files) (state, error) {
	var st state
	var err error
	if st.root, err = readCert(f, "root.pem"); err != nil {
		return st, err
	}
	if st.inter, err = readCert(f, "intermediate.pem"); err != nil {
		return st, err
	}
	if st.key, err = readKey(f, "intermediate.key"); err != nil {
		return st, err
	}
	if err := st.inter.CheckSignatureFrom(st.root); err != nil {
		return st, fmt.Errorf("intermediate is not signed by the root: %w", err)
	}
	if !samePublicKey(st.inter.PublicKey, st.key.Public()) {
		return st, errors.New("intermediate.key does not match intermediate.pem")
	}
	switch p, err := readCert(f, "intermediate-prev.pem"); {
	case err == nil:
		st.prev = p
	case !errors.Is(err, fs.ErrNotExist):
		return st, fmt.Errorf("intermediate-prev.pem: %w", err)
	}
	return st, nil
}

// adopt swaps in what readState read.
func (c *CA) adopt(st state) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.root != nil && !c.root.Equal(st.root) {
		return errors.New("the root changed underneath a running CA")
	}
	c.root, c.inter, c.interKey, c.prev = st.root, st.inter, st.key, st.prev
	return nil
}

// Reload picks up an intermediate another replica rotated in, finishing a
// promotion a crash interrupted.
func (c *CA) Reload() error {
	c.rot.Lock()
	defer c.rot.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	unlock, err := c.files.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := promote(c.files); err != nil {
		return err
	}
	st, err := readState(c.files)
	if err != nil {
		return err
	}
	return c.adopt(st)
}

func samePublicKey(a, b any) bool {
	x, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && x.Equal(b)
}

// due reports whether the intermediate has a third of its life or less left.
func due(inter *x509.Certificate, now time.Time) bool {
	life := inter.NotAfter.Sub(inter.NotBefore)
	return !now.Before(inter.NotBefore.Add(life * 2 / 3))
}

// Rotate replaces the intermediate once a third of its life is left, so
// issuance never runs into its expiry (notAfter is clamped to it). The new
// one is signed with the root key; the previous one is kept, because the
// certificates it issued are still valid and may be revoked or queried
// through ARI. Under the files' lock it first reloads, so of several
// replicas finding a rotation due, one rotates and the others adopt it. It
// reports whether this call rotated.
func (c *CA) Rotate(now time.Time) (bool, error) {
	c.mu.RLock()
	isDue := due(c.inter, now)
	c.mu.RUnlock()
	if !isDue {
		return false, nil
	}
	c.rot.Lock()
	defer c.rot.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	unlock, err := c.files.Lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()
	if err := promote(c.files); err != nil {
		return false, err
	}
	st, err := readState(c.files)
	if err != nil {
		return false, err
	}
	if !due(st.inter, now) {
		return false, c.adopt(st) // another replica rotated meanwhile
	}
	rootKey, err := readKey(c.files, "root.key")
	if err != nil {
		return false, fmt.Errorf("rotating the intermediate needs the root key: %w", err)
	}
	notAfter := now.AddDate(3, 0, 0)
	if notAfter.After(st.root.NotAfter) {
		notAfter = st.root.NotAfter
	}
	if !notAfter.After(st.inter.NotAfter) {
		return false, fmt.Errorf("the root expires %v: a new intermediate would not outlive the current one", st.root.NotAfter)
	}
	key, der, err := newIntermediate(st.root, rootKey, now.Add(-time.Hour), notAfter)
	if err != nil {
		return false, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return false, err
	}
	staged := append(pemCert(der), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	if err := c.files.Write("intermediate-next.pem", staged, true); err != nil {
		return false, err
	}
	if err := promote(c.files); err != nil {
		return false, err
	}
	if st, err = readState(c.files); err != nil {
		return false, err
	}
	return true, c.adopt(st)
}

// promote installs a staged intermediate (intermediate-next.pem: cert and
// key in one atomically written file). Every step is idempotent, so a
// crash anywhere is finished by the next Load.
func promote(f Files) error {
	b, err := f.Read("intermediate-next.pem")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	certBlock, rest := pem.Decode(b)
	keyBlock, _ := pem.Decode(rest)
	if certBlock == nil || keyBlock == nil {
		return errors.New("intermediate-next.pem is corrupt")
	}
	cur, err := f.Read("intermediate.pem")
	if err != nil {
		return err
	}
	if curBlock, _ := pem.Decode(cur); curBlock == nil || !bytes.Equal(curBlock.Bytes, certBlock.Bytes) {
		if err := f.Write("intermediate-prev.pem", cur, false); err != nil {
			return err
		}
	}
	if err := f.Write("intermediate.key", pem.EncodeToMemory(keyBlock), true); err != nil {
		return err
	}
	if err := f.Write("intermediate.pem", pem.EncodeToMemory(certBlock), false); err != nil {
		return err
	}
	return f.Remove("intermediate-next.pem")
}

func newIntermediate(root *x509.Certificate, rootKey crypto.Signer, notBefore, notAfter time.Time) (crypto.Signer, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "shortca Intermediate CA"},
		NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, root, key.Public(), rootKey)
	return key, der, err
}

func create(f Files, now time.Time) error {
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
	interKey, interDER, err := newIntermediate(root, rootKey, now.Add(-time.Hour), now.AddDate(3, 0, 0))
	if err != nil {
		return err
	}
	// Keys first, root.pem last: Load treats root.pem as "the CA exists".
	if err := writeKey(f, "root.key", rootKey); err != nil {
		return err
	}
	if err := writeKey(f, "intermediate.key", interKey); err != nil {
		return err
	}
	if err := f.Write("intermediate.pem", pemCert(interDER), false); err != nil {
		return err
	}
	return f.Write("root.pem", pemCert(rootDER), false)
}

// Roots returns the trust anchor.
func (c *CA) Roots() []*x509.Certificate { return []*x509.Certificate{c.root} }

// Intermediate returns the issuing certificate.
func (c *CA) Intermediate() *x509.Certificate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.inter
}

// Issuers returns the current intermediate and, after a rotation, the
// previous one: certificates from either may still be valid.
func (c *CA) Issuers() []*x509.Certificate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.prev == nil {
		return []*x509.Certificate{c.inter}
	}
	return []*x509.Certificate{c.inter, c.prev}
}

// Issue signs a certificate for names with the CSR's key. notAfter is
// clamped to the intermediate's validity. Returns [leaf, intermediate] DER.
func (c *CA) Issue(csr *x509.CertificateRequest, names []string, notBefore, notAfter time.Time) ([][]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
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
		Subject:               pkix.Name{CommonName: commonName(names)},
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

// commonName picks the first name that fits ub-common-name (64
// characters); with none, the subject is empty and the SANs carry the
// names (RFC 5280 §4.2.1.6).
func commonName(names []string) string {
	for _, n := range names {
		if len(n) <= 64 {
			return n
		}
	}
	return ""
}

// CheckCSR parses a CSR and enforces policy: valid self-signature, an
// acceptable key, only DNS names, and exactly the order's names (case and
// duplicates ignored; the CN, if any, must be one of them).
func CheckCSR(der []byte, orderNames []string) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("CSR does not parse: %w", err)
	}
	// The key policy first: verifying a signature with a huge RSA key is
	// exactly the CPU cost the policy exists to refuse.
	if err := checkKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature: %w", err)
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
		if k.N.BitLen() < 2048 || k.N.BitLen() > 4096 || k.E != 65537 {
			return fmt.Errorf("unsupported RSA key (%d bits, e=%d; want 2048-4096 bits, e=65537)", k.N.BitLen(), k.E)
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

func readCert(f Files, path string) (*x509.Certificate, error) {
	b, err := f.Read(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no certificate", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func writeKey(f Files, name string, k crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	return f.Write(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), true)
}

func readKey(f Files, path string) (crypto.Signer, error) {
	b, err := f.Read(path)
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
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncDir makes a rename durable: without it a power loss can undo it.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
