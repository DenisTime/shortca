package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func csr(t *testing.T, key crypto.Signer, cn string, names []string, ips ...net.IP) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: names, IPAddresses: ips}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func edKey() ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }

func ecKey() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }

func TestLoadPersists(t *testing.T) {
	dir := t.TempDir()
	a, err := Load(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(dir, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Roots()[0].Raw, b.Roots()[0].Raw) {
		t.Fatal("a second Load must return the same root")
	}
	for _, f := range []string{"root.key", "intermediate.key"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v mode %v, want 0600", f, err, st.Mode().Perm())
		}
	}
}

func TestIssue(t *testing.T) {
	c, _ := Load(t.TempDir(), now)
	req, err := CheckCSR(csr(t, ecKey(), "", []string{"a.test", "b.test"}), []string{"b.test", "a.test"})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := c.Issue(req, []string{"a.test", "b.test"}, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	inter, _ := x509.ParseCertificate(chain[1])
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(c.Roots()[0])
	inters.AddCert(inter)
	for _, n := range []string{"a.test", "b.test"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: n, CurrentTime: now.Add(time.Hour)}); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if !leaf.NotAfter.Equal(now.Add(24*time.Hour)) || len(leaf.DNSNames) != 2 || leaf.IsCA {
		t.Errorf("leaf: notAfter %v names %v isCA %v", leaf.NotAfter, leaf.DNSNames, leaf.IsCA)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("EKU %v", leaf.ExtKeyUsage)
	}
	// Review Focus 5: notAfter never past the intermediate.
	far, err := c.Issue(req, []string{"a.test", "b.test"}, now, now.Add(10*365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	fl, _ := x509.ParseCertificate(far[0])
	if fl.NotAfter.After(inter.NotAfter) {
		t.Errorf("notAfter %v is past the intermediate's %v", fl.NotAfter, inter.NotAfter)
	}
}

// Review Focus 2.
func TestCheckCSR(t *testing.T) {
	order := []string{"a.test", "b.test"}
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	good := csr(t, ecKey(), "", []string{"A.test", "b.test", "a.test"})
	bad := csr(t, ecKey(), "", order)
	bad[len(bad)-3] ^= 0xff // corrupt the signature
	cases := map[string]struct {
		der []byte
		ok  bool
	}{
		"exact, case and duplicates ignored": {good, true},
		"CN among the names":                 {csr(t, ecKey(), "a.test", order), true},
		"extra name":                         {csr(t, ecKey(), "", []string{"a.test", "b.test", "c.test"}), false},
		"missing name":                       {csr(t, ecKey(), "", []string{"a.test"}), false},
		"CN not in the order":                {csr(t, ecKey(), "evil.test", order), false},
		"IP SAN":                             {csr(t, ecKey(), "", order, net.ParseIP("10.0.0.1")), false},
		"RSA-1024":                           {csr(t, weak, "", order), false},
		"Ed25519 key":                        {csr(t, edKey(), "", order), true},
		"bad signature":                      {bad, false},
		"not a CSR":                          {[]byte("nope"), false},
	}
	for name, tc := range cases {
		_, err := CheckCSR(tc.der, order)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
	}
}

func TestCertIDAndWindow(t *testing.T) {
	c, _ := Load(t.TempDir(), now)
	req, _ := CheckCSR(csr(t, ecKey(), "", []string{"a.test"}), []string{"a.test"})
	chain, _ := c.Issue(req, []string{"a.test"}, now, now.Add(30*time.Hour))
	leaf, _ := x509.ParseCertificate(chain[0])

	aki, serial, ok := strings.Cut(CertID(leaf), ".")
	if !ok || aki != base64.RawURLEncoding.EncodeToString(leaf.AuthorityKeyId) {
		t.Fatalf("CertID %q: the first part must be base64url(AKI)", CertID(leaf))
	}
	raw, _ := base64.RawURLEncoding.DecodeString(serial)
	if new(big.Int).SetBytes(raw).Cmp(leaf.SerialNumber) != 0 {
		t.Fatal("the second part must decode to the serial")
	}
	// DER INTEGER content keeps a leading 0x00 when the high bit is set.
	hi := &x509.Certificate{SerialNumber: new(big.Int).SetBytes([]byte{0x80, 0x01}), AuthorityKeyId: []byte{1}}
	if _, s, _ := strings.Cut(CertID(hi), "."); s != base64.RawURLEncoding.EncodeToString([]byte{0x00, 0x80, 0x01}) {
		t.Fatalf("serial with the high bit set: %q", s)
	}

	start, end := Window(leaf)
	if !start.After(leaf.NotBefore) || !end.Before(leaf.NotAfter) || !start.Before(end) {
		t.Fatalf("window [%v, %v] must lie inside [%v, %v]", start, end, leaf.NotBefore, leaf.NotAfter)
	}
	if want := leaf.NotBefore.Add(20 * time.Hour); !start.Equal(want) {
		t.Errorf("window start %v, want 2/3 of the lifetime %v", start, want)
	}
}
