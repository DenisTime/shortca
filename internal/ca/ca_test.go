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
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

// Final review, Important 3 (CSR side): the key policy bounds RSA too, and
// it runs before the CSR's self-signature is checked.
func TestCheckKeyRSABounds(t *testing.T) {
	n := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 4999), big.NewInt(1)) // 5000 bits
	if err := checkKey(&rsa.PublicKey{N: n, E: 65537}); err == nil {
		t.Error("a 5000-bit RSA key must be rejected")
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	if err := checkKey(&rsa.PublicKey{N: k.N, E: 3}); err == nil {
		t.Error("e=3 must be rejected")
	}
	if err := checkKey(&k.PublicKey); err != nil {
		t.Error(err)
	}
}

// Final review minor: the intermediate is rotated (from the root) once a
// third of its life is left, and the previous one is kept for verifying
// the certificates it issued.
func TestIntermediateRotation(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	c, err := Load(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	old := c.Intermediate()
	if rotated, err := c.Rotate(now.Add(365 * 24 * time.Hour)); err != nil || rotated {
		t.Fatalf("one year in: rotated=%v err=%v, want no rotation", rotated, err)
	}
	later := old.NotAfter.Add(-300 * 24 * time.Hour)
	if rotated, err := c.Rotate(later); err != nil || !rotated {
		t.Fatalf("300 days before expiry: rotated=%v err=%v", rotated, err)
	}
	if c.Intermediate().Equal(old) || !c.Intermediate().NotAfter.After(old.NotAfter) {
		t.Fatal("a new, longer-lived intermediate must be in use")
	}
	if err := c.Intermediate().CheckSignatureFrom(c.Roots()[0]); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(dir, later)
	if err != nil {
		t.Fatal(err)
	}
	if !c2.Intermediate().Equal(c.Intermediate()) || len(c2.Issuers()) != 2 || !c2.Issuers()[1].Equal(old) {
		t.Fatal("the rotation must persist, with the previous intermediate kept")
	}
}

// A crash in the middle of promoting a rotated intermediate (here: the new
// key written, the certificate not yet) is finished by the next Load.
func TestRotationCrashIsFinishedOnLoad(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	c, err := Load(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	old := c.Intermediate()
	rootKey, _ := readKey(Dir(dir), "root.key")
	key, der, err := newIntermediate(c.Roots()[0], rootKey, now, now.AddDate(3, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	_ = Dir(dir).Write("intermediate-next.pem", append(pemCert(der), keyPEM...), true)
	_ = Dir(dir).Write("intermediate.key", keyPEM, true) // the crash point
	c2, err := Load(dir, now)
	if err != nil {
		t.Fatalf("Load after an interrupted rotation: %v", err)
	}
	if c2.Intermediate().Equal(old) || len(c2.Issuers()) != 2 || !c2.Issuers()[1].Equal(old) {
		t.Fatal("the staged intermediate must be in use, the old one kept as previous")
	}
	if _, err := os.Stat(filepath.Join(dir, "intermediate-next.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the staged file must be gone")
	}
}

// gatedFiles is a Dir whose Lock can be held shut and whose reads can be
// made to fail.
type gatedFiles struct {
	Dir
	mu      sync.Mutex
	gate    chan struct{}
	readErr map[string]error
}

func (g *gatedFiles) Lock(ctx context.Context) (func(), error) {
	g.mu.Lock()
	gate := g.gate
	g.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return func() {}, nil
}

func (g *gatedFiles) Read(name string) ([]byte, error) {
	g.mu.Lock()
	err := g.readErr[name]
	g.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return g.Dir.Read(name)
}

func testCSR(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"a.test"}}, k)
	csr, err := CheckCSR(der, []string{"a.test"})
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

// Final review minor: a rotation waiting for the cross-replica lock (a slow
// database) must not hold the CA's mutex: issuance goes on meanwhile.
func TestIssueNotBlockedByRotationWaitingForLock(t *testing.T) {
	g := &gatedFiles{Dir: Dir(t.TempDir())}
	now := time.Now()
	c, err := LoadFiles(g, now)
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSR(t) // built here: t.Fatal belongs to the test goroutine
	g.mu.Lock()
	g.gate = make(chan struct{})
	g.mu.Unlock()
	rotating := make(chan struct{})
	go func() {
		defer close(rotating)
		_, _ = c.Rotate(c.Intermediate().NotAfter.Add(-300 * 24 * time.Hour)) // due: waits for the lock
	}()
	defer func() { <-rotating }() // it writes into the temp dir: done before cleanup removes it
	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { _, err := c.Issue(csr, []string{"a.test"}, now, now.Add(time.Hour)); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Issue waited behind a rotation that is waiting for the lock")
	}
	close(g.gate)
}

// Final review minor: a transient read error during Reload is an error, and
// the CA keeps what it had (the previous intermediate included).
func TestReloadKeepsPreviousOnReadError(t *testing.T) {
	g := &gatedFiles{Dir: Dir(t.TempDir()), readErr: map[string]error{}}
	c, err := LoadFiles(g, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rotated, err := c.Rotate(c.Intermediate().NotAfter.Add(-300 * 24 * time.Hour)); err != nil || !rotated {
		t.Fatal(rotated, err)
	}
	g.mu.Lock()
	g.readErr["intermediate-prev.pem"] = errors.New("connection reset")
	g.mu.Unlock()
	if err := c.Reload(); err == nil {
		t.Error("a read error during Reload must be reported")
	}
	if len(c.Issuers()) != 2 {
		t.Fatalf("the previous intermediate must survive a failed reload: %d issuers", len(c.Issuers()))
	}
}

// Final review minor: a promotion a crash interrupted is finished by a
// running replica's Reload, not only by the next Load.
func TestReloadFinishesInterruptedPromotion(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	c, err := Load(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	old := c.Intermediate()
	rootKey, _ := readKey(Dir(dir), "root.key")
	key, der, err := newIntermediate(c.Roots()[0], rootKey, now, now.AddDate(3, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	_ = Dir(dir).Write("intermediate-next.pem", append(pemCert(der), keyPEM...), true)
	_ = Dir(dir).Write("intermediate.key", keyPEM, true) // another replica crashed here
	if err := c.Reload(); err != nil {
		t.Fatalf("Reload after another replica's interrupted promotion: %v", err)
	}
	if c.Intermediate().Equal(old) || len(c.Issuers()) != 2 {
		t.Fatal("the staged intermediate must be in use, the old one kept")
	}
}

// Final review minor: within one process (a directory's Lock does nothing),
// two rotations at once still rotate once.
func TestConcurrentRotateOnce(t *testing.T) {
	c, err := Load(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	due := c.Intermediate().NotAfter.Add(-300 * 24 * time.Hour)
	var rotated atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := c.Rotate(due); err == nil && ok {
				rotated.Add(1)
			}
		}()
	}
	wg.Wait()
	if rotated.Load() != 1 || len(c.Issuers()) != 2 {
		t.Fatalf("%d rotations, %d issuers; want exactly 1 rotation and 2 issuers", rotated.Load(), len(c.Issuers()))
	}
}
