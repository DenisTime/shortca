package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/pgtest"

	xacme "golang.org/x/crypto/acme"
)

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
}

type answers struct {
	mu sync.Mutex
	m  map[string]string
}

func (a *answers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = io.WriteString(w, a.m[strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")])
}

func TestServeOverHTTPS(t *testing.T) {
	state := t.TempDir()
	var root bytes.Buffer
	if code := run(context.Background(), []string{"root", "--state", state}, &root, io.Discard); code != 0 || !strings.Contains(root.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("root: exit %d %q", code, root.String())
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(root.Bytes())
	hc := localhostClient(pool)

	ans := &answers{m: map[string]string{}}
	responder := httptest.NewServer(ans)
	defer responder.Close()
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() {
		done <- run(ctx, []string{"serve", "--state", state, "--listen", "127.0.0.1:" + port, "--tls-names", "localhost",
			"--lifetime", "2h", "--http01-address", responder.Listener.Addr().String()}, io.Discard, io.Discard)
	}()
	base := "https://localhost:" + port
	var err error
	for range 100 {
		var resp *http.Response
		if resp, err = hc.Get(base + "/healthz"); err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server never became healthy over TLS trusted by the root: %v", err)
	}
	resp, _ := hc.Get(base + "/directory")
	var dir map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&dir)
	_ = resp.Body.Close()
	if u, _ := dir["newOrder"].(string); u != base+"/acme/new-order" {
		t.Fatalf("directory URLs must use the external base URL: %v", dir)
	}

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &xacme.Client{Key: k, DirectoryURL: base + "/directory", HTTPClient: hc}
	if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs("app.test"))
	if err != nil {
		t.Fatal(err)
	}
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	for _, ch := range z.Challenges {
		ka, _ := c.HTTP01ChallengeResponse(ch.Token)
		ans.mu.Lock()
		ans.m[ch.Token] = ka
		ans.mu.Unlock()
		if _, err := c.Accept(ctx, ch); err != nil {
			t.Fatal(err)
		}
	}
	if o, err = c.WaitOrder(ctx, o.URI); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"app.test"}}, key)
	ders, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr, true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(ders[0])
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != 2*time.Hour {
		t.Errorf("--lifetime 2h gave %v", got)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("graceful shutdown: exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop after cancellation")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"serve", "--lifetime", "nope"}} {
		if code := run(context.Background(), args, io.Discard, io.Discard); code != 1 {
			t.Errorf("%v: exit %d, want 1", args, code)
		}
	}
}

// Final review, Critical 2: the server's own TLS certificate is renewed
// before it expires, without a restart.
func TestServerCertRotates(t *testing.T) {
	c, err := ca.Load(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := &certRotator{ca: c, names: []string{"localhost"}, now: func() time.Time { return now }}
	first, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := r.GetCertificate(nil)
	if again != first {
		t.Fatal("a fresh certificate must be reused")
	}
	leaf, _ := x509.ParseCertificate(first.Certificate[0])
	now = leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 3 / 4)
	next, err := r.GetCertificate(nil)
	if err != nil || next == first {
		t.Fatalf("at 3/4 of its lifetime the server certificate must be renewed: %v", err)
	}
}

func TestLoadEABKeys(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, fmt.Sprintf("k%d", len(s)))
		_ = os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	key := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	keys, err := loadEABKeys(write("# teams\n\nteam-a " + key + "\nteam-b " + key + "\n"))
	if err != nil || len(keys) != 2 || string(keys["team-a"]) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("keys = %v, %v", keys, err)
	}
	for name, content := range map[string]string{
		"duplicate kid": "team-a " + key + "\nteam-a " + key + "\n",
		"short key":     "team-a " + base64.RawURLEncoding.EncodeToString([]byte("short")) + "\n",
		"no key":        "team-a\n",
		"bad base64":    "team-a ***\n",
	} {
		if _, err := loadEABKeys(write(content)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// writePair writes a self-signed certificate and key for cn.
func writePair(t *testing.T, certPath, keyPath, cn string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
}

func servedCN(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Subject.CommonName
}

// An externally managed certificate (cert-manager writing a Secret, say)
// is picked up when its files change, without a restart; a broken write
// keeps the last good pair serving.
func TestFileCertReloads(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, cp, kp, "one.test")
	now := time.Now()
	fc := &fileCert{certPath: cp, keyPath: kp, now: func() time.Time { return now }}
	c, err := fc.GetCertificate(nil)
	if err != nil || servedCN(t, c) != "one.test" {
		t.Fatalf("first load: %v", err)
	}
	writePair(t, cp, kp, "two.test")
	if c, _ := fc.GetCertificate(nil); servedCN(t, c) != "one.test" {
		t.Error("files are checked at most every 30 seconds")
	}
	now = now.Add(31 * time.Second)
	if c, err := fc.GetCertificate(nil); err != nil || servedCN(t, c) != "two.test" {
		t.Fatalf("after the files changed: %v", err)
	}
	_ = os.WriteFile(cp, []byte("garbage"), 0o600)
	now = now.Add(31 * time.Second)
	if c, err := fc.GetCertificate(nil); err != nil || servedCN(t, c) != "two.test" {
		t.Fatalf("a broken write must keep the last good pair: %v", err)
	}
}

func TestTLSFlagsGoTogether(t *testing.T) {
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"serve", "--state", t.TempDir(), "--tls-cert", "x.crt"}, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "--tls-key") {
		t.Fatalf("--tls-cert alone: exit %d, %q", code, stderr.String())
	}
}

// Final review, Important 2: a reload that fails is logged (once per change
// of the files), and so is a successful one.
func TestFileCertLogsReloads(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, cp, kp, "one.test")
	now := time.Now()
	var logs []string
	fc := &fileCert{certPath: cp, keyPath: kp, now: func() time.Time { return now },
		logf: func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }}
	if _, err := fc.GetCertificate(nil); err != nil {
		t.Fatal(err)
	}
	oldKey, _ := os.ReadFile(kp)
	writePair(t, cp, kp, "two.test")
	_ = os.WriteFile(kp, oldKey, 0o600) // the new certificate with the old key: a broken pair
	for range 3 {
		now = now.Add(31 * time.Second)
		if c, _ := fc.GetCertificate(nil); servedCN(t, c) != "one.test" {
			t.Fatal("a broken pair must keep the last good one serving")
		}
	}
	broken := 0
	for _, l := range logs {
		if strings.Contains(l, "keeping") {
			broken++
		}
	}
	if broken != 1 {
		t.Fatalf("want one log line for the broken pair, got %q", logs)
	}
	writePair(t, cp, kp, "three.test")
	now = now.Add(31 * time.Second)
	if c, _ := fc.GetCertificate(nil); servedCN(t, c) != "three.test" || !strings.Contains(logs[len(logs)-1], "reloaded") {
		t.Fatalf("a good pair must load and be logged: %q", logs)
	}
}

// Re-graded: the README claims shortca serves the --tls-cert/--tls-key pair.
func TestServeWithTLSFiles(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, cp, kp, "managed.test")
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() {
		done <- run(ctx, []string{"serve", "--state", dir, "--listen", "127.0.0.1:" + port, "--tls-cert", cp, "--tls-key", kp}, io.Discard, io.Discard)
	}()
	var cn string
	for range 100 {
		conn, err := tls.Dial("tcp", "127.0.0.1:"+port, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // reading which certificate is served
		if err == nil {
			cn = conn.ConnectionState().PeerCertificates[0].Subject.CommonName
			_ = conn.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	if cn != "managed.test" {
		t.Fatalf("served %q, want the --tls-cert certificate", cn)
	}
}

// Re-graded: a retention that is not positive is refused, not silently 30 days.
func TestCertRetentionMustBePositive(t *testing.T) {
	var stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second) // a regression would serve until cancelled
	defer cancel()
	if code := run(ctx, []string{"serve", "--state", t.TempDir(), "--listen", "127.0.0.1:" + freePort(t), "--cert-retention", "0"}, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "--cert-retention") {
		t.Fatalf("exit %d, %q", code, stderr.String())
	}
}

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

func kekFile(t *testing.T) string {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	p := filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(k)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// With --database-url and --kek-file, the CA lives in PostgreSQL: two
// processes see one root, and serve answers over TLS trusted by it.
func TestServeWithDatabase(t *testing.T) {
	url, kek := pgtest.URL(t), kekFile(t)
	db := []string{"--database-url", url, "--kek-file", kek}
	var r1, r2 bytes.Buffer
	if code := run(context.Background(), append([]string{"root"}, db...), &r1, io.Discard); code != 0 || !strings.Contains(r1.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("root: exit %d", code)
	}
	if code := run(context.Background(), append([]string{"root"}, db...), &r2, io.Discard); code != 0 || r1.String() != r2.String() {
		t.Fatal("a second process must see the same root")
	}
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"root", "--database-url", url}, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "--kek-file") {
		t.Fatalf("--database-url alone: exit %d %q", code, stderr.String())
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(r1.Bytes())
	hc := localhostClient(pool)
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() {
		done <- run(ctx, append([]string{"serve", "--listen", "127.0.0.1:" + port, "--tls-names", "localhost", "--replica-id", "r1"}, db...), io.Discard, io.Discard)
	}()
	var err error
	for range 100 {
		var resp *http.Response
		if resp, err = hc.Get("https://localhost:" + port + "/directory"); err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if code := <-done; err != nil || code != 0 {
		t.Fatalf("serve on the database: %v, exit %d", err, code)
	}
}

// A --dns-resolver without a port fails at start, not at every dns-01 check.
func TestDNSResolverFlag(t *testing.T) {
	var stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, bad := range []string{"127.0.0.1", "10.0.0.53:"} {
		stderr.Reset()
		if code := run(ctx, []string{"serve", "--state", t.TempDir(), "--listen", "127.0.0.1:" + freePort(t), "--dns-resolver", bad}, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "--dns-resolver") {
			t.Fatalf("--dns-resolver %q: exit %d, %q", bad, code, stderr.String())
		}
	}
}

// localhostClient trusts pool and dials 127.0.0.1 for "localhost": the
// servers under test listen on 127.0.0.1, and "localhost" may resolve to
// ::1 first, where another service on this machine could answer.
func localhostClient(pool *x509.CertPool) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if host, port, err := net.SplitHostPort(addr); err == nil && host == "localhost" {
				addr = net.JoinHostPort("127.0.0.1", port)
			}
			return d.DialContext(ctx, network, addr)
		},
	}}
}
