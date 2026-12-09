package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/pgstore"
	"github.com/DenisTime/shortca/internal/pgtest"
	"github.com/DenisTime/shortca/internal/store"
)

// node is a CA in its own OS process, killed with SIGKILL and restarted
// from the same state directory on the same address, like a pod with a
// volume. A real process matters: an in-process "kill" (closing the
// listener) lets handlers already running finish their writes, which is
// exactly the crash window that must be tested.
type node struct {
	t        *testing.T
	dir      string
	addr     string
	o        Options
	mu       sync.Mutex
	cmd      *exec.Cmd
	log      *bytes.Buffer
	root     []byte
	restarts int
	env      []string // extra environment: an HA replica's database, KEK, ID
}

// TestMain doubles as the CA process: the test binary re-executes itself
// with SHORTCA_TEST_CA set.
func TestMain(m *testing.M) {
	if os.Getenv("SHORTCA_TEST_CA") == "1" {
		runTestCA()
		return
	}
	// Tests start and stop many servers, so a port number comes back while
	// a pooled keep-alive connection to its old server still exists:
	// reusing it fails with EOF. No keep-alives in tests (x/crypto's
	// clients use the default transport too).
	http.DefaultTransport.(*http.Transport).DisableKeepAlives = true
	os.Exit(pgtest.Main(m))
}

func runTestCA() {
	dir, addr := os.Getenv("SHORTCA_TEST_DIR"), os.Getenv("SHORTCA_TEST_ADDR")
	lifetime, _ := time.ParseDuration(os.Getenv("SHORTCA_TEST_LIFETIME"))
	fail := func(err error) { fmt.Fprintln(os.Stderr, "test CA:", err); os.Exit(2) }
	var (
		c      *ca.CA
		st     Store
		nonces Nonces
		err    error
	)
	if url := os.Getenv("SHORTCA_TEST_DB"); url != "" { // a replica of an HA CA
		pst, err := pgstore.Open(context.Background(), url)
		if err != nil {
			fail(err)
		}
		kek, _ := hex.DecodeString(os.Getenv("SHORTCA_TEST_KEK"))
		files, err := pst.CAFiles(kek)
		if err != nil {
			fail(err)
		}
		if c, err = ca.LoadFiles(files, time.Now()); err != nil {
			fail(err)
		}
		st, nonces = pst, pst.Nonces()
	} else {
		if c, err = ca.Load(dir+"/ca", time.Now()); err != nil {
			fail(err)
		}
		if st, err = store.Open(dir + "/store"); err != nil {
			fail(err)
		}
	}
	var ln net.Listener
	for range 100 { // the previous process's socket may take a moment to go
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		fail(err)
	}
	base := os.Getenv("SHORTCA_TEST_BASEURL")
	if base == "" {
		base = "http://" + addr
	}
	lease, _ := time.ParseDuration(os.Getenv("SHORTCA_TEST_LEASE"))
	srv := New(c, st, Options{BaseURL: base, Lifetime: lifetime, HTTP01Address: os.Getenv("SHORTCA_TEST_HTTP01"),
		Nonces: nonces, ReplicaID: os.Getenv("SHORTCA_TEST_REPLICA"), Lease: lease, ClaimEvery: lease / 10})
	fail((&http.Server{Handler: srv}).Serve(ln))
}

func (n *node) start() {
	n.t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "SHORTCA_TEST_CA=1", "SHORTCA_TEST_DIR="+n.dir, "SHORTCA_TEST_ADDR="+n.addr,
		"SHORTCA_TEST_LIFETIME="+n.o.Lifetime.String(), "SHORTCA_TEST_HTTP01="+n.o.HTTP01Address)
	cmd.Env = append(cmd.Env, n.env...)
	n.log = &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = n.log, n.log
	if err := cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	n.cmd = cmd
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := http.Get("http://" + n.addr + "/directory") // this replica, not a proxy in front
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			n.t.Fatalf("the CA process did not come up: %v\n%s", err, n.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n.env != nil {
		return // an HA replica: the CA is in the database (the HA test checks the root)
	}
	root, err := os.ReadFile(n.dir + "/ca/root.pem")
	if err != nil {
		n.t.Fatal(err)
	}
	if n.root == nil {
		n.root = root
	} else if !bytes.Equal(n.root, root) {
		n.t.Error("the root changed across a restart")
	}
}

// kill is a crash: SIGKILL, no shutdown of any kind.
func (n *node) kill() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cmd == nil {
		return
	}
	_ = n.cmd.Process.Kill()
	_ = n.cmd.Wait()
	n.cmd = nil
	n.restarts++
}

func newNode(t *testing.T, lifetime time.Duration, resp *responder) *node {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	rs := httptest.NewServer(resp)
	t.Cleanup(rs.Close)
	n := &node{t: t, dir: t.TempDir(), addr: addr,
		o: Options{BaseURL: "http://" + addr, Lifetime: lifetime, HTTP01Address: rs.Listener.Addr().String()}}
	n.start()
	t.Cleanup(n.kill)
	return n
}

// stuck lists the orders and challenges left in "processing", read
// straight from the state files (a second store.Open would race the
// running CA's temp files).
func stuck(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for _, sub := range []string{"orders", "authz"} {
		files, _ := filepath.Glob(filepath.Join(dir, "store", sub, "*.json"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue // swept meanwhile
			}
			var obj struct {
				ID, Status string
				Challenges []struct{ Status string }
			}
			if err := json.Unmarshal(b, &obj); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if obj.Status == store.StatusProcessing {
				out = append(out, sub+"/"+obj.ID)
			}
			for _, c := range obj.Challenges {
				if c.Status == store.StatusProcessing {
					out = append(out, sub+"/"+obj.ID+" (challenge)")
				}
			}
		}
	}
	return out
}

// obtain runs a whole issuance for name; any error means "try again".
func obtain(ctx context.Context, c *xacme.Client, resp *responder, name string) (*x509.Certificate, error) {
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs(name))
	if err != nil {
		return nil, err
	}
	for _, u := range o.AuthzURLs {
		z, err := c.GetAuthorization(ctx, u)
		if err != nil {
			return nil, err
		}
		for _, ch := range z.Challenges {
			if ch.Type == "http-01" && z.Status == xacme.StatusPending {
				ka, _ := c.HTTP01ChallengeResponse(ch.Token)
				resp.set(ch.Token, ka)
				if _, err := c.Accept(ctx, ch); err != nil {
					return nil, err
				}
			}
		}
		if _, err := c.WaitAuthorization(ctx, u); err != nil {
			return nil, err
		}
	}
	if o, err = c.WaitOrder(ctx, o.URI); err != nil {
		return nil, err
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{name}}, k)
	ders, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr, true)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(ders[0])
}

// Review Focus 3 (and the kind demo's finding): an order from before a
// restart must still complete after it. cert-manager treats a vanished
// order as a failed issuance and backs off for an hour.
func TestRestartDuringOrder(t *testing.T) {
	resp := &responder{answers: map[string]string{}}
	n := newNode(t, time.Hour, resp)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &xacme.Client{Key: k, DirectoryURL: n.o.BaseURL + "/directory"}
	ctx := context.Background()
	if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs("a.test"))
	if err != nil {
		t.Fatal(err)
	}
	n.kill()
	n.start()
	if _, err := c.GetOrder(ctx, o.URI); err != nil {
		t.Fatalf("an order from before the restart must survive it: %v", err)
	}
	z, err := c.GetAuthorization(ctx, o.AuthzURLs[0])
	if err != nil {
		t.Fatal(err)
	}
	ka, _ := c.HTTP01ChallengeResponse(z.Challenges[0].Token)
	resp.set(z.Challenges[0].Token, ka)
	if _, err := c.Accept(ctx, z.Challenges[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitAuthorization(ctx, o.AuthzURLs[0]); err != nil {
		t.Fatal(err)
	}
	if o, err = c.WaitOrder(ctx, o.URI); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"a.test"}}, key)
	if _, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr, true); err != nil {
		t.Fatalf("finalizing the pre-restart order: %v", err)
	}
}

// A validation in progress when the CA dies is resumed after the restart.
func TestRestartDuringValidation(t *testing.T) {
	resp := &responder{answers: map[string]string{}}
	n := newNode(t, time.Hour, resp)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &xacme.Client{Key: k, DirectoryURL: n.o.BaseURL + "/directory"}
	ctx := context.Background()
	if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	o, _ := c.AuthorizeOrder(ctx, xacme.DomainIDs("slow.test"))
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	ka, _ := c.HTTP01ChallengeResponse(z.Challenges[0].Token)
	slow := make(chan struct{})
	resp.handler = func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-slow: // after the restart: answer at once
		case <-time.After(3 * time.Second):
		}
		_, _ = w.Write([]byte(ka))
	}
	if _, err := c.Accept(ctx, z.Challenges[0]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the validation is now in flight
	n.kill()
	close(slow)
	n.start()
	wctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := c.WaitAuthorization(wctx, o.AuthzURLs[0]); err != nil {
		t.Fatalf("the interrupted validation must be resumed after the restart: %v", err)
	}
}

// TestChaosRenewals is the reliability claim: clients with 12-second
// certificates renew at 2/3 of the lifetime (a 4-second margin) while the
// CA is hard-killed and restarted every 2.5 seconds. Nobody ever holds an
// expired certificate. The general rule the test encodes: the renewal
// margin must exceed the worst outage plus the time a renewal takes (about
// 1.2s with x/crypto/acme, which polls an authorization once a second).
// With a 10-second lifetime the margin (3.3s) was too thin under CI load.
func TestChaosRenewals(t *testing.T) {
	if testing.Short() {
		t.Skip("chaos test takes 36s")
	}
	const (
		lifetime  = 12 * time.Second
		duration  = 36 * time.Second
		killEvery = 2500 * time.Millisecond
		clients   = 4
	)
	resp := &responder{answers: map[string]string{}}
	n := newNode(t, lifetime, resp)
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()

	var expired atomic.Int64
	renewals := make([]atomic.Int64, clients)
	var wg sync.WaitGroup
	for i := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			// Nonces die with the CA process, so after every restart the
			// client's cached nonces get badNonce and it must retry (RFC
			// 8555 §6.5). x/crypto/acme's default backoff for that is 1s,
			// 2s, 4s: irrelevant for real lifetimes of hours, but it would
			// eat a 12-second certificate's whole renewal window.
			c := &xacme.Client{Key: k, DirectoryURL: n.o.BaseURL + "/directory",
				RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 100 * time.Millisecond }}
			name := fmt.Sprintf("svc%d.test", i)
			var cur *x509.Certificate
			for ctx.Err() == nil {
				if cur != nil && time.Now().After(cur.NotAfter) {
					expired.Add(1)
					t.Errorf("client %d holds an expired certificate (expired %v ago)", i, time.Since(cur.NotAfter))
					return
				}
				due := cur == nil || time.Now().After(cur.NotBefore.Add(cur.NotAfter.Sub(cur.NotBefore)*2/3))
				if !due {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil && !errors.Is(err, xacme.ErrAccountAlreadyExists) {
					time.Sleep(100 * time.Millisecond)
					continue
				}
				octx, ocancel := context.WithTimeout(ctx, 2*time.Second)
				got, err := obtain(octx, c, resp, name)
				ocancel()
				if err != nil {
					time.Sleep(100 * time.Millisecond) // CA down or order lost in a restart: retry
					continue
				}
				if cur != nil {
					renewals[i].Add(1)
				}
				cur = got
			}
		}()
	}
	// The chaos: hard-kill the CA every 2.5 seconds, 300ms of downtime each.
	tick := time.NewTicker(killEvery)
	defer tick.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-tick.C:
			n.kill()
			time.Sleep(300 * time.Millisecond)
			n.start()
		}
	}
	wg.Wait()

	// Nothing a kill interrupted may stay stuck: after one more crash and
	// restart, every order and challenge caught in "processing" finishes.
	// (The clients above simply re-order after a timeout, which would hide
	// a stuck order; cert-manager does not.)
	n.kill()
	n.start()
	deadline := time.Now().Add(15 * time.Second)
	for left := stuck(t, n.dir); len(left) > 0; left = stuck(t, n.dir) {
		if time.Now().After(deadline) {
			t.Errorf("still processing 15s after the restart: %v", left)
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	var report []string
	for i := range renewals {
		report = append(report, fmt.Sprint(renewals[i].Load()))
		if renewals[i].Load() < 3 {
			t.Errorf("client %d renewed %d times, want at least 3", i, renewals[i].Load())
		}
	}
	t.Logf("CA killed %d times; renewals per client: %s; expired certificates held: %d",
		n.restarts, strings.Join(report, ","), expired.Load())
}
