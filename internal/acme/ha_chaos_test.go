package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/pgstore"
	"github.com/DenisTime/shortca/internal/pgtest"
)

// lb is a round-robin load balancer for the HA test. Like a Kubernetes
// Service, it routes around a replica that refuses connections (dead), but
// a request that reached a replica which then died is lost: 502, and the
// ACME client retries it, as it would in a cluster.
type lb struct {
	backends []string
	next     atomic.Uint64
	served   []atomic.Int64
	client   *http.Client
}

func newLB(backends []string) *lb {
	return &lb{backends: backends, served: make([]atomic.Int64, len(backends)),
		client: &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (l *lb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	start := l.next.Add(1)
	for i := range len(l.backends) {
		k := int(start+uint64(i)) % len(l.backends)
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, "http://"+l.backends[k]+r.URL.RequestURI(), bytes.NewReader(body))
		req.Header = r.Header.Clone()
		resp, err := l.client.Do(req)
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			continue // the replica is down: the next one
		}
		if err != nil {
			http.Error(w, "the replica died during the request", http.StatusBadGateway)
			return
		}
		l.served[k].Add(1)
		for h, v := range resp.Header {
			w.Header()[h] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		_ = resp.Body.Close()
		return
	}
	http.Error(w, "no replica is up", http.StatusBadGateway)
}

// TestHAChaos: three replicas on one PostgreSQL database behind a load
// balancer; a random replica is SIGKILLed about every second and restarted
// 300 ms later, for 36 seconds, while four clients renew 12-second
// certificates. Nobody ever holds an expired certificate, every client
// keeps renewing, nothing is left unfinished, and every replica served.
func TestHAChaos(t *testing.T) {
	if testing.Short() {
		t.Skip("the HA chaos test takes 40 s")
	}
	const (
		lifetime  = 12 * time.Second
		duration  = 36 * time.Second
		killEvery = time.Second
		clients   = 4
		replicas  = 3
	)
	url := pgtest.URL(t)
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	resp := &responder{answers: map[string]string{}}
	// A realistic 200 ms per HTTP-01 check widens the window in which a
	// kill lands mid-validation, so takeovers actually happen.
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		resp.ServeHTTP(w, r)
	}))
	defer rs.Close()

	var addrs []string
	for range replicas {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		addrs = append(addrs, ln.Addr().String())
		_ = ln.Close()
	}
	balancer := newLB(addrs)
	front := httptest.NewServer(balancer)
	defer front.Close()

	nodes := make([]*node, replicas)
	for i, addr := range addrs {
		nodes[i] = &node{t: t, dir: t.TempDir(), addr: addr,
			o: Options{BaseURL: front.URL, Lifetime: lifetime, HTTP01Address: rs.Listener.Addr().String()},
			env: []string{"SHORTCA_TEST_DB=" + url, "SHORTCA_TEST_KEK=" + hex.EncodeToString(kek),
				"SHORTCA_TEST_BASEURL=" + front.URL, fmt.Sprintf("SHORTCA_TEST_REPLICA=replica-%d", i), "SHORTCA_TEST_LEASE=3s"}}
		nodes[i].start()
		t.Cleanup(nodes[i].kill)
	}
	st, err := pgstore.Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	files, _ := st.CAFiles(kek)
	authority, err := ca.LoadFiles(files, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority.Roots()[0])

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
			c := &xacme.Client{Key: k, DirectoryURL: front.URL + "/directory",
				RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 100 * time.Millisecond }}
			name := fmt.Sprintf("ha%d.test", i)
			var cur *x509.Certificate
			for ctx.Err() == nil {
				if cur != nil && time.Now().After(cur.NotAfter) {
					expired.Add(1)
					t.Errorf("client %d holds an expired certificate (expired %v ago)", i, time.Since(cur.NotAfter))
					return
				}
				if cur != nil && !time.Now().After(cur.NotBefore.Add(cur.NotAfter.Sub(cur.NotBefore)*2/3)) {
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
					time.Sleep(100 * time.Millisecond)
					continue
				}
				if _, err := got.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates(authority), DNSName: name}); err != nil {
					t.Errorf("client %d got a certificate that does not verify against the one root: %v", i, err)
				}
				if cur != nil {
					renewals[i].Add(1)
				}
				cur = got
			}
		}()
	}
	kills := 0
	tick := time.NewTicker(killEvery)
	defer tick.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-tick.C:
			k, _ := rand.Int(rand.Reader, big.NewInt(replicas))
			n := nodes[k.Int64()]
			n.kill()
			kills++
			time.Sleep(300 * time.Millisecond)
			if kills%2 == 0 {
				// Every other victim comes back as a new pod would, under a
				// new replica ID: its unfinished work must be taken over by
				// the other replicas once its lease expires. The others come
				// back under their old ID and take their work back at once.
				n.env[len(n.env)-2] = fmt.Sprintf("SHORTCA_TEST_REPLICA=replica-%d-%d", k.Int64(), kills)
			}
			n.start()
		}
	}
	wg.Wait()

	// Nothing a kill interrupted is left: every replica claims expired
	// leases, so within a lease (3 s) and a claim interval it is finished.
	deadline := time.Now().Add(15 * time.Second)
	for {
		zs, err1 := st.Processing()
		os, err2 := st.ProcessingOrders()
		if err1 == nil && err2 == nil && len(zs)+len(os) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Errorf("still unfinished 15 s after the chaos: %d validations, %d issuances", len(zs), len(os))
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	var report, served []string
	for i := range renewals {
		report = append(report, fmt.Sprint(renewals[i].Load()))
		if renewals[i].Load() < 3 {
			t.Errorf("client %d renewed %d times, want at least 3", i, renewals[i].Load())
		}
	}
	for i := range balancer.served {
		served = append(served, fmt.Sprint(balancer.served[i].Load()))
		if balancer.served[i].Load() == 0 {
			t.Errorf("replica %d served nothing", i)
		}
	}
	t.Logf("3 replicas, %d SIGKILLs; renewals per client: %v; expired certificates held: %d; requests served per replica: %v",
		kills, report, expired.Load(), served)
}

func intermediates(c *ca.CA) *x509.CertPool {
	p := x509.NewCertPool()
	for _, i := range c.Issuers() {
		p.AddCert(i)
	}
	return p
}
