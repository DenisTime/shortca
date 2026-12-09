package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/jose"
	"github.com/DenisTime/shortca/internal/store"
)

// responder answers HTTP-01 challenges for any host, the way an ingress
// would; the CA reaches it through Options.HTTP01Address.
type responder struct {
	mu      sync.Mutex
	answers map[string]string
	handler http.HandlerFunc // overrides answers when set (hostile responders)
}

func (r *responder) set(token, keyAuth string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[token] = keyAuth
}

func (r *responder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	h := r.handler
	r.mu.Unlock()
	if h != nil {
		h(w, req)
		return
	}
	token := strings.TrimPrefix(req.URL.Path, "/.well-known/acme-challenge/")
	r.mu.Lock()
	a, ok := r.answers[token]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}
	_, _ = io.WriteString(w, a)
}

type env struct {
	t     *testing.T
	srv   *httptest.Server
	acme  *Server
	ca    *ca.CA
	resp  *responder
	clock *testClock
	dns   *dnsServer // when the test uses one
}

// testClock is the server's clock in tests: real time plus an offset a test
// may move. Atomic, because the server's background loops read it too.
type testClock struct{ off atomic.Int64 }

func (c *testClock) Now() time.Time        { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *testClock) set(off time.Duration) { c.off.Store(int64(off)) }

const lifetime = 6 * time.Hour

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	c, err := ca.Load(dir+"/ca", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir + "/store")
	if err != nil {
		t.Fatal(err)
	}
	resp := &responder{answers: map[string]string{}}
	rs := httptest.NewServer(resp)
	t.Cleanup(rs.Close)
	e := &env{t: t, ca: c, resp: resp}
	e.srv = httptest.NewUnstartedServer(nil)
	e.srv.Start()
	e.clock = &testClock{}
	e.acme = New(c, st, Options{BaseURL: e.srv.URL, Lifetime: lifetime, MaxLifetime: 7 * 24 * time.Hour,
		HTTP01Address: rs.Listener.Addr().String(), Now: e.clock.Now})
	e.srv.Config.Handler = e.acme
	t.Cleanup(func() { e.srv.Close(); e.acme.Close() })
	return e
}

func (e *env) client() *xacme.Client {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &xacme.Client{Key: k, DirectoryURL: e.srv.URL + "/directory"}
}

// authorize registers c and drives an order for names to "ready".
func (e *env) authorize(c *xacme.Client, names ...string) *xacme.Order {
	e.t.Helper()
	ctx := context.Background()
	if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil && !errors.Is(err, xacme.ErrAccountAlreadyExists) {
		e.t.Fatal(err)
	}
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs(names...))
	if err != nil {
		e.t.Fatal(err)
	}
	for _, u := range o.AuthzURLs {
		z, err := c.GetAuthorization(ctx, u)
		if err != nil {
			e.t.Fatal(err)
		}
		var chal *xacme.Challenge
		for _, ch := range z.Challenges {
			if ch.Type == "http-01" {
				chal = ch
			}
		}
		ka, _ := c.HTTP01ChallengeResponse(chal.Token)
		e.resp.set(chal.Token, ka)
		if _, err := c.Accept(ctx, chal); err != nil {
			e.t.Fatal(err)
		}
		if _, err := c.WaitAuthorization(ctx, u); err != nil {
			e.t.Fatal(err)
		}
	}
	o, err = c.WaitOrder(ctx, o.URI)
	if err != nil {
		e.t.Fatal(err)
	}
	return o
}

func csrFor(t *testing.T, names ...string) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestFullFlowWithXCryptoACME(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	o := e.authorize(c, "a.test", "b.test")
	if o.Status != xacme.StatusReady {
		t.Fatalf("order status %q, want ready", o.Status)
	}
	ders, certURL, err := c.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, "a.test", "b.test"), true)
	if err != nil {
		t.Fatal(err)
	}
	if certURL == "" || len(ders) != 2 {
		t.Fatalf("cert URL %q, chain of %d", certURL, len(ders))
	}
	leaf, _ := x509.ParseCertificate(ders[0])
	inter, _ := x509.ParseCertificate(ders[1])
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(e.ca.Roots()[0])
	inters.AddCert(inter)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "b.test"}); err != nil {
		t.Fatalf("issued chain does not verify: %v", err)
	}
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != lifetime {
		t.Errorf("lifetime %v, want %v", got, lifetime)
	}
	if again, err := c.FetchCert(context.Background(), certURL, true); err != nil || !bytes.Equal(again[0], ders[0]) {
		t.Errorf("certificate download: %v", err)
	}
	// Registering again returns the same account.
	if _, err := c.Register(context.Background(), &xacme.Account{}, xacme.AcceptTOS); !errors.Is(err, xacme.ErrAccountAlreadyExists) {
		t.Errorf("second Register: %v, want ErrAccountAlreadyExists", err)
	}
	// ARI: unauthenticated GET, window inside the validity (before revocation:
	// a revoked certificate is told to renew now).
	resp, err := http.Get(e.srv.URL + "/acme/renewal-info/" + ca.CertID(leaf))
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("renewal-info: %v %v", err, resp)
	}
	var ri struct {
		W struct{ Start, End time.Time } `json:"suggestedWindow"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&ri)
	_ = resp.Body.Close()
	if !ri.W.Start.After(leaf.NotBefore) || !ri.W.End.Before(leaf.NotAfter) || !ri.W.Start.Before(ri.W.End) {
		t.Errorf("window %+v outside the validity", ri.W)
	}
	// Revocation by the ordering account.
	if err := c.RevokeCert(context.Background(), nil, ders[0], xacme.CRLReasonKeyCompromise); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	// x/crypto/acme turns alreadyRevoked into success, so check the
	// server's answer with a raw request signed by the same account.
	acct, err := c.GetReg(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	rr := &raw{e: e, key: c.Key, kid: acct.URI}
	_, m, _ := rr.post(e.srv.URL+"/acme/revoke-cert", rr.nonce(), nil,
		[]byte(`{"certificate":"`+base64.RawURLEncoding.EncodeToString(ders[0])+`"}`))
	wantProblem(t, m, "alreadyRevoked")
}

// raw sends hand-signed JWS requests, for the paths a well-behaved client
// never takes.
type raw struct {
	e   *env
	key crypto.Signer
	kid string
}

func (r *raw) nonce() string {
	resp, err := http.Head(r.e.srv.URL + "/acme/new-nonce")
	if err != nil {
		r.e.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.Header.Get("Replay-Nonce")
}

func (r *raw) post(url, nonce string, hdr map[string]any, payload []byte) (int, map[string]any, http.Header) {
	r.e.t.Helper()
	h := map[string]any{"alg": "ES256", "nonce": nonce, "url": url}
	if r.kid != "" {
		h["kid"] = r.kid
	} else {
		jwk, _ := jose.MarshalJWK(r.key.Public())
		h["jwk"] = jwk
	}
	for k, v := range hdr {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	ph, _ := json.Marshal(h)
	b64 := base64.RawURLEncoding
	p, pl := b64.EncodeToString(ph), b64.EncodeToString(payload)
	d := sha256.Sum256([]byte(p + "." + pl))
	rr, ss, _ := ecdsa.Sign(rand.Reader, r.key.(*ecdsa.PrivateKey), d[:])
	sig := append(rr.FillBytes(make([]byte, 32)), ss.FillBytes(make([]byte, 32))...)
	body, _ := json.Marshal(map[string]string{"protected": p, "payload": pl, "signature": b64.EncodeToString(sig)})
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m, resp.Header
}

func wantProblem(t *testing.T, m map[string]any, want string) {
	t.Helper()
	if got, _ := m["type"].(string); got != "urn:ietf:params:acme:error:"+want {
		t.Errorf("problem type %q, want %s (%v)", got, want, m["detail"])
	}
}

// Review Focus 1.
func TestJWSRejections(t *testing.T) {
	e := newEnv(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r := &raw{e: e, key: k}
	newAcct := e.srv.URL + "/acme/new-account"
	n := r.nonce()
	code, _, hdr := r.post(newAcct, n, nil, []byte(`{"termsOfServiceAgreed":true}`))
	if code != 201 || hdr.Get("Location") == "" {
		t.Fatalf("new-account: %d", code)
	}
	r.kid = hdr.Get("Location")

	// Replayed nonce.
	code, m, hdr := r.post(e.srv.URL+"/acme/new-order", n, nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`))
	if code != 400 || hdr.Get("Replay-Nonce") == "" {
		t.Errorf("replayed nonce: %d, nonce %q", code, hdr.Get("Replay-Nonce"))
	}
	wantProblem(t, m, "badNonce")

	// url header for another endpoint.
	_, m, _ = r.post(e.srv.URL+"/acme/new-order", r.nonce(), map[string]any{"url": e.srv.URL + "/acme/revoke-cert"}, []byte(`{}`))
	wantProblem(t, m, "unauthorized")

	// jwk on an endpoint that needs kid.
	_, m, _ = r.post(e.srv.URL+"/acme/new-order", r.nonce(), map[string]any{"kid": nil, "jwk": json.RawMessage(`{"kty":"EC"}`)}, []byte(`{}`))
	wantProblem(t, m, "malformed")

	// kid on new-account.
	_, m, _ = r.post(newAcct, r.nonce(), nil, []byte(`{}`))
	wantProblem(t, m, "malformed")

	// Unknown account.
	_, m, _ = r.post(e.srv.URL+"/acme/new-order", r.nonce(), map[string]any{"kid": e.srv.URL + "/acme/acct/nope"}, []byte(`{}`))
	wantProblem(t, m, "accountDoesNotExist")

	// Finalize before the order is ready.
	code, m, _ = r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`))
	if code != 201 {
		t.Fatalf("new-order: %d %v", code, m)
	}
	fin, _ := m["finalize"].(string)
	csr := base64.RawURLEncoding.EncodeToString(csrFor(t, "a.test"))
	_, m, _ = r.post(fin, r.nonce(), nil, []byte(`{"csr":"`+csr+`"}`))
	wantProblem(t, m, "orderNotReady")

	// A wildcard directly over a single label is refused.
	_, m, _ = r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"*.test"}]}`))
	wantProblem(t, m, "rejectedIdentifier")
	_, m, _ = r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"ip","value":"10.0.0.1"}]}`))
	wantProblem(t, m, "unsupportedIdentifier")
	// An IP address or a numeric TLD is not a DNS name, whatever the type says.
	for _, v := range []string{"10.0.0.1", "169.254.169.254", "app.123"} {
		_, m, _ = r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"`+v+`"}]}`))
		wantProblem(t, m, "rejectedIdentifier")
	}
}

func TestBadCSRRejected(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	o := e.authorize(c, "a.test")
	_, _, err := c.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, "a.test", "evil.test"), true)
	if err == nil || !strings.Contains(err.Error(), "badCSR") {
		t.Fatalf("extra name in the CSR: %v, want badCSR", err)
	}
}

// Review Focus 4.
func TestHTTP01Failures(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"wrong body":    func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "nope") },
		"404":           http.NotFound,
		"2 MB body":     func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, 2<<20)) },
		"redirect loop": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.Path, http.StatusFound) },
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.resp.handler = h
			c := e.client()
			ctx := context.Background()
			if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
				t.Fatal(err)
			}
			o, _ := c.AuthorizeOrder(ctx, xacme.DomainIDs("a.test"))
			z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
			for _, ch := range z.Challenges {
				if ch.Type == "http-01" {
					if _, err := c.Accept(ctx, ch); err != nil {
						t.Fatal(err)
					}
				}
			}
			wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if _, err := c.WaitAuthorization(wctx, o.AuthzURLs[0]); err == nil {
				t.Fatal("authorization must fail")
			}
			if got, _ := c.GetOrder(ctx, o.URI); got.Status != xacme.StatusInvalid {
				t.Errorf("order status %q, want invalid", got.Status)
			}
		})
	}
}

func TestDirectoryAndNonce(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.srv.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&d)
	_ = resp.Body.Close()
	for _, k := range []string{"newNonce", "newAccount", "newOrder", "revokeCert", "renewalInfo"} {
		if _, ok := d[k]; !ok {
			t.Errorf("directory lacks %s", k)
		}
	}
	a, b := (&raw{e: e}).nonce(), (&raw{e: e}).nonce()
	if a == "" || a == b {
		t.Errorf("nonces must be fresh: %q %q", a, b)
	}
}

// RFC 8555 §8.3: redirects are followed only to port 80 (http here); another
// port would turn the validator into a port scanner. The responder serves
// the right answer on :8080, so only the port rule can make this fail.
func TestRedirectToAnotherPortRejected(t *testing.T) {
	e := newEnv(t)
	e.resp.handler = func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.Host, ":8080") {
			http.Redirect(w, r, "http://"+r.Host+":8080"+r.URL.Path, http.StatusFound)
			return
		}
		token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		e.resp.mu.Lock()
		a := e.resp.answers[token]
		e.resp.mu.Unlock()
		_, _ = io.WriteString(w, a)
	}
	c := e.client()
	ctx := context.Background()
	if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	o, _ := c.AuthorizeOrder(ctx, xacme.DomainIDs("a.test"))
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	ch := z.Challenges[0]
	ka, _ := c.HTTP01ChallengeResponse(ch.Token)
	e.resp.set(ch.Token, ka)
	if _, err := c.Accept(ctx, ch); err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := c.WaitAuthorization(wctx, o.AuthzURLs[0]); err == nil {
		t.Fatal("a redirect to port 8080 must not be followed")
	}
	if got, _ := c.GetOrder(ctx, o.URI); got == nil || got.Status != xacme.StatusInvalid {
		t.Errorf("the order must be invalid after the refused redirect: %+v", got)
	}
}

// Security review: an account cannot open unbounded orders. The
// check is a raw request: x/crypto/acme retries 429s indefinitely.
func TestPendingOrderLimit(t *testing.T) {
	e := newEnv(t)
	e.acme.o.MaxOrdersPerAccount = 3
	c := e.client()
	ctx := context.Background()
	if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err := c.AuthorizeOrder(ctx, xacme.DomainIDs(fmt.Sprintf("n%d.test", i))); err != nil {
			t.Fatal(err)
		}
	}
	acct, err := c.GetReg(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	r := &raw{e: e, key: c.Key, kid: acct.URI}
	code, m, hdr := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"n4.test"}]}`))
	if code != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		t.Fatalf("a 4th pending order: status %d, Retry-After %q", code, hdr.Get("Retry-After"))
	}
	wantProblem(t, m, "rateLimited")
}

// Automated security review: global caps bound total state, so unlimited
// free accounts cannot bypass the per-account cap.
func TestGlobalLimits(t *testing.T) {
	e := newEnv(t)
	e.acme.o.MaxTotalOrders = 1
	e.acme.o.MaxAccounts = 2
	_, r1 := registered(t, e)
	_, r2 := registered(t, e)
	if code, _, _ := r1.post(e.srv.URL+"/acme/new-order", r1.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`)); code != 201 {
		t.Fatalf("first order: %d", code)
	}
	_, m, _ := r2.post(e.srv.URL+"/acme/new-order", r2.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"b.test"}]}`))
	wantProblem(t, m, "rateLimited")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r3 := &raw{e: e, key: k}
	_, m, _ = r3.post(e.srv.URL+"/acme/new-account", r3.nonce(), nil, []byte(`{"termsOfServiceAgreed":true}`))
	wantProblem(t, m, "rateLimited")
}

// New accounts are rate limited (a global token bucket) besides the cap;
// an existing key finding its account is not.
func TestAccountCreationRateLimited(t *testing.T) {
	e := newEnv(t)
	e.acme.o.AccountsPerMinute = 2
	var first *raw
	for i := range 3 {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		r := &raw{e: e, key: k}
		code, m, hdr := r.post(e.srv.URL+"/acme/new-account", r.nonce(), nil, []byte(`{"termsOfServiceAgreed":true}`))
		switch {
		case i < 2 && code != http.StatusCreated:
			t.Fatalf("account %d: %d %v", i, code, m)
		case i == 2:
			wantProblem(t, m, "rateLimited")
			if hdr.Get("Retry-After") == "" {
				t.Error("rateLimited needs Retry-After")
			}
		}
		if i == 0 {
			first = r
		}
	}
	if code, m, _ := first.post(e.srv.URL+"/acme/new-account", first.nonce(), nil, []byte(`{"termsOfServiceAgreed":true}`)); code != http.StatusOK {
		t.Fatalf("an existing key must find its account despite the limit: %d %v", code, m)
	}
}

// Review Focus 5: a pruned certificate is a 404, not a 500.
func TestPrunedCertificateIs404(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	o := e.authorize(c, "a.test")
	_, certURL, err := c.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, "a.test"), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.acme.st.PruneCerts(time.Now().Add(30 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, err = c.FetchCert(context.Background(), certURL, true)
	var ae *xacme.Error
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusNotFound {
		t.Fatalf("download after pruning: %v, want 404", err)
	}
}

// Final review, Important 1: the sweep prunes with the retention the right
// way round: a live certificate survives it, and one past its retention
// does not.
func TestSweepPrunesOnlyPastRetention(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	o := e.authorize(c, "a.test")
	ders, certURL, err := c.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, "a.test"), true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(ders[0])
	e.acme.sweepOnce(time.Now())
	if _, err := c.FetchCert(context.Background(), certURL, true); err != nil {
		t.Fatalf("a live certificate must survive a sweep: %v", err)
	}
	e.acme.sweepOnce(leaf.NotAfter.Add(e.acme.o.CertRetention - time.Hour))
	if _, err := c.FetchCert(context.Background(), certURL, true); err != nil {
		t.Fatalf("a certificate inside its retention must survive a sweep: %v", err)
	}
	e.acme.sweepOnce(leaf.NotAfter.Add(e.acme.o.CertRetention + 2*time.Hour))
	if _, err := c.FetchCert(context.Background(), certURL, true); err == nil {
		t.Fatal("a certificate past its retention must be pruned")
	}
}
