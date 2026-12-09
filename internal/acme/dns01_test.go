package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/jose"
	"github.com/DenisTime/shortca/internal/store"
)

// postGet fetches a resource with POST-as-GET.
func (r *raw) postGet(url string) map[string]any {
	r.e.t.Helper()
	code, m, _ := r.post(url, r.nonce(), nil, nil)
	if code != http.StatusOK {
		r.e.t.Fatalf("POST-as-GET %s: %d %v", url, code, m)
	}
	return m
}

func challengeTypes(z map[string]any) []string {
	var out []string
	for _, c := range z["challenges"].([]any) {
		out = append(out, c.(map[string]any)["type"].(string))
	}
	slices.Sort(out)
	return out
}

// RFC 8555 §7.1.3: a wildcard identifier is authorized as its base name
// with "wildcard": true, and only dns-01 can prove it.
func TestWildcardOrderShape(t *testing.T) {
	e := newEnv(t)
	_, r := registered(t, e)
	code, o, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil,
		[]byte(`{"identifiers":[{"type":"dns","value":"*.w.test"},{"type":"dns","value":"w.test"}]}`))
	if code != http.StatusCreated {
		t.Fatalf("new-order: %d %v", code, o)
	}
	authzs := o["authorizations"].([]any)
	if len(authzs) != 2 {
		t.Fatalf("%d authorizations, want 2", len(authzs))
	}
	var wild, plain int
	for _, u := range authzs {
		z := r.postGet(u.(string))
		if v := z["identifier"].(map[string]any)["value"]; v != "w.test" {
			t.Errorf("authorization identifier %v, want the base name w.test", v)
		}
		switch z["wildcard"] {
		case true:
			wild++
			if got := challengeTypes(z); !slices.Equal(got, []string{"dns-01"}) {
				t.Errorf("wildcard challenges %v, want dns-01 only", got)
			}
		default:
			plain++
			if got := challengeTypes(z); !slices.Equal(got, []string{"dns-01", "http-01"}) {
				t.Errorf("challenges %v, want dns-01 and http-01", got)
			}
		}
	}
	if wild != 1 || plain != 1 {
		t.Errorf("wildcard %d, plain %d; want one each", wild, plain)
	}
}

func TestWildcardRules(t *testing.T) {
	e := newEnv(t)
	_, r := registered(t, e)
	for _, v := range []string{"*.test", "a.*.b.test", "*.*.b.test", "*", "*w.test"} {
		_, m, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"`+v+`"}]}`))
		if typ, _ := m["type"].(string); typ != "urn:ietf:params:acme:error:rejectedIdentifier" {
			t.Errorf("%q: problem %q, want rejectedIdentifier", v, typ)
		}
	}
}

// Review Focus 1: an authorization runs one validation at a time; a second
// challenge posted while the first is processing stays pending.
func TestOneValidationPerAuthorization(t *testing.T) {
	e := newEnv(t)
	release := make(chan struct{})
	defer close(release)
	e.resp.handler = func(w http.ResponseWriter, r *http.Request) { <-release }
	_, r := registered(t, e)
	_, o, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`))
	z := r.postGet(o["authorizations"].([]any)[0].(string))
	urls := map[string]string{}
	for _, c := range z["challenges"].([]any) {
		m := c.(map[string]any)
		urls[m["type"].(string)] = m["url"].(string)
	}
	if _, m, _ := r.post(urls["http-01"], r.nonce(), nil, []byte(`{}`)); m["status"] != "processing" {
		t.Fatalf("http-01: %v", m)
	}
	time.Sleep(100 * time.Millisecond)
	if _, m, _ := r.post(urls["dns-01"], r.nonce(), nil, []byte(`{}`)); m["status"] != "pending" {
		t.Fatalf("dns-01 while http-01 is processing: %v, want pending", m)
	}
}

// dnsEnv is an env whose dns-01 lookups go to an in-process DNS server.
func dnsEnv(t *testing.T) (*env, *dnsServer) {
	e := newEnv(t)
	d := newDNSServer(t)
	e.acme.o.DNSResolver = d.addr
	return e, d
}

// dnsAuthorize proves every authorization of an order with dns-01.
func dnsAuthorize(t *testing.T, c *xacme.Client, d *dnsServer, names ...string) *xacme.Order {
	t.Helper()
	ctx := context.Background()
	if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil && !errors.Is(err, xacme.ErrAccountAlreadyExists) {
		t.Fatal(err)
	}
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs(names...))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range o.AuthzURLs {
		z, err := c.GetAuthorization(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		for _, ch := range z.Challenges {
			if ch.Type != "dns-01" {
				continue
			}
			rec, _ := c.DNS01ChallengeRecord(ch.Token)
			d.setTXT("_acme-challenge."+z.Identifier.Value+".", rec)
			if _, err := c.Accept(ctx, ch); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.WaitAuthorization(ctx, u); err != nil {
			t.Fatalf("dns-01 for %s: %v", z.Identifier.Value, err)
		}
	}
	if o, err = c.WaitOrder(ctx, o.URI); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestDNS01WildcardWithXCryptoACME(t *testing.T) {
	e, d := dnsEnv(t)
	c := e.client()
	o := dnsAuthorize(t, c, d, "*.w.test")
	ders, _, err := c.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, "*.w.test"), true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(ders[0])
	inter, _ := x509.ParseCertificate(ders[1])
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(e.ca.Roots()[0])
	inters.AddCert(inter)
	if !slices.Equal(leaf.DNSNames, []string{"*.w.test"}) {
		t.Fatalf("DNSNames %v", leaf.DNSNames)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "api.w.test"}); err != nil {
		t.Fatalf("the wildcard must verify for api.w.test: %v", err)
	}
}

// Review Focus 3: any matching record validates; a record's strings are
// concatenated; a CNAME is followed.
func TestDNS01Records(t *testing.T) {
	for name, publish := range map[string]func(d *dnsServer, rec string){
		"stale and right": func(d *dnsServer, rec string) { d.setTXT("_acme-challenge.r.test.", "stale-value", rec) },
		"split strings":   func(d *dnsServer, rec string) { d.setTXT("_acme-challenge.r.test.", rec[:10]+"\x00"+rec[10:]) },
		"cname chain in one answer (a recursive resolver)": func(d *dnsServer, rec string) {
			d.setCNAME("_acme-challenge.r.test.", "r.test.validation.example.")
			d.setTXT("r.test.validation.example.", rec)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, d := dnsEnv(t)
			c, _ := registered(t, e)
			ctx := context.Background()
			o, _ := c.AuthorizeOrder(ctx, xacme.DomainIDs("r.test"))
			z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
			for _, ch := range z.Challenges {
				if ch.Type == "dns-01" {
					rec, _ := c.DNS01ChallengeRecord(ch.Token)
					publish(d, rec)
					if _, err := c.Accept(ctx, ch); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := c.WaitAuthorization(ctx, o.AuthzURLs[0]); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Review Focus 5: failures are bounded and coarse.
func TestDNS01Failures(t *testing.T) {
	for name, setup := range map[string]func(d *dnsServer){
		"wrong value": func(d *dnsServer) { d.setTXT("_acme-challenge.f.test.", "not-it") },
		"nxdomain":    func(d *dnsServer) {},
		"stalled":     func(d *dnsServer) { d.setStall(true) },
	} {
		t.Run(name, func(t *testing.T) {
			e, d := dnsEnv(t)
			e.acme.validateTimeout = 500 * time.Millisecond
			setup(d)
			c, _ := registered(t, e)
			ctx := context.Background()
			o, _ := c.AuthorizeOrder(ctx, xacme.DomainIDs("f.test"))
			z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
			for _, ch := range z.Challenges {
				if ch.Type == "dns-01" {
					if _, err := c.Accept(ctx, ch); err != nil {
						t.Fatal(err)
					}
				}
			}
			// Measured in the store, not through the client (x/crypto polls
			// once a second): the 500 ms validation timeout, not the
			// resolver's own retries (5 s each), must bound the lookup.
			start, id := time.Now(), o.AuthzURLs[0][strings.LastIndex(o.AuthzURLs[0], "/")+1:]
			for {
				if got, err := e.acme.st.Authz(id); err == nil && got.Status != store.StatusPending {
					break
				}
				if time.Since(start) > 4*time.Second {
					t.Fatalf("still pending after %v: the validation timeout does not bound the lookup", time.Since(start))
				}
				time.Sleep(10 * time.Millisecond)
			}
			wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			_, err := c.WaitAuthorization(wctx, o.AuthzURLs[0])
			if err == nil {
				t.Fatal("the validation must fail")
			}
			if msg := err.Error(); strings.Contains(msg, "127.0.0.1") || strings.Contains(msg, "lookup") {
				t.Errorf("the error leaks resolver details: %q", msg)
			}
			if got, _ := c.GetOrder(ctx, o.URI); got.Status != xacme.StatusInvalid {
				t.Errorf("order %q, want invalid", got.Status)
			}
		})
	}
}

// Review Focus 4: an authorization for w.test does not cover *.w.test.
func TestWildcardRevocationNeedsWildcardAuthz(t *testing.T) {
	e, d := dnsEnv(t)
	owner := e.client()
	o := dnsAuthorize(t, owner, d, "*.w.test")
	ders, _, err := owner.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, "*.w.test"), true)
	if err != nil {
		t.Fatal(err)
	}
	plain := e.client()
	e.authorize(plain, "w.test")
	if err := plain.RevokeCert(context.Background(), nil, ders[0], xacme.CRLReasonUnspecified); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("an authorization for w.test revoked *.w.test: %v", err)
	}
	wild := e.client()
	dnsAuthorize(t, wild, d, "*.w.test")
	if err := wild.RevokeCert(context.Background(), nil, ders[0], xacme.CRLReasonUnspecified); err != nil {
		t.Fatalf("a wildcard authorization must cover the wildcard certificate: %v", err)
	}
}

// Final review, Important 1: a validation resumed after a restart runs the
// challenge's own type. A wildcard's dns-01 challenge left "processing"
// must be checked in DNS, never over HTTP, even when the HTTP responder
// would serve the key authorization.
func TestResumeValidatesByType(t *testing.T) {
	dir := t.TempDir()
	c, err := ca.Load(dir+"/ca", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir + "/store")
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk, _ := jose.MarshalJWK(k.Public())
	tp, _ := jose.Thumbprint(k.Public())
	acct, _, _ := st.CreateAccount(tp, jwk, nil, "", time.Now())
	z, _ := st.NewAuthz(store.Authz{AccountID: acct.ID, Identifier: "w.test", Wildcard: true, Status: store.StatusPending,
		Expires: time.Now().Add(time.Hour), Challenges: []store.Challenge{{Type: "dns-01", Token: "tok-dns", Status: store.StatusProcessing}}})
	keyAuth, _ := jose.KeyAuthorization("tok-dns", k.Public())

	resp := &responder{answers: map[string]string{"tok-dns": keyAuth}} // HTTP would pass
	rs := httptest.NewServer(resp)
	defer rs.Close()
	d := newDNSServer(t) // DNS has no record: the only correct outcome is invalid
	srv := New(c, st, Options{BaseURL: "http://unused", HTTP01Address: rs.Listener.Addr().String(), DNSResolver: d.addr})
	defer srv.Close()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, _ := st.Authz(z.ID)
		if got.Status != store.StatusPending {
			if got.Status != store.StatusInvalid {
				t.Fatalf("resumed wildcard authorization is %q: it was validated over HTTP", got.Status)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the resumed validation never finished")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Final review (re-graded): a validation result that arrives after the
// client deactivated the authorization must not bring it back.
func TestLateResultDoesNotReviveDeactivatedAuthz(t *testing.T) {
	e := newEnv(t)
	release := make(chan struct{})
	c, r := registered(t, e)
	ctx := context.Background()
	o, _ := c.AuthorizeOrder(ctx, xacme.DomainIDs("late.test"))
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	var ch *xacme.Challenge
	for _, x := range z.Challenges {
		if x.Type == "http-01" {
			ch = x
		}
	}
	ka, _ := c.HTTP01ChallengeResponse(ch.Token)
	e.resp.handler = func(w http.ResponseWriter, _ *http.Request) { <-release; _, _ = w.Write([]byte(ka)) }
	if _, err := c.Accept(ctx, ch); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, m, _ := r.post(o.AuthzURLs[0], r.nonce(), nil, []byte(`{"status":"deactivated"}`)); m["status"] != "deactivated" {
		t.Fatalf("deactivate: %v", m)
	}
	close(release)
	time.Sleep(500 * time.Millisecond)
	if got := r.postGet(o.AuthzURLs[0]); got["status"] != "deactivated" {
		t.Fatalf("a late validation result revived the deactivated authorization: %v", got["status"])
	}
}

// syncBuffer is a log sink the validation goroutines can write to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// dnsChallenge orders name, posts its dns-01 challenge and waits for the
// authorization to settle; it returns the order and the WaitAuthorization error.
func dnsChallenge(t *testing.T, e *env, name string) (*xacme.Order, error) {
	t.Helper()
	c, _ := registered(t, e)
	ctx := context.Background()
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs(name))
	if err != nil {
		t.Fatal(err)
	}
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	for _, ch := range z.Challenges {
		if ch.Type == "dns-01" {
			rec, _ := c.DNS01ChallengeRecord(ch.Token)
			e.dns.setTXT("_acme-challenge."+z.Identifier.Value+".", rec)
			if _, err := c.Accept(ctx, ch); err != nil {
				t.Fatal(err)
			}
		}
	}
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err = c.WaitAuthorization(wctx, o.AuthzURLs[0])
	got, _ := c.GetOrder(ctx, o.URI)
	return got, err
}

// Final review minors: SERVFAIL fails the validation with a coarse error;
// a truncated UDP answer is retried over TCP; the logs carry the challenge
// type and the resolver that answered.
func TestDNS01ServfailTruncationAndLogs(t *testing.T) {
	var logs syncBuffer
	d := newDNSServer(t)
	st, _ := store.Open(t.TempDir())
	e := envOn(t, st, func(o *Options) {
		o.DNSResolver = d.addr
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	e.dns = d

	d.set(func(d *dnsServer) { d.servfail["_acme-challenge.sf.test."] = true })
	if _, err := dnsChallenge(t, e, "sf.test"); err == nil || !strings.Contains(err.Error(), "lookup") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("SERVFAIL: %v, want a coarse lookup failure", err)
	}
	if l := logs.String(); !strings.Contains(l, "type=dns-01") || !strings.Contains(l, d.addr) {
		t.Errorf("the validation log must name the challenge type and the resolver:\n%s", l)
	}

	d.set(func(d *dnsServer) { d.truncate["_acme-challenge.tc.test."] = true })
	if _, err := dnsChallenge(t, e, "tc.test"); err != nil {
		t.Errorf("a truncated answer must be retried over TCP: %v", err)
	}
	d.mu.Lock()
	used := d.tcpUsed
	d.mu.Unlock()
	if used == 0 {
		t.Error("the TCP retry never happened")
	}
}

// The reverse of TestOneValidationPerAuthorization: dns-01 first, then
// http-01 stays pending.
func TestOneValidationPerAuthorizationDNSFirst(t *testing.T) {
	d := newDNSServer(t)
	d.setStall(true)
	st, _ := store.Open(t.TempDir())
	e := envOn(t, st, func(o *Options) { o.DNSResolver = d.addr })
	_, r := registered(t, e)
	_, o, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`))
	z := r.postGet(o["authorizations"].([]any)[0].(string))
	urls := map[string]string{}
	for _, c := range z["challenges"].([]any) {
		m := c.(map[string]any)
		urls[m["type"].(string)] = m["url"].(string)
	}
	if _, m, _ := r.post(urls["dns-01"], r.nonce(), nil, []byte(`{}`)); m["status"] != "processing" {
		t.Fatalf("dns-01: %v", m)
	}
	if _, m, _ := r.post(urls["http-01"], r.nonce(), nil, []byte(`{}`)); m["status"] != "pending" {
		t.Fatalf("http-01 while dns-01 is processing: %v, want pending", m)
	}
}

// A failed wildcard authorization is named as the wildcard in the order.
func TestWildcardOrderErrorNamesWildcard(t *testing.T) {
	d := newDNSServer(t)
	st, _ := store.Open(t.TempDir())
	e := envOn(t, st, func(o *Options) { o.DNSResolver = d.addr })
	e.dns = d
	d.set(func(d *dnsServer) { d.servfail["_acme-challenge.w.test."] = true })
	o, _ := dnsChallenge(t, e, "*.w.test")
	if o == nil || o.Error == nil || !strings.Contains(o.Error.Detail, "*.w.test") {
		t.Fatalf("the order error must name *.w.test: %+v", o)
	}
}
