package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/store"
)

func registered(t *testing.T, e *env) (*xacme.Client, *raw) {
	t.Helper()
	c := e.client()
	if _, err := c.Register(context.Background(), &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	acct, err := c.GetReg(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	return c, &raw{e: e, key: c.Key, kid: acct.URI}
}

// Final review, Critical 1: a crash after an order is marked "processing"
// (and before it is "valid") must not wedge it. The CSR is stored with
// the transition, and a restart finishes the issuance.
func TestProcessingOrderFinishesAfterRestart(t *testing.T) {
	resp := &responder{answers: map[string]string{}}
	n := newNode(t, time.Hour, resp)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &xacme.Client{Key: k, DirectoryURL: n.o.BaseURL + "/directory"}
	ctx := context.Background()
	if _, err := c.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	o, err := obtainReady(ctx, c, resp, "crash.test")
	if err != nil {
		t.Fatal(err)
	}
	n.kill()
	// The state a SIGKILL right after the "processing" write leaves behind.
	st, err := store.Open(n.dir + "/store")
	if err != nil {
		t.Fatal(err)
	}
	id := o.URI[strings.LastIndex(o.URI, "/")+1:]
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"crash.test"}}, key)
	if err := st.UpdateOrder(id, func(o *store.Order) error { o.Status, o.CSR = store.StatusProcessing, csr; return nil }); err != nil {
		t.Fatal(err)
	}
	n.start()
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	got, err := c.WaitOrder(wctx, o.URI)
	if err != nil || got.Status != xacme.StatusValid || got.CertURL == "" {
		t.Fatalf("an order caught in processing must be finished after a restart: %+v %v", got, err)
	}
}

// obtainReady drives an order to "ready" without finalizing it.
func obtainReady(ctx context.Context, c *xacme.Client, resp *responder, name string) (*xacme.Order, error) {
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs(name))
	if err != nil {
		return nil, err
	}
	for _, u := range o.AuthzURLs {
		z, err := c.GetAuthorization(ctx, u)
		if err != nil {
			return nil, err
		}
		ka, _ := c.HTTP01ChallengeResponse(z.Challenges[0].Token)
		resp.set(z.Challenges[0].Token, ka)
		if _, err := c.Accept(ctx, z.Challenges[0]); err != nil {
			return nil, err
		}
		if _, err := c.WaitAuthorization(ctx, u); err != nil {
			return nil, err
		}
	}
	return c.WaitOrder(ctx, o.URI)
}

// Final review, Important 5: the validity window can never exceed the
// maximum lifetime, whichever of notBefore / notAfter the client sets.
func TestValidityWindowBounds(t *testing.T) {
	e := newEnv(t)
	_, r := registered(t, e)
	now := time.Now()
	week := 7 * 24 * time.Hour
	for name, body := range map[string]string{
		"window longer than the max": `{"identifiers":[{"type":"dns","value":"a.test"}],"notBefore":"` + now.Add(-59*time.Minute).Format(time.RFC3339) + `","notAfter":"` + now.Add(week-time.Minute).Format(time.RFC3339) + `"}`,
		"notBefore far ahead":        `{"identifiers":[{"type":"dns","value":"a.test"}],"notBefore":"` + now.Add(week-time.Minute).Format(time.RFC3339) + `"}`,
		"notBefore after notAfter":   `{"identifiers":[{"type":"dns","value":"a.test"}],"notBefore":"` + now.Add(2*time.Hour).Format(time.RFC3339) + `","notAfter":"` + now.Add(time.Hour).Format(time.RFC3339) + `"}`,
	} {
		_, m, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(body))
		if got, _ := m["type"].(string); got != "urn:ietf:params:acme:error:malformed" {
			t.Errorf("%s: problem %q, want malformed", name, got)
		}
	}
}

// Final review minors: expiry is enforced on use; a challenge needs "{}".
func TestExpiredOrderUnusableAndChallengePayload(t *testing.T) {
	e := newEnv(t)
	c, r := registered(t, e)
	ctx := context.Background()
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs("a.test"))
	if err != nil {
		t.Fatal(err)
	}
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	code, _, _ := r.post(z.Challenges[0].URI, r.nonce(), nil, []byte(`not json`))
	if code != http.StatusBadRequest {
		t.Errorf("a challenge POST with a non-JSON payload: status %d, want 400", code)
	}
	e.acme.o.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if code, _, _ := r.post(o.URI, r.nonce(), nil, nil); code != http.StatusNotFound {
		t.Errorf("an expired order must be gone even before the sweep: status %d", code)
	}
}

// Final review minors: ARI tells a revoked certificate to renew now; long
// first names do not produce an over-long CN.
func TestARIRevokedAndLongCN(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	long := strings.Repeat("a", 60) + ".example.test" // 73 characters, over ub-common-name (64)
	o := e.authorize(c, long)
	ders, _, err := c.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, long), true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(ders[0])
	if len(leaf.Subject.CommonName) > 64 {
		t.Errorf("CN of %d characters", len(leaf.Subject.CommonName))
	}
	if err := c.RevokeCert(context.Background(), nil, ders[0], xacme.CRLReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(e.srv.URL + "/acme/renewal-info/" + ca.CertID(leaf))
	if err != nil {
		t.Fatal(err)
	}
	var ri struct {
		W struct{ Start, End time.Time } `json:"suggestedWindow"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&ri)
	_ = resp.Body.Close()
	if !ri.W.End.Before(time.Now()) {
		t.Errorf("a revoked certificate's window must be in the past (renew now): %+v", ri.W)
	}
}

var _ = base64.RawURLEncoding

// Final review, Important 4: the validator only ever requests the
// challenge path (a redirect elsewhere is refused), and the requester does
// not learn internal addresses or raw network errors.
func TestHTTP01RedirectPathAndGenericErrors(t *testing.T) {
	e := newEnv(t)
	var sawAdmin bool
	e.resp.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			sawAdmin = true
		}
		http.Redirect(w, r, "http://payments.internal/admin?id=42", http.StatusFound)
	}
	c, _ := registered(t, e)
	if detail := failValidation(t, e, c, "a.test"); strings.Contains(detail, "admin") || strings.Contains(detail, "payments") {
		t.Errorf("the error leaks the redirect target: %q", detail)
	}
	if sawAdmin {
		t.Error("a redirect off the challenge path must not be followed")
	}

	closed := newEnv(t)
	closed.acme.o.HTTP01Address = "127.0.0.1:1"
	c2, _ := registered(t, closed)
	if detail := failValidation(t, closed, c2, "b.test"); strings.Contains(detail, "127.0.0.1") || strings.Contains(detail, "dial") {
		t.Errorf("the error leaks the network detail: %q", detail)
	}
}

// failValidation runs a challenge that must fail and returns its error detail.
func failValidation(t *testing.T, e *env, c *xacme.Client, name string) string {
	t.Helper()
	ctx := context.Background()
	o, err := c.AuthorizeOrder(ctx, xacme.DomainIDs(name))
	if err != nil {
		t.Fatal(err)
	}
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	if _, err := c.Accept(ctx, z.Challenges[0]); err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err = c.WaitAuthorization(wctx, o.AuthzURLs[0])
	if err == nil {
		t.Fatal("the validation must fail")
	}
	got, _ := c.GetOrder(ctx, o.URI)
	if got == nil || got.Status != xacme.StatusInvalid {
		t.Errorf("the order must be invalid after a failed validation: %+v", got)
	}
	return err.Error()
}

// Review Focus 4: a responder that never answers is cut off by the
// validation timeout and fails the challenge.
func TestHTTP01SlowServer(t *testing.T) {
	e := newEnv(t)
	e.acme.validateTimeout = 500 * time.Millisecond
	release := make(chan struct{})
	defer close(release)
	e.resp.handler = func(w http.ResponseWriter, r *http.Request) { <-release }
	c, _ := registered(t, e)
	start := time.Now()
	failValidation(t, e, c, "slow.test")
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("a stalled responder took %v to fail", d)
	}
}

// RFC 8555 §7.5.2 authorization deactivation; §7.3.2 account contacts;
// §7.1.2.1 orders list is POST-as-GET.
func TestAuthzDeactivationAndAccountRules(t *testing.T) {
	e := newEnv(t)
	c, r := registered(t, e)
	ctx := context.Background()
	o, _ := c.AuthorizeOrder(ctx, xacme.DomainIDs("a.test"))
	if err := c.RevokeAuthorization(ctx, o.AuthzURLs[0]); err != nil {
		t.Fatalf("authorization deactivation: %v", err)
	}
	if got, _ := c.GetOrder(ctx, o.URI); got.Status != xacme.StatusInvalid {
		t.Errorf("an order with a deactivated authorization is %q, want invalid", got.Status)
	}
	_, m, _ := r.post(r.kid, r.nonce(), nil, []byte(`{"contact":["tel:+1555"]}`))
	wantProblem(t, m, "unsupportedContact")
	_, m, _ = r.post(r.kid+"/orders", r.nonce(), nil, []byte(`{}`))
	wantProblem(t, m, "malformed")
}

// Final review minors: nonces are minted for POST responses and newNonce
// only, the set stays bounded cheaply, and alg mismatches name the
// supported algorithms.
func TestNoncesAndAlgorithmProblem(t *testing.T) {
	e := newEnv(t)
	resp, _ := http.Get(e.srv.URL + "/directory")
	_ = resp.Body.Close()
	if resp.Header.Get("Replay-Nonce") != "" {
		t.Error("a GET of the directory must not mint a nonce")
	}
	n := &nonces{live: map[string]time.Time{}, max: 100}
	for range 1000 {
		n.Issue()
	}
	if len(n.live) > 100 {
		t.Errorf("%d live nonces, max 100", len(n.live))
	}
	n.live["old"] = time.Now().Add(-2 * nonceTTL)
	n.Purge()
	if _, ok := n.live["old"]; ok {
		t.Error("purge must drop expired nonces")
	}

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r := &raw{e: e, key: k}
	_, m, _ := r.post(e.srv.URL+"/acme/new-account", r.nonce(), map[string]any{"alg": "ES384"}, []byte(`{}`)) // a P-256 key
	wantProblem(t, m, "badSignatureAlgorithm")
	if algs, _ := m["algorithms"].([]any); len(algs) == 0 {
		t.Errorf("badSignatureAlgorithm must list the supported algorithms: %v", m)
	}
}
