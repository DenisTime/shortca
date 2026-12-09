package acme

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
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

// faultyStore fails chosen writes, the way a database does when it goes
// away between two statements. Its error names a socket path, which must
// never reach a client.
type faultyStore struct {
	Store
	fail    sync.Map // method name -> error
	hold    chan struct{}
	lastPut atomic.Value // the serial of the last PutCert
}

var errDBGone = errors.New("failed to connect to /tmp/secret/.s.PGSQL.5432: not accepting connections")

func (f *faultyStore) failing(m string) error {
	if v, ok := f.fail.Load(m); ok {
		return v.(error)
	}
	return nil
}

func (f *faultyStore) NewAuthz(z store.Authz) (store.Authz, error) {
	if err := f.failing("NewAuthz"); err != nil {
		return store.Authz{}, err
	}
	return f.Store.NewAuthz(z)
}

func (f *faultyStore) NewOrder(o store.Order) (store.Order, error) {
	if err := f.failing("NewOrder"); err != nil {
		return store.Order{}, err
	}
	return f.Store.NewOrder(o)
}

func (f *faultyStore) PutCert(serial, acct string, pem []byte, notAfter time.Time) error {
	f.lastPut.Store(serial)
	if f.hold != nil {
		<-f.hold
	}
	if err := f.failing("PutCert"); err != nil {
		return err
	}
	return f.Store.PutCert(serial, acct, pem, notAfter)
}

func (f *faultyStore) MarkRevoked(serial string) (bool, error) {
	if err := f.failing("MarkRevoked"); err != nil {
		return false, err
	}
	return f.Store.MarkRevoked(serial)
}

// envOn is an env on a given store, with options adjusted by tweak.
func envOn(t *testing.T, st Store, tweak func(*Options)) *env {
	t.Helper()
	c, err := ca.Load(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp := &responder{answers: map[string]string{}}
	rs := httptest.NewServer(resp)
	t.Cleanup(rs.Close)
	e := &env{t: t, ca: c, resp: resp, clock: &testClock{}}
	e.srv = httptest.NewUnstartedServer(nil)
	e.srv.Start()
	o := Options{BaseURL: e.srv.URL, Lifetime: lifetime, MaxLifetime: 7 * 24 * time.Hour,
		HTTP01Address: rs.Listener.Addr().String(), Now: e.clock.Now}
	if tweak != nil {
		tweak(&o)
	}
	e.acme = New(c, st, o)
	e.srv.Config.Handler = e.acme
	t.Cleanup(func() { e.srv.Close(); e.acme.Close() })
	return e
}

func wantNoLeak(t *testing.T, what string, m map[string]any) {
	t.Helper()
	if d, _ := m["detail"].(string); strings.Contains(d, "secret") || strings.Contains(d, "PGSQL") {
		t.Errorf("%s: the problem leaks the storage error: %q", what, d)
	}
}

// Final review, Important 2: every storage failure is a 503 that names
// nothing of the storage, never a 500 carrying the raw error.
func TestStorageFailuresAre503WithoutDetail(t *testing.T) {
	dir := t.TempDir()
	fst, _ := store.Open(dir)
	fs := &faultyStore{Store: fst}
	e := envOn(t, fs, nil)
	c, r := registered(t, e)
	for _, m := range []string{"NewAuthz", "NewOrder"} {
		fs.fail.Store(m, errDBGone)
		code, p, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`))
		if code != http.StatusServiceUnavailable {
			t.Errorf("new-order with %s failing: %d %v, want 503", m, code, p)
		}
		wantNoLeak(t, m, p)
		fs.fail.Delete(m)
	}
	o := e.authorize(c, "a.test")
	fs.fail.Store("PutCert", errDBGone)
	csr := base64.RawURLEncoding.EncodeToString(csrFor(t, "a.test"))
	code, p, _ := r.post(o.FinalizeURL, r.nonce(), nil, []byte(`{"csr":"`+csr+`"}`))
	if code != http.StatusServiceUnavailable {
		t.Errorf("finalize with PutCert failing: %d %v, want 503", code, p)
	}
	wantNoLeak(t, "PutCert", p)
	fs.fail.Delete("PutCert")
	ders, _, err := c.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, "a.test"), true)
	if err != nil {
		t.Fatalf("finalize after the storage recovered: %v", err)
	}
	certB64 := base64.RawURLEncoding.EncodeToString(ders[0])
	fs.fail.Store("MarkRevoked", errDBGone)
	code, p, _ = r.post(e.srv.URL+"/acme/revoke-cert", r.nonce(), nil, []byte(`{"certificate":"`+certB64+`"}`))
	if code != http.StatusServiceUnavailable {
		t.Errorf("revoke with MarkRevoked failing: %d %v, want 503", code, p)
	}
	wantNoLeak(t, "MarkRevoked", p)
	fs.fail.Store("MarkRevoked", store.ErrNotFound) // pruned meanwhile
	code, _, _ = r.post(e.srv.URL+"/acme/revoke-cert", r.nonce(), nil, []byte(`{"certificate":"`+certB64+`"}`))
	if code != http.StatusNotFound {
		t.Errorf("revoking a certificate pruned meanwhile: %d, want 404", code)
	}
}

// Final review, Important 3: an authorization deactivated while its
// challenge is being validated is not validated again and again.
func TestDeactivatedAuthzIsNotRevalidated(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	e := envOn(t, st, func(o *Options) { o.Lease, o.ClaimEvery = 300*time.Millisecond, 50*time.Millisecond })
	var hits atomic.Int32
	release := make(chan struct{})
	c, r := registered(t, e)
	ctx := context.Background()
	o, _ := c.AuthorizeOrder(ctx, xacme.DomainIDs("deact.test"))
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	var ch *xacme.Challenge
	for _, x := range z.Challenges {
		if x.Type == "http-01" {
			ch = x
		}
	}
	ka, _ := c.HTTP01ChallengeResponse(ch.Token)
	e.resp.handler = func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			<-release
		}
		_, _ = w.Write([]byte(ka))
	}
	if _, err := c.Accept(ctx, ch); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, m, _ := r.post(o.AuthzURLs[0], r.nonce(), nil, []byte(`{"status":"deactivated"}`)); m["status"] != "deactivated" {
		t.Fatalf("deactivate: %v", m)
	}
	close(release)
	time.Sleep(2 * time.Second) // several lease periods
	if n := hits.Load(); n != 1 {
		t.Errorf("%d validation requests for a deactivated authorization, want 1", n)
	}
	got := r.postGet(ch.URI)
	if got["status"] == "processing" {
		t.Errorf("the challenge of a deactivated authorization stays processing: %v", got)
	}
}

// Final review, Important 4 (and the re-graded finalize answer): replica
// A stalls inside issuance (paused, not dead); after its lease expires,
// replica B claims the order and issues it. A's late write is refused, the
// order keeps B's certificate, and A answers its client 200 with the
// order, not a 4xx that cert-manager would count as a failed issuance.
func TestReplicaTakesOverIssuance(t *testing.T) {
	url := pgtest.URL(t)
	pa, err := pgstore.Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer pa.Close()
	pb, err := pgstore.Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer pb.Close()
	fa := &faultyStore{Store: pa}
	short := func(id string) func(*Options) {
		return func(o *Options) {
			o.ReplicaID, o.Lease, o.ClaimEvery, o.Nonces = id, time.Second, 100*time.Millisecond, pa.Nonces()
		}
	}
	a := envOn(t, fa, short("A"))
	c := a.client()
	o := a.authorize(c, "takeover.test")
	fa.hold = make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(fa.hold) }) }
	t.Cleanup(release) // a failing run must not leave A's issuance blocked forever
	b := envOn(t, pb, short("B"))
	b.ca = a.ca
	_ = b
	type result struct {
		ders [][]byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		ders, _, err := c.CreateOrderCert(context.Background(), o.FinalizeURL, csrFor(t, "takeover.test"), true)
		done <- result{ders, err}
	}()
	id := o.URI[strings.LastIndex(o.URI, "/")+1:]
	deadline := time.Now().Add(10 * time.Second)
	var byB store.Order
	for {
		byB, err = pb.Order(id)
		if err == nil && byB.Status == store.StatusValid {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("B never finished the issuance A stalled in: %+v %v", byB, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	release() // A wakes up and tries to finish
	res := <-done
	if res.err != nil {
		t.Fatalf("A's client: %v, want the order (issued by B)", res.err)
	}
	leaf, _ := x509.ParseCertificate(res.ders[0])
	if after, _ := pb.Order(id); after.CertSerial != byB.CertSerial || leaf.SerialNumber.Text(16) != byB.CertSerial {
		t.Fatalf("the order's certificate changed after B issued it: B %s, now %s, A's client got %s", byB.CertSerial, after.CertSerial, leaf.SerialNumber.Text(16))
	}
	// A's own certificate, stored before its write was refused, is gone;
	// the order's certificate (B's) is not.
	aSerial, _ := fa.lastPut.Load().(string)
	if _, err := pb.Cert(aSerial); aSerial == "" || !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the overtaken replica's certificate %q must be deleted: %v", aSerial, err)
	}
	if _, err := pb.Cert(byB.CertSerial); err != nil {
		t.Errorf("the order's certificate must stay: %v", err)
	}
}
