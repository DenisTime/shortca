package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/jose"
	"github.com/DenisTime/shortca/internal/pgstore"
	"github.com/DenisTime/shortca/internal/pgtest"
	"github.com/DenisTime/shortca/internal/store"
)

// leasedWork puts an http-01 validation in progress into st, leased to
// owner with token, and returns the authorization ID and the key
// authorization the responder must serve.
func leasedWork(t *testing.T, st Store, owner, token string, until time.Time) (string, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk, _ := jose.MarshalJWK(k.Public())
	tp, _ := jose.Thumbprint(k.Public())
	acct, _, err := st.CreateAccount(tp, jwk, nil, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	z, err := st.NewAuthz(store.Authz{AccountID: acct.ID, Identifier: "lease.test", Status: store.StatusPending,
		Expires: time.Now().Add(time.Hour), Lease: store.Lease{Owner: owner, Token: token, Until: until},
		Challenges: []store.Challenge{{Type: "http-01", Token: "tok-lease", Status: store.StatusProcessing}}})
	if err != nil {
		t.Fatal(err)
	}
	ka, _ := jose.KeyAuthorization("tok-lease", k.Public())
	return z.ID, ka
}

func waitStatus(t *testing.T, st Store, id, want string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		z, err := st.Authz(id)
		if err == nil && z.Status == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("authorization %+v (err %v), want %s within %v", z, err, want, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Review Focus 2: a validation whose lease is taken over while it runs
// must not write its result; the new holder's work stands.
func TestValidationFencedByLease(t *testing.T) {
	dir := t.TempDir()
	c, _ := ca.Load(dir+"/ca", time.Now())
	st, _ := store.Open(dir + "/store")
	release := make(chan struct{})
	resp := &responder{answers: map[string]string{}}
	rs := httptest.NewServer(resp)
	defer rs.Close()
	// Leased to a replica that is not running, for long: nobody claims it.
	id, ka := leasedWork(t, st, "other", "t-other", time.Now().Add(time.Hour))
	resp.handler = func(w http.ResponseWriter, _ *http.Request) { <-release; _, _ = w.Write([]byte(ka)) }
	s := New(c, st, Options{BaseURL: "http://unused", HTTP01Address: rs.Listener.Addr().String()})
	defer s.Close()
	// This replica holds the lease now and starts validating...
	_ = st.UpdateAuthz(id, func(z *store.Authz) error {
		z.Lease = store.Lease{Owner: "single", Token: "mine", Until: time.Now().Add(time.Hour)}
		return nil
	})
	done := make(chan struct{})
	go func() {
		s.validate(id, mustChallengeID(t, st, id), "http-01", "lease.test", "tok-lease", ka, "mine")
		close(done)
	}()
	time.Sleep(200 * time.Millisecond)
	// ...and another replica takes it over meanwhile.
	_ = st.UpdateAuthz(id, func(z *store.Authz) error { z.Lease.Token = "theirs"; return nil })
	close(release)
	<-done
	if z, _ := st.Authz(id); z.Status != store.StatusPending || z.Lease.Token != "theirs" {
		t.Fatalf("a validation whose lease was taken over wrote its result: %+v", z)
	}
}

func mustChallengeID(t *testing.T, st Store, authzID string) string {
	t.Helper()
	z, err := st.Authz(authzID)
	if err != nil {
		t.Fatal(err)
	}
	return z.Challenges[0].ID
}

// Review Focus 2, across replicas on PostgreSQL: replica A died holding a
// validation; once its lease expires, replica B claims and finishes it. A
// then comes back from a pause, while B's check is still running, and tries
// to finish with its old lease token: refused, so B's result stands.
func TestReplicaTakesOverValidation(t *testing.T) {
	url := pgtest.URL(t)
	stA, err := pgstore.Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer stA.Close()
	stB, err := pgstore.Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer stB.Close()
	c, _ := ca.Load(t.TempDir(), time.Now())
	id, ka := leasedWork(t, stA, "A", "t-A", time.Now().Add(time.Second)) // A died a moment ago
	// B's check (the first request) waits until released; A's is answered at once.
	bChecking, releaseB := make(chan struct{}), make(chan struct{})
	var requests atomic.Int32
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			close(bChecking)
			<-releaseB
		}
		_, _ = w.Write([]byte(ka))
	}))
	defer rs.Close()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseB) }) }
	defer release()
	b := New(c, stB, Options{BaseURL: "http://unused", HTTP01Address: rs.Listener.Addr().String(),
		ReplicaID: "B", Lease: time.Second, ClaimEvery: 100 * time.Millisecond})
	defer b.Close()
	time.Sleep(400 * time.Millisecond) // B has claimed several times by now, all inside A's lease
	if z, _ := stB.Authz(id); z.Status != store.StatusPending || z.Lease.Owner != "A" {
		t.Fatalf("B must not touch A's work while A's lease is valid: %+v", z)
	}
	select {
	case <-bChecking:
	case <-time.After(5 * time.Second):
		t.Fatal("B never started the validation after A's lease expired")
	}
	a := New(c, stA, Options{BaseURL: "http://unused", HTTP01Address: rs.Listener.Addr().String(), ReplicaID: "A"})
	defer a.Close()
	z, _ := stA.Authz(id)
	a.validate(id, z.Challenges[0].ID, "http-01", "lease.test", "tok-lease", "wrong-key-authorization", "t-A")
	if z, _ := stA.Authz(id); z.Status != store.StatusPending {
		t.Fatalf("A's late validation wrote a result under B's lease: %+v", z)
	}
	release()
	waitStatus(t, stB, id, store.StatusValid, 5*time.Second)
}
