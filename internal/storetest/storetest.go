// Package storetest is the contract every shortca store must meet. The
// file store (internal/store) is the reference; pgstore runs the same
// suite against PostgreSQL.
package storetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DenisTime/shortca/internal/acme"
	"github.com/DenisTime/shortca/internal/store"
)

// Opener makes a fresh, empty store and a function that opens the same
// state again (a restart).
type Opener func(t *testing.T) (st acme.Store, reopen func() acme.Store)

var now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// Run runs the contract.
func Run(t *testing.T, open Opener) {
	t.Run("accounts", func(t *testing.T) { accounts(t, open) })
	t.Run("orders", func(t *testing.T) { orders(t, open) })
	t.Run("authorizations", func(t *testing.T) { authorizations(t, open) })
	t.Run("sweep and counts", func(t *testing.T) { sweep(t, open) })
	t.Run("certificates", func(t *testing.T) { certificates(t, open) })
	t.Run("one winner under contention", func(t *testing.T) { contention(t, open) })
	t.Run("leases on unfinished work", func(t *testing.T) { leases(t, open) })
	t.Run("concurrent claims split the work", func(t *testing.T) { concurrentClaims(t, open) })
	t.Run("a claim takes at most 100 items", func(t *testing.T) { claimLimit(t, open) })
	t.Run("one winner per authorization", func(t *testing.T) { authzContention(t, open) })
	t.Run("one first revocation", func(t *testing.T) { revokeContention(t, open) })
	t.Run("deleting a certificate", func(t *testing.T) { deleteCert(t, open) })
}

func claimLimit(t *testing.T, open Opener) {
	st, _ := open(t)
	processingWork(t, st, 120)
	zs, os, err := st.ClaimWork("A", now, time.Minute, false)
	if err != nil || len(zs) != 100 || len(os) != 100 {
		t.Fatalf("first claim: %d authorizations, %d orders, %v; want 100 and 100", len(zs), len(os), err)
	}
	zs, os, _ = st.ClaimWork("B", now, time.Minute, false)
	if len(zs) != 20 || len(os) != 20 {
		t.Fatalf("second claim: %d and %d, want the remaining 20 and 20", len(zs), len(os))
	}
}

func authzContention(t *testing.T, open Opener) {
	st, _ := open(t)
	z, _ := st.NewAuthz(store.Authz{AccountID: "a", Identifier: "c.test", Status: store.StatusPending, Expires: now.Add(time.Hour),
		Challenges: []store.Challenge{{Type: "http-01", Token: "t", Status: store.StatusPending}}})
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st.UpdateAuthz(z.ID, func(a *store.Authz) error {
				if a.Challenges[0].Status != store.StatusPending {
					return errors.New("lost")
				}
				time.Sleep(10 * time.Millisecond)
				a.Challenges[0].Status = store.StatusProcessing
				return nil
			}) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d winners, want exactly 1", wins.Load())
	}
}

func revokeContention(t *testing.T, open Opener) {
	st, _ := open(t)
	_ = st.PutCert("0bad", "a", []byte("PEM"), now.Add(time.Hour))
	var first atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if already, err := st.MarkRevoked("0bad"); err == nil && !already {
				first.Add(1)
			}
		}()
	}
	wg.Wait()
	if first.Load() != 1 {
		t.Fatalf("%d first revocations, want exactly 1", first.Load())
	}
}

func deleteCert(t *testing.T, open Opener) {
	st, reopen := open(t)
	_ = st.PutCert("0dd", "a", []byte("PEM"), now.Add(time.Hour))
	if err := st.DeleteCert("0dd"); err != nil {
		t.Fatal(err)
	}
	_, err := reopen().Cert("0dd")
	notFound(t, "deleted certificate", err)
	if err := st.DeleteCert("0dd"); err != nil {
		t.Errorf("deleting an absent certificate is not an error: %v", err)
	}
}

func notFound(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("%s: err = %v, want store.ErrNotFound", what, err)
	}
}

func accounts(t *testing.T, open Opener) {
	st, reopen := open(t)
	jwk := json.RawMessage(`{"crv":"P-256","kty":"EC","x":"a","y":"b"}`)
	a, existed, err := st.CreateAccount("tp-1", jwk, []string{"mailto:a@example.test"}, "team-a", now)
	if err != nil || existed || a.ID == "" || a.Status != store.StatusValid || a.EABKeyID != "team-a" {
		t.Fatalf("create: %+v %v %v", a, existed, err)
	}
	again, existed, err := st.CreateAccount("tp-1", jwk, nil, "", now)
	if err != nil || !existed || again.ID != a.ID {
		t.Fatalf("same key: %+v %v %v", again, existed, err)
	}
	if err := st.UpdateAccount(a.ID, func(a *store.Account) { a.Contact = []string{"mailto:b@example.test"} }); err != nil {
		t.Fatal(err)
	}
	notFound(t, "update unknown", st.UpdateAccount("nope", func(*store.Account) {}))
	_, err = st.AccountByID("nope")
	notFound(t, "by unknown ID", err)
	_, err = st.AccountByThumbprint("nope")
	notFound(t, "by unknown thumbprint", err)

	st2 := reopen()
	got, err := st2.AccountByThumbprint("tp-1")
	if err != nil || got.ID != a.ID || !slices.Equal(got.Contact, []string{"mailto:b@example.test"}) || got.EABKeyID != "team-a" {
		t.Fatalf("after reopen: %+v %v", got, err)
	}
	var k1, k2 map[string]any
	_ = json.Unmarshal(got.JWK, &k1)
	_ = json.Unmarshal(jwk, &k2)
	if fmt.Sprint(k1) != fmt.Sprint(k2) {
		t.Errorf("the JWK must survive: %s", got.JWK)
	}
}

func orders(t *testing.T, open Opener) {
	st, reopen := open(t)
	o, err := st.NewOrder(store.Order{AccountID: "a", Status: store.StatusPending, Expires: now.Add(time.Hour),
		Identifiers: []string{"a.test", "*.b.test"}, NotBefore: now, AuthzIDs: []string{"z1", "z2"}})
	if err != nil || o.ID == "" {
		t.Fatal(o, err)
	}
	_, _ = st.NewOrder(store.Order{AccountID: "a", Status: store.StatusPending, Expires: now.Add(time.Hour)})
	_, _ = st.NewOrder(store.Order{AccountID: "b", Status: store.StatusPending, Expires: now.Add(time.Hour)})
	if n, err := st.OrdersOf("a"); err != nil || n != 2 {
		t.Errorf("OrdersOf = %d %v", n, err)
	}
	if ids, err := st.OrdersByAccount("a"); err != nil || len(ids) != 2 || !slices.Contains(ids, o.ID) {
		t.Errorf("OrdersByAccount = %v %v", ids, err)
	}
	boom := errors.New("boom")
	if err := st.UpdateOrder(o.ID, func(o *store.Order) error { o.Status = store.StatusInvalid; return boom }); !errors.Is(err, boom) {
		t.Errorf("a failing update must return its error: %v", err)
	}
	if got, _ := st.Order(o.ID); got.Status != store.StatusPending {
		t.Error("a failing update must change nothing")
	}
	if err := st.UpdateOrder(o.ID, func(o *store.Order) error {
		o.Status, o.CSR = store.StatusProcessing, []byte{1, 2, 3}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	notFound(t, "update unknown", st.UpdateOrder("nope", func(*store.Order) error { return nil }))
	_, err = st.Order("nope")
	notFound(t, "unknown order", err)
	if p, err := st.ProcessingOrders(); err != nil || len(p) != 1 || p[0].ID != o.ID {
		t.Errorf("ProcessingOrders = %+v %v", p, err)
	}

	got, err := reopen().Order(o.ID)
	if err != nil || got.Status != store.StatusProcessing || !slices.Equal(got.CSR, []byte{1, 2, 3}) ||
		!slices.Equal(got.Identifiers, []string{"a.test", "*.b.test"}) || !got.NotBefore.Equal(now) ||
		!slices.Equal(got.AuthzIDs, []string{"z1", "z2"}) || !got.Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("after reopen: %+v %v", got, err)
	}
}

func authorizations(t *testing.T, open Opener) {
	st, reopen := open(t)
	z, err := st.NewAuthz(store.Authz{AccountID: "a", Identifier: "w.test", Wildcard: true, Status: store.StatusPending,
		Expires: now.Add(time.Hour), Challenges: []store.Challenge{{Type: "dns-01", Token: "t1", Status: store.StatusPending}}})
	if err != nil || z.ID == "" || z.Challenges[0].ID == "" {
		t.Fatal(z, err)
	}
	plain, _ := st.NewAuthz(store.Authz{AccountID: "a", Identifier: "p.test", Status: store.StatusValid, Expires: now.Add(time.Hour),
		Challenges: []store.Challenge{{Type: "http-01", Token: "t2", Status: store.StatusValid}}})
	_, _ = st.NewAuthz(store.Authz{AccountID: "a", Identifier: "old.test", Status: store.StatusValid, Expires: now.Add(-time.Minute)})
	_, _ = st.NewAuthz(store.Authz{AccountID: "b", Identifier: "b.test", Status: store.StatusValid, Expires: now.Add(time.Hour)})

	byChal, err := st.AuthzForChallenge(z.Challenges[0].ID)
	if err != nil || byChal.ID != z.ID {
		t.Fatalf("AuthzForChallenge: %+v %v", byChal, err)
	}
	_, err = st.AuthzForChallenge("nope")
	notFound(t, "unknown challenge", err)
	if err := st.UpdateAuthz(z.ID, func(a *store.Authz) error {
		a.Challenges[0].Status = store.StatusProcessing
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if p, err := st.Processing(); err != nil || len(p) != 1 || p[0].ID != z.ID {
		t.Errorf("Processing = %+v %v", p, err)
	}
	if err := st.UpdateAuthz(z.ID, func(a *store.Authz) error { a.Status = store.StatusValid; return nil }); err != nil {
		t.Fatal(err)
	}
	names, err := st.ValidAuthzNames("a", now)
	if err != nil || len(names) != 2 || !names["*.w.test"] || !names["p.test"] {
		t.Errorf("ValidAuthzNames = %v %v (want *.w.test and p.test; not the expired one, not b's)", names, err)
	}
	got, err := reopen().Authz(z.ID)
	if err != nil || !got.Wildcard || got.Challenges[0].Status != store.StatusProcessing || got.Challenges[0].Token != "t1" {
		t.Fatalf("after reopen: %+v %v", got, err)
	}
	_ = plain
}

func sweep(t *testing.T, open Opener) {
	st, _ := open(t)
	o, _ := st.NewOrder(store.Order{AccountID: "a", Status: store.StatusPending, Expires: now.Add(time.Minute)})
	keep, _ := st.NewOrder(store.Order{AccountID: "a", Status: store.StatusPending, Expires: now.Add(time.Hour)})
	z, _ := st.NewAuthz(store.Authz{AccountID: "a", Identifier: "a.test", Status: store.StatusPending, Expires: now.Add(time.Minute),
		Challenges: []store.Challenge{{Type: "http-01", Token: "t", Status: store.StatusPending}}})
	_, _, _ = st.CreateAccount("tp", json.RawMessage(`{}`), nil, "", now)
	if c, err := st.Counts(); err != nil || c.Orders != 2 || c.Authzs != 1 || c.Accounts != 1 {
		t.Fatalf("Counts = %+v %v", c, err)
	}
	if err := st.Sweep(now.Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, err := st.Order(o.ID)
	notFound(t, "swept order", err)
	_, err = st.AuthzForChallenge(z.Challenges[0].ID)
	notFound(t, "challenge of a swept authorization", err)
	if _, err := st.Order(keep.ID); err != nil {
		t.Errorf("an unexpired order must stay: %v", err)
	}
	if c, _ := st.Counts(); c.Orders != 1 || c.Authzs != 0 {
		t.Errorf("Counts after sweep = %+v", c)
	}
}

func certificates(t *testing.T, open Opener) {
	st, reopen := open(t)
	if err := st.PutCert("0abc", "a", []byte("PEM"), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCert("../../etc/passwd", "a", []byte("x"), now); err == nil {
		t.Error("a serial that is not hex must be refused")
	}
	_, err := st.Cert("ffff")
	notFound(t, "unknown certificate", err)
	_, err = st.MarkRevoked("ffff")
	notFound(t, "revoking an unknown certificate", err)
	if already, err := st.MarkRevoked("0abc"); err != nil || already {
		t.Fatalf("first revocation: %v %v", already, err)
	}
	if already, err := st.MarkRevoked("0abc"); err != nil || !already {
		t.Fatalf("second revocation: %v %v", already, err)
	}
	rec, err := reopen().Cert("0abc")
	if err != nil || string(rec.PEM) != "PEM" || rec.Account != "a" || !rec.Revoked {
		t.Fatalf("after reopen: %+v %v", rec, err)
	}

	// Pruning: never a certificate expiring at or after the cutoff; always
	// one that expired more than an hour before it.
	cut := now.Add(10 * time.Hour)
	_ = st.PutCert("01", "a", []byte("old"), cut.Add(-3*time.Hour))
	_ = st.PutCert("02", "a", []byte("edge"), cut)
	_ = st.PutCert("03", "a", []byte("live"), cut.Add(time.Minute))
	if _, err := st.PruneCerts(cut); err != nil {
		t.Fatal(err)
	}
	_, err = st.Cert("01")
	notFound(t, "pruned certificate", err)
	for _, serial := range []string{"02", "03"} {
		if _, err := st.Cert(serial); err != nil {
			t.Errorf("certificate %s must survive pruning: %v", serial, err)
		}
	}
}

// Two replicas (or goroutines) racing on one transition: exactly one wins.
func contention(t *testing.T, open Opener) {
	st, _ := open(t)
	o, _ := st.NewOrder(store.Order{AccountID: "a", Status: store.StatusReady, Expires: now.Add(time.Hour)})
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := st.UpdateOrder(o.ID, func(o *store.Order) error {
				if o.Status != store.StatusReady {
					return errors.New("lost")
				}
				// Hold the transition open, so that without a lock the
				// racers would all have read "ready" by now.
				time.Sleep(10 * time.Millisecond)
				o.Status = store.StatusProcessing
				return nil
			})
			if err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d winners, want exactly 1", wins.Load())
	}
}

// processingWork makes n authorizations with a challenge being validated
// and n orders being issued.
func processingWork(t *testing.T, st acme.Store, n int) {
	t.Helper()
	for range n {
		if _, err := st.NewAuthz(store.Authz{AccountID: "a", Identifier: "w.test", Status: store.StatusPending, Expires: now.Add(time.Hour),
			Challenges: []store.Challenge{{Type: "http-01", Token: "t", Status: store.StatusProcessing}}}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.NewOrder(store.Order{AccountID: "a", Status: store.StatusProcessing, Expires: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = st.NewOrder(store.Order{AccountID: "a", Status: store.StatusReady, Expires: now.Add(time.Hour)}) // not work
}

func leases(t *testing.T, open Opener) {
	st, _ := open(t)
	processingWork(t, st, 2)
	// A challenge left "processing" on an authorization that is no longer
	// pending is not work: validating it again could never count.
	if _, err := st.NewAuthz(store.Authz{AccountID: "a", Identifier: "gone.test", Status: store.StatusDeactivated, Expires: now.Add(time.Hour),
		Challenges: []store.Challenge{{Type: "http-01", Token: "t", Status: store.StatusProcessing}}}); err != nil {
		t.Fatal(err)
	}
	const lease = 20 * time.Second
	zs, os, err := st.ClaimWork("A", now, lease, false)
	if err != nil || len(zs) != 2 || len(os) != 2 {
		t.Fatalf("A claims: %d authorizations, %d orders, %v; want 2 and 2", len(zs), len(os), err)
	}
	for _, z := range zs {
		if z.Lease.Owner != "A" || z.Lease.Token == "" || !z.Lease.Until.Equal(now.Add(lease)) {
			t.Fatalf("lease %+v", z.Lease)
		}
		if got, _ := st.Authz(z.ID); got.Lease != z.Lease {
			t.Fatalf("the lease must be stored: %+v vs %+v", got.Lease, z.Lease)
		}
	}
	if zs, os, _ := st.ClaimWork("B", now.Add(time.Second), lease, false); len(zs)+len(os) != 0 {
		t.Fatal("an unexpired lease of another replica must not be claimed")
	}
	if zs, os, _ := st.ClaimWork("A", now.Add(time.Second), lease, false); len(zs)+len(os) != 0 {
		t.Fatal("a replica's own unexpired lease is claimed only on request (at start)")
	}
	zs2, os2, _ := st.ClaimWork("A", now.Add(time.Second), lease, true)
	if len(zs2) != 2 || len(os2) != 2 || zs2[0].Lease.Token == zs[0].Lease.Token && zs2[1].Lease.Token == zs[1].Lease.Token {
		t.Fatal("reclaiming its own work at start gives a replica the work, with new tokens")
	}
	zs3, os3, _ := st.ClaimWork("B", now.Add(time.Minute), lease, false)
	if len(zs3) != 2 || len(os3) != 2 || zs3[0].Lease.Owner != "B" {
		t.Fatal("expired leases go to whoever claims them")
	}
}

func concurrentClaims(t *testing.T, open Opener) {
	st, _ := open(t)
	processingWork(t, st, 10)
	var mu sync.Mutex
	seen := map[string]string{}
	var wg sync.WaitGroup
	for _, owner := range []string{"A", "B", "C"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			zs, os, err := st.ClaimWork(owner, now, time.Minute, false)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, z := range zs {
				if prev, dup := seen[z.ID]; dup {
					t.Errorf("authorization %s claimed by %s and %s", z.ID, prev, owner)
				}
				seen[z.ID] = owner
			}
			for _, o := range os {
				if prev, dup := seen[o.ID]; dup {
					t.Errorf("order %s claimed by %s and %s", o.ID, prev, owner)
				}
				seen[o.ID] = owner
			}
		}()
	}
	wg.Wait()
	if len(seen) != 20 {
		t.Fatalf("%d of 20 items claimed", len(seen))
	}
}
