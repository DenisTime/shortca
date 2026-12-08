package store

import (
	"encoding/json"
	"sync"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func TestAccountsPersistOrdersDoNot(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, existed, err := s.CreateAccount("tp-1", json.RawMessage(`{"kty":"EC"}`), []string{"mailto:a@example.test"}, now)
	if err != nil || existed || a.ID == "" {
		t.Fatalf("create: %+v %v %v", a, existed, err)
	}
	if again, existed, _ := s.CreateAccount("tp-1", nil, nil, now); !existed || again.ID != a.ID {
		t.Fatal("the same key must map to the same account")
	}
	o := s.NewOrder(Order{AccountID: a.ID, Identifiers: []string{"a.test"}, Status: StatusPending, Expires: now.Add(time.Hour)})
	if _, ok := s.Order(o.ID); !ok {
		t.Fatal("order not stored")
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.AccountByThumbprint("tp-1")
	if !ok || got.ID != a.ID || got.Contact[0] != "mailto:a@example.test" || string(got.JWK) != `{"kty":"EC"}` {
		t.Fatalf("account after reopen: %+v %v", got, ok)
	}
	if _, ok := s2.AccountByID(a.ID); !ok {
		t.Fatal("AccountByID after reopen")
	}
	if _, ok := s2.Order(o.ID); ok {
		t.Fatal("orders live in memory only and must not survive a reopen")
	}
}

func TestCertificatesPersist(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if err := s.PutCert("0abc", "acct-1", []byte("PEM CHAIN")); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(dir)
	pem, acct, ok := s2.Cert("0abc")
	if !ok || acct != "acct-1" || string(pem) != "PEM CHAIN" {
		t.Fatalf("cert after reopen: %q %q %v", pem, acct, ok)
	}
	if _, _, ok := s2.Cert("../../etc/passwd"); ok {
		t.Fatal("serials must be validated before touching the filesystem")
	}
}

func TestUpdateAndSweep(t *testing.T) {
	s, _ := Open(t.TempDir())
	o := s.NewOrder(Order{Status: StatusPending, Expires: now.Add(time.Minute)})
	if err := s.UpdateOrder(o.ID, func(o *Order) error { o.Status = StatusReady; return nil }); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Order(o.ID); got.Status != StatusReady {
		t.Fatalf("status %q", got.Status)
	}
	z := s.NewAuthz(Authz{Identifier: "a.test", Status: StatusPending, Expires: now.Add(time.Minute),
		Challenges: []Challenge{{Type: "http-01", Token: "tok", Status: StatusPending}}})
	if got, ok := s.Authz(z.ID); !ok || got.Challenges[0].ID == "" {
		t.Fatalf("challenge IDs must be assigned: %+v", got)
	}
	s.Sweep(now.Add(2 * time.Minute))
	if _, ok := s.Order(o.ID); ok {
		t.Fatal("expired order must be swept")
	}
	if _, ok := s.Authz(z.ID); ok {
		t.Fatal("expired authz must be swept")
	}
}

func TestConcurrentAccountCreation(t *testing.T) {
	s, _ := Open(t.TempDir())
	var wg sync.WaitGroup
	created := make(chan string, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, existed, err := s.CreateAccount("same-key", nil, nil, now)
			if err == nil && !existed {
				created <- a.ID
			}
		}()
	}
	wg.Wait()
	close(created)
	if n := len(created); n != 1 {
		t.Fatalf("%d accounts created for one key, want 1", n)
	}
}

func TestRevocationPersists(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	_ = s.PutCert("0abc", "acct-1", []byte("PEM"))
	if already, err := s.MarkRevoked("0abc"); err != nil || already {
		t.Fatalf("first revoke: %v %v", already, err)
	}
	s2, _ := Open(dir)
	if already, err := s2.MarkRevoked("0abc"); err != nil || !already {
		t.Fatalf("revocation must survive a reopen: %v %v", already, err)
	}
	if _, err := s2.MarkRevoked("ffff"); err == nil {
		t.Fatal("unknown serial must be an error")
	}
}
