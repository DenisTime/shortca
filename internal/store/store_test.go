package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func TestAccountsAndOrdersPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, existed, err := s.CreateAccount("tp-1", json.RawMessage(`{"kty":"EC"}`), []string{"mailto:a@example.test"}, "", now)
	if err != nil || existed || a.ID == "" {
		t.Fatalf("create: %+v %v %v", a, existed, err)
	}
	if again, existed, _ := s.CreateAccount("tp-1", nil, nil, "", now); !existed || again.ID != a.ID {
		t.Fatal("the same key must map to the same account")
	}
	o, _ := s.NewOrder(Order{AccountID: a.ID, Identifiers: []string{"a.test"}, Status: StatusPending, Expires: now.Add(time.Hour)})
	if _, ok := has(s.Order(o.ID)); !ok {
		t.Fatal("order not stored")
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := has(s2.AccountByThumbprint("tp-1"))
	if !ok || got.ID != a.ID || got.Contact[0] != "mailto:a@example.test" || string(got.JWK) != `{"kty":"EC"}` {
		t.Fatalf("account after reopen: %+v %v", got, ok)
	}
	if _, ok := has(s2.AccountByID(a.ID)); !ok {
		t.Fatal("AccountByID after reopen")
	}
	// Orders survive a restart: cert-manager treats a vanished order as a
	// failure and backs off for an hour.
	got2, ok := has(s2.Order(o.ID))
	if !ok || got2.AccountID != a.ID || got2.Identifiers[0] != "a.test" {
		t.Fatalf("order after reopen: %+v %v", got2, ok)
	}
}

func TestAuthorizationsPersist(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	z, _ := s.NewAuthz(Authz{AccountID: "acct", Identifier: "a.test", Status: StatusPending, Expires: now.Add(time.Hour),
		Challenges: []Challenge{{Type: "http-01", Token: "tok", Status: StatusPending}}})
	_ = s.UpdateAuthz(z.ID, func(a *Authz) error { a.Challenges[0].Status = StatusProcessing; return nil })
	s2, _ := Open(dir)
	got, ok := has(s2.Authz(z.ID))
	if !ok || got.Challenges[0].Status != StatusProcessing {
		t.Fatalf("authz after reopen: %+v %v", got, ok)
	}
	if byChal, ok := has(s2.AuthzForChallenge(z.Challenges[0].ID)); !ok || byChal.ID != z.ID {
		t.Fatal("challenge index must be rebuilt on reopen")
	}
	if p := must(s2.Processing()); len(p) != 1 || p[0].ID != z.ID {
		t.Fatalf("Processing() = %+v, want the authz with a processing challenge", p)
	}
	if err := s2.Sweep(now.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	s3, _ := Open(dir)
	if _, ok := has(s3.Authz(z.ID)); ok {
		t.Fatal("a sweep must be persisted too")
	}
}

func TestCertificatesPersist(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if err := s.PutCert("0abc", "acct-1", []byte("PEM CHAIN"), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(dir)
	rec, ok := has(s2.Cert("0abc"))
	pem, acct := rec.PEM, rec.Account
	if !ok || acct != "acct-1" || string(pem) != "PEM CHAIN" {
		t.Fatalf("cert after reopen: %q %q %v", pem, acct, ok)
	}
	if _, ok := has(s2.Cert("../../etc/passwd")); ok {
		t.Fatal("serials must be validated before touching the filesystem")
	}
}

func TestUpdateAndSweep(t *testing.T) {
	s, _ := Open(t.TempDir())
	o, _ := s.NewOrder(Order{Status: StatusPending, Expires: now.Add(time.Minute)})
	if err := s.UpdateOrder(o.ID, func(o *Order) error { o.Status = StatusReady; return nil }); err != nil {
		t.Fatal(err)
	}
	if got, _ := has(s.Order(o.ID)); got.Status != StatusReady {
		t.Fatalf("status %q", got.Status)
	}
	z, _ := s.NewAuthz(Authz{Identifier: "a.test", Status: StatusPending, Expires: now.Add(time.Minute),
		Challenges: []Challenge{{Type: "http-01", Token: "tok", Status: StatusPending}}})
	if got, ok := has(s.Authz(z.ID)); !ok || got.Challenges[0].ID == "" {
		t.Fatalf("challenge IDs must be assigned: %+v", got)
	}
	if err := s.Sweep(now.Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, ok := has(s.Order(o.ID)); ok {
		t.Fatal("expired order must be swept")
	}
	if _, ok := has(s.Authz(z.ID)); ok {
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
			a, existed, err := s.CreateAccount("same-key", nil, nil, "", now)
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
	_ = s.PutCert("0abc", "acct-1", []byte("PEM"), now.Add(time.Hour))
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

// Security review: each mutation writes only its own object, so the cost of
// a write does not grow with the number of pending orders.
func TestPendingStateIsOneFilePerObject(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	var ids []string
	for range 50 {
		o, err := s.NewOrder(Order{AccountID: "a", Status: StatusPending, Expires: now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, o.ID)
	}
	if n := countFiles(t, filepath.Join(dir, "orders")); n != 50 {
		t.Fatalf("%d order files, want one per order (50)", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "pending.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("no whole-state snapshot file may be written")
	}
	if got := must(s.OrdersOf("a")); got != 50 {
		t.Fatalf("OrdersOf = %d, want 50", got)
	}
	if err := s.Sweep(now.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := countFiles(t, filepath.Join(dir, "orders")); n != 0 {
		t.Fatalf("a sweep must delete the files, %d left", n)
	}
	_ = ids
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	n := 0
	for _, e := range es {
		if !strings.HasPrefix(e.Name(), ".") {
			n++
		}
	}
	return n
}

// Automated security review: the per-account cap counts every unexpired
// order (an invalid one still uses disk), and totals are available for
// global caps; accounts are one file each.
func TestCountsAndAccountFiles(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	o, _ := s.NewOrder(Order{AccountID: "a", Status: StatusPending, Expires: now.Add(time.Hour)})
	_ = s.UpdateOrder(o.ID, func(o *Order) error { o.Status = StatusInvalid; return nil })
	if got := must(s.OrdersOf("a")); got != 1 {
		t.Fatalf("OrdersOf counts invalid orders too: got %d", got)
	}
	_, _ = s.NewAuthz(Authz{AccountID: "a", Expires: now.Add(time.Hour)})
	for range 3 {
		if _, _, err := s.CreateAccount(NewID(), nil, nil, "", now); err != nil {
			t.Fatal(err)
		}
	}
	if c := must(s.Counts()); c.Orders != 1 || c.Authzs != 1 || c.Accounts != 3 {
		t.Fatalf("counts = %+v", c)
	}
	if n := countFiles(t, filepath.Join(dir, "accounts")); n != 3 {
		t.Fatalf("%d account files, want one per account", n)
	}
	s2, _ := Open(dir)
	if must(s2.Counts()).Accounts != 3 {
		t.Fatal("accounts must reload from their files")
	}
}

// Final review minors: a failed save leaves memory unchanged; temp files
// from a crash are cleaned up at open.
func TestFailedSaveDoesNotChangeMemoryAndTempCleanup(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	o, _ := s.NewOrder(Order{AccountID: "a", Status: StatusPending, Expires: now.Add(time.Hour)})
	_ = os.Chmod(filepath.Join(dir, "orders"), 0o500)
	err := s.UpdateOrder(o.ID, func(o *Order) error { o.Status = StatusReady; return nil })
	_ = os.Chmod(filepath.Join(dir, "orders"), 0o700)
	if err == nil {
		t.Skip("the directory is writable anyway (running as root?)")
	}
	if got, _ := has(s.Order(o.ID)); got.Status != StatusPending {
		t.Fatalf("after a failed save the order is %q in memory, want pending", got.Status)
	}
	_ = os.WriteFile(filepath.Join(dir, "orders", ".tmp-123"), []byte("x"), 0o600)
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "orders", ".tmp-123")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a leftover temp file must be removed at open")
	}
}

// Certificates are pruned by an expiry index: pruning touches only what it
// deletes. A certificate still inside the retention is kept, and one stored
// without an index entry (from before the index existed) is never touched.
func TestPruneCerts(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	base := time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	t1, t2, t3 := base, base.Add(5*time.Hour), base.Add(10*time.Hour)
	for serial, na := range map[string]time.Time{"01": t1, "02": t2, "03": t3} {
		if err := s.PutCert(serial, "acct", []byte("pem "+serial), na); err != nil {
			t.Fatal(err)
		}
	}
	legacy, _ := json.Marshal(map[string]any{"account": "acct", "pem": []byte("old")})
	_ = os.WriteFile(filepath.Join(dir, "certs", "0a.json"), legacy, 0o600)

	// The boundary: expiring in the same hour as the cutoff, but after it.
	cut := t2.Add(time.Hour)
	if err := s.PutCert("04", "acct", []byte("pem 04"), cut.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	n, err := s.PruneCerts(cut)
	if err != nil || n != 2 {
		t.Fatalf("pruned %d (%v), want 2", n, err)
	}
	for serial, want := range map[string]bool{"01": false, "02": false, "03": true, "04": true, "0a": true} {
		if _, ok := has(s.Cert(serial)); ok != want {
			t.Errorf("cert %s present = %v, want %v", serial, ok, want)
		}
	}
	hours, _ := os.ReadDir(filepath.Join(dir, "certs", "by-expiry"))
	if len(hours) != 2 {
		t.Errorf("%d index hour directories left, want the third's and the boundary one", len(hours))
	}
	if n, _ := s.PruneCerts(cut); n != 0 {
		t.Errorf("a second prune deleted %d", n)
	}
}

// A wildcard authorization covers "*.<name>", not "<name>": the two are
// different identifiers (revocation by authorization relies on this).
func TestValidAuthzNamesWildcard(t *testing.T) {
	s, _ := Open(t.TempDir())
	for _, w := range []bool{true, false} {
		z, _ := s.NewAuthz(Authz{AccountID: "a", Identifier: "w.test", Wildcard: w, Status: StatusValid, Expires: now.Add(time.Hour)})
		_ = z
	}
	got := must(s.ValidAuthzNames("a", now))
	if !got["*.w.test"] || !got["w.test"] || len(got) != 2 {
		t.Fatalf("names = %v", got)
	}
}

// has adapts a (value, error) getter to (value, found).
func has[T any](v T, err error) (T, bool) { return v, err == nil }

// must adapts a (value, error) getter that cannot fail here.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Final review minor: if the expiry index cannot be written, the
// certificate file is not left behind (it could never be pruned).
func TestPutCertIndexFailureLeavesNoOrphan(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if err := s.PutCert("01", "a", []byte("x"), now); err != nil {
		t.Fatal(err)
	}
	idx := filepath.Join(dir, "certs", "by-expiry")
	_ = os.Chmod(idx, 0o500)
	err := s.PutCert("02", "a", []byte("y"), now.Add(48*time.Hour)) // a new hour directory is needed
	_ = os.Chmod(idx, 0o700)
	if err == nil {
		t.Skip("the directory is writable anyway (running as root?)")
	}
	if _, err := os.Stat(filepath.Join(dir, "certs", "02.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a certificate whose index entry failed must not stay on disk")
	}
}
