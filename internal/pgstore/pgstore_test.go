package pgstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DenisTime/shortca/internal/acme"
	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/pgtest"
	"github.com/DenisTime/shortca/internal/storetest"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

// open connects to url, closed when the test ends.
func open(t *testing.T, url string) *Store {
	t.Helper()
	s, err := Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) (acme.Store, func() acme.Store) {
		url := pgtest.URL(t)
		return open(t, url), func() acme.Store { return open(t, url) }
	})
}

var _ acme.Store = (*Store)(nil)

// Review Focus 3: a nonce issued by one replica is accepted once by any
// replica, and never again by anyone; an expired one is refused and purged.
func TestNoncesAcrossReplicas(t *testing.T) {
	url := pgtest.URL(t)
	a, b := open(t, url).Nonces(), open(t, url).Nonces()
	n := a.Issue()
	if ok, err := b.Consume(n); !ok || err != nil {
		t.Fatal("a nonce from replica A must work on replica B")
	}
	if okA, _ := a.Consume(n); okA {
		t.Fatal("a nonce is single-use across replicas")
	}
	if okB, _ := b.Consume(n); okB {
		t.Fatal("a nonce is single-use across replicas")
	}
	if ok, err := b.Consume("never-issued"); ok || err != nil {
		t.Fatal("an unknown nonce must be refused")
	}
	old := a.Issue()
	st := open(t, url)
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := st.pool.Exec(c, "UPDATE nonces SET created = now() - interval '2 hours' WHERE value = $1", old); err != nil {
		t.Fatal(err)
	}
	b.Purge()
	var left int
	_ = st.pool.QueryRow(c, "SELECT count(*) FROM nonces WHERE value = $1", old).Scan(&left)
	if left != 0 {
		t.Fatal("Purge must drop expired nonces")
	}
	stale := a.Issue()
	_, _ = st.pool.Exec(c, "UPDATE nonces SET created = now() - interval '2 hours' WHERE value = $1", stale)
	if ok, _ := b.Consume(stale); ok {
		t.Fatal("an expired nonce must be refused")
	}
}

func kek(t *testing.T) []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// The database never holds a private key in the clear: key files are
// sealed with the key-encryption key, bound to their names.
func TestKeysSealedInDatabase(t *testing.T) {
	url := pgtest.URL(t)
	st := open(t, url)
	k := kek(t)
	f, err := st.CAFiles(k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.LoadFiles(f, time.Now()); err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, _ := st.pool.Query(c, "SELECT name, data, sealed FROM ca_files")
	keys := 0
	for rows.Next() {
		var name string
		var data []byte
		var sealed bool
		_ = rows.Scan(&name, &data, &sealed)
		if bytes.Contains(data, []byte("PRIVATE KEY")) {
			t.Errorf("%s holds a private key in the clear", name)
		}
		if strings.HasSuffix(name, ".key") {
			keys++
			if !sealed {
				t.Errorf("%s is not sealed", name)
			}
		}
	}
	if keys != 2 {
		t.Errorf("%d key files, want root.key and intermediate.key", keys)
	}
	wrong, _ := open(t, url).CAFiles(kek(t))
	if _, err := ca.LoadFiles(wrong, time.Now()); err == nil || !strings.Contains(err.Error(), "key-encryption key") {
		t.Errorf("a wrong key-encryption key: %v, want a clear error", err)
	}
}

// Review Focus 4: replicas starting together on an empty database create
// exactly one root.
func TestConcurrentBootstrapOneRoot(t *testing.T) {
	url := pgtest.URL(t)
	k := kek(t)
	roots := make([]*x509.Certificate, 3)
	var wg sync.WaitGroup
	for i := range roots {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, _ := open(t, url).CAFiles(k)
			c, err := ca.LoadFiles(f, time.Now())
			if err != nil {
				t.Error(err)
				return
			}
			roots[i] = c.Roots()[0]
		}()
	}
	wg.Wait()
	for _, r := range roots[1:] {
		if r == nil || !r.Equal(roots[0]) {
			t.Fatal("replicas bootstrapping together created different roots")
		}
	}
}

// A rotation by one replica is picked up by another (Reload), which keeps
// the old intermediate for the certificates it issued.
func TestRotationSeenByOtherReplica(t *testing.T) {
	url := pgtest.URL(t)
	k := kek(t)
	now := time.Now()
	fa, _ := open(t, url).CAFiles(k)
	a, err := ca.LoadFiles(fa, now)
	if err != nil {
		t.Fatal(err)
	}
	fb, _ := open(t, url).CAFiles(k)
	b, err := ca.LoadFiles(fb, now)
	if err != nil {
		t.Fatal(err)
	}
	old := a.Intermediate()
	later := old.NotAfter.Add(-300 * 24 * time.Hour)
	if rotated, err := a.Rotate(later); err != nil || !rotated {
		t.Fatalf("A rotates: %v %v", rotated, err)
	}
	if rotated, err := b.Rotate(later); err != nil || rotated {
		t.Fatalf("B finds the rotation done: rotated=%v err=%v", rotated, err)
	}
	if err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	if !b.Intermediate().Equal(a.Intermediate()) || len(b.Issuers()) != 2 || !b.Issuers()[1].Equal(old) {
		t.Fatal("B must use A's new intermediate and keep the old one")
	}
}
