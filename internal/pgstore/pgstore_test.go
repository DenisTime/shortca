package pgstore

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/DenisTime/shortca/internal/acme"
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
	if !b.Consume(n) {
		t.Fatal("a nonce from replica A must work on replica B")
	}
	if a.Consume(n) || b.Consume(n) {
		t.Fatal("a nonce is single-use across replicas")
	}
	if b.Consume("never-issued") {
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
	if b.Consume(stale) {
		t.Fatal("an expired nonce must be refused")
	}
}
