package pgstore

import (
	"context"
	"os"
	"testing"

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
