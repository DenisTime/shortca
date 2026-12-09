package store_test

import (
	"testing"

	"github.com/DenisTime/shortca/internal/acme"
	"github.com/DenisTime/shortca/internal/store"
	"github.com/DenisTime/shortca/internal/storetest"
)

func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) (acme.Store, func() acme.Store) {
		dir := t.TempDir()
		open := func() acme.Store {
			s, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		return open(), open
	})
}
