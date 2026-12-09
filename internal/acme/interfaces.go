package acme

import (
	"encoding/json"
	"time"

	"github.com/DenisTime/shortca/internal/store"
)

// Store is the CA's state. internal/store keeps it in a directory (one
// replica); internal/pgstore keeps it in PostgreSQL (several replicas).
// Getters return store.ErrNotFound (possibly wrapped) for an absent
// object; any other error is the storage failing, answered with a 503.
// Update functions apply f to a copy and persist it atomically, so a
// failing f or a failed write changes nothing.
type Store interface {
	CreateAccount(thumbprint string, jwk json.RawMessage, contact []string, eabKID string, now time.Time) (store.Account, bool, error)
	UpdateAccount(id string, f func(*store.Account)) error
	AccountByID(id string) (store.Account, error)
	AccountByThumbprint(tp string) (store.Account, error)

	NewOrder(o store.Order) (store.Order, error)
	Order(id string) (store.Order, error)
	UpdateOrder(id string, f func(*store.Order) error) error
	OrdersOf(accountID string) (int, error)
	OrdersByAccount(accountID string) ([]string, error)
	ProcessingOrders() ([]store.Order, error)

	NewAuthz(z store.Authz) (store.Authz, error)
	Authz(id string) (store.Authz, error)
	AuthzForChallenge(challengeID string) (store.Authz, error)
	UpdateAuthz(id string, f func(*store.Authz) error) error
	ValidAuthzNames(accountID string, now time.Time) (map[string]bool, error)
	Processing() ([]store.Authz, error)

	Counts() (store.Counts, error)
	Sweep(now time.Time) error

	// ClaimWork leases unfinished work (challenges being validated, orders
	// being issued) to owner: work whose lease expired, and with
	// reclaimOwn also owner's own unexpired leases (a restarted replica's
	// first claim). Each claimed item gets a new lease token; concurrent
	// claims never hand one item to two owners.
	ClaimWork(owner string, now time.Time, lease time.Duration, reclaimOwn bool) ([]store.Authz, []store.Order, error)

	PutCert(serial, accountID string, pemChain []byte, notAfter time.Time) error
	Cert(serial string) (store.CertRecord, error)
	MarkRevoked(serial string) (already bool, err error)
	// DeleteCert removes a certificate; an absent one is not an error.
	DeleteCert(serial string) error
	PruneCerts(before time.Time) (int, error)
}

// Nonces are single-use anti-replay tokens (RFC 8555 §6.5). The default
// lives in memory; pgstore shares them between replicas.
type Nonces interface {
	Issue() string
	// Consume reports whether v was issued, unexpired and unused, and uses
	// it up; an error is the storage failing (a 503, not badNonce).
	Consume(v string) (bool, error)
	Purge()
}

var _ Store = (*store.Store)(nil)
