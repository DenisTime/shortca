// Package pgstore keeps shortca's state in PostgreSQL, so several replicas
// can serve at once. It meets the same contract as the file store
// (internal/storetest): the same JSON objects, the same transitions, with
// row locks where the file store holds its mutex.
package pgstore

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DenisTime/shortca/internal/store"
)

//go:embed schema.sql
var schema string

const schemaVersion = 1

// opTimeout bounds every operation, so a database outage turns into an
// error (a 503 for the client) in seconds rather than a hung request.
const opTimeout = 5 * time.Second

var serialRE = regexp.MustCompile(`^[0-9a-f]{1,64}$`)

// Store is a PostgreSQL-backed store. It is safe for concurrent use, also
// by several processes.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects and applies the schema (under an advisory lock, so replicas
// starting together do not race).
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	s := &Store{pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database schema: %w", err)
	}
	return s, nil
}

// Close closes the connection pool.
func (s *Store) Close() { s.pool.Close() }

func (s *Store) migrate(ctx context.Context) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock(hashtext('shortca-schema'))"); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock(hashtext('shortca-schema'))")
	}()
	if _, err := conn.Exec(ctx, schema); err != nil {
		return err
	}
	var v int
	switch err := conn.QueryRow(ctx, "SELECT version FROM schema_version").Scan(&v); {
	case errors.Is(err, pgx.ErrNoRows):
		_, err = conn.Exec(ctx, "INSERT INTO schema_version (version) VALUES ($1)", schemaVersion)
		return err
	case err != nil:
		return err
	case v > schemaVersion:
		return fmt.Errorf("the database has schema version %d; this shortca knows %d", v, schemaVersion)
	}
	return nil
}

func ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), opTimeout)
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

// tx runs f in a transaction.
func (s *Store) tx(f func(context.Context, pgx.Tx) error) error {
	c, cancel := ctx()
	defer cancel()
	return pgx.BeginFunc(c, s.pool, func(tx pgx.Tx) error { return f(c, tx) })
}

func getJSON[T any](s *Store, query string, args ...any) (T, error) {
	var v T
	c, cancel := ctx()
	defer cancel()
	var b []byte
	if err := s.pool.QueryRow(c, query, args...).Scan(&b); err != nil {
		return v, notFound(err)
	}
	return v, json.Unmarshal(b, &v)
}

func listJSON[T any](s *Store, query string, args ...any) ([]T, error) {
	c, cancel := ctx()
	defer cancel()
	rows, err := s.pool.Query(c, query, args...)
	if err != nil {
		return nil, err
	}
	bs, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(bs))
	for _, b := range bs {
		var v T
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// --- accounts ---

// CreateAccount returns the account for a key thumbprint, creating it if
// needed; existed reports whether it was already there.
func (s *Store) CreateAccount(thumbprint string, jwk json.RawMessage, contact []string, eabKID string, now time.Time) (store.Account, bool, error) {
	if a, err := s.AccountByThumbprint(thumbprint); err == nil {
		return a, true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.Account{}, false, err
	}
	a := store.Account{ID: store.NewID(), Thumbprint: thumbprint, JWK: jwk, Contact: contact, Status: store.StatusValid, CreatedAt: now, EABKeyID: eabKID}
	b, err := json.Marshal(a)
	if err != nil {
		return store.Account{}, false, err
	}
	c, cancel := ctx()
	defer cancel()
	tag, err := s.pool.Exec(c, "INSERT INTO accounts (id, thumbprint, data) VALUES ($1, $2, $3) ON CONFLICT (thumbprint) DO NOTHING", a.ID, thumbprint, b)
	if err != nil {
		return store.Account{}, false, err
	}
	if tag.RowsAffected() == 0 { // another replica registered the same key just now
		existing, err := s.AccountByThumbprint(thumbprint)
		return existing, err == nil, err
	}
	return a, false, nil
}

// UpdateAccount changes an account atomically.
func (s *Store) UpdateAccount(id string, f func(*store.Account)) error {
	return s.tx(func(c context.Context, tx pgx.Tx) error {
		var b []byte
		if err := tx.QueryRow(c, "SELECT data FROM accounts WHERE id = $1 FOR UPDATE", id).Scan(&b); err != nil {
			return fmt.Errorf("account %s: %w", id, notFound(err))
		}
		var a store.Account
		if err := json.Unmarshal(b, &a); err != nil {
			return err
		}
		f(&a)
		if b, err := json.Marshal(a); err != nil {
			return err
		} else if _, err := tx.Exec(c, "UPDATE accounts SET data = $2 WHERE id = $1", id, b); err != nil {
			return err
		}
		return nil
	})
}

// AccountByID looks an account up by its ID.
func (s *Store) AccountByID(id string) (store.Account, error) {
	return getJSON[store.Account](s, "SELECT data FROM accounts WHERE id = $1", id)
}

// AccountByThumbprint looks an account up by its key thumbprint.
func (s *Store) AccountByThumbprint(tp string) (store.Account, error) {
	return getJSON[store.Account](s, "SELECT data FROM accounts WHERE thumbprint = $1", tp)
}

// --- orders ---

// NewOrder stores an order and assigns its ID.
func (s *Store) NewOrder(o store.Order) (store.Order, error) {
	o.ID = store.NewID()
	b, err := json.Marshal(o)
	if err != nil {
		return store.Order{}, err
	}
	c, cancel := ctx()
	defer cancel()
	if _, err := s.pool.Exec(c, "INSERT INTO orders (id, account_id, status, expires, lease_owner, lease_until, data) VALUES ($1, $2, $3, $4, $5, $6, $7)",
		o.ID, o.AccountID, o.Status, o.Expires, o.Lease.Owner, o.Lease.Until, b); err != nil {
		return store.Order{}, err
	}
	return o, nil
}

// Order returns an order.
func (s *Store) Order(id string) (store.Order, error) {
	return getJSON[store.Order](s, "SELECT data FROM orders WHERE id = $1", id)
}

// UpdateOrder changes an order atomically (the row is locked while f runs).
func (s *Store) UpdateOrder(id string, f func(*store.Order) error) error {
	return s.tx(func(c context.Context, tx pgx.Tx) error {
		var b []byte
		if err := tx.QueryRow(c, "SELECT data FROM orders WHERE id = $1 FOR UPDATE", id).Scan(&b); err != nil {
			return fmt.Errorf("order %s: %w", id, notFound(err))
		}
		var o store.Order
		if err := json.Unmarshal(b, &o); err != nil {
			return err
		}
		if err := f(&o); err != nil {
			return err
		}
		o.ID = id
		return writeOrder(c, tx, o)
	})
}

// OrdersOf counts an account's orders, whatever their status.
func (s *Store) OrdersOf(accountID string) (int, error) {
	c, cancel := ctx()
	defer cancel()
	var n int
	err := s.pool.QueryRow(c, "SELECT count(*) FROM orders WHERE account_id = $1", accountID).Scan(&n)
	return n, err
}

// OrdersByAccount lists an account's order IDs.
func (s *Store) OrdersByAccount(accountID string) ([]string, error) {
	c, cancel := ctx()
	defer cancel()
	rows, err := s.pool.Query(c, "SELECT id FROM orders WHERE account_id = $1", accountID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ProcessingOrders returns the orders between "processing" and "valid".
func (s *Store) ProcessingOrders() ([]store.Order, error) {
	return listJSON[store.Order](s, "SELECT data FROM orders WHERE status = 'processing'")
}

// --- authorizations ---

// NewAuthz stores an authorization, assigning IDs to it and its challenges.
func (s *Store) NewAuthz(z store.Authz) (store.Authz, error) {
	z.ID = store.NewID()
	z.Challenges = append([]store.Challenge(nil), z.Challenges...)
	for i := range z.Challenges {
		z.Challenges[i].ID = store.NewID()
	}
	b, err := json.Marshal(z)
	if err != nil {
		return store.Authz{}, err
	}
	err = s.tx(func(c context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(c, "INSERT INTO authzs (id, account_id, status, expires, processing, lease_owner, lease_until, data) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
			z.ID, z.AccountID, z.Status, z.Expires, store.ValidatingNow(z), z.Lease.Owner, z.Lease.Until, b); err != nil {
			return err
		}
		for _, ch := range z.Challenges {
			if _, err := tx.Exec(c, "INSERT INTO challenges (id, authz_id) VALUES ($1, $2)", ch.ID, z.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return store.Authz{}, err
	}
	return z, nil
}

// Authz returns an authorization.
func (s *Store) Authz(id string) (store.Authz, error) {
	return getJSON[store.Authz](s, "SELECT data FROM authzs WHERE id = $1", id)
}

// AuthzForChallenge finds the authorization a challenge belongs to.
func (s *Store) AuthzForChallenge(challengeID string) (store.Authz, error) {
	return getJSON[store.Authz](s, "SELECT a.data FROM challenges c JOIN authzs a ON a.id = c.authz_id WHERE c.id = $1", challengeID)
}

// UpdateAuthz changes an authorization atomically.
func (s *Store) UpdateAuthz(id string, f func(*store.Authz) error) error {
	return s.tx(func(c context.Context, tx pgx.Tx) error {
		var b []byte
		if err := tx.QueryRow(c, "SELECT data FROM authzs WHERE id = $1 FOR UPDATE", id).Scan(&b); err != nil {
			return fmt.Errorf("authorization %s: %w", id, notFound(err))
		}
		var z store.Authz
		if err := json.Unmarshal(b, &z); err != nil {
			return err
		}
		if err := f(&z); err != nil {
			return err
		}
		z.ID = id
		return writeAuthz(c, tx, z)
	})
}

// ValidAuthzNames returns the names an account holds valid, unexpired
// authorizations for; a wildcard authorization appears as "*.<name>".
func (s *Store) ValidAuthzNames(accountID string, now time.Time) (map[string]bool, error) {
	zs, err := listJSON[store.Authz](s, "SELECT data FROM authzs WHERE account_id = $1 AND status = 'valid' AND expires > $2", accountID, now)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, z := range zs {
		if z.Wildcard {
			names["*."+z.Identifier] = true
		} else {
			names[z.Identifier] = true
		}
	}
	return names, nil
}

// Processing returns the authorizations with a challenge being validated.
func (s *Store) Processing() ([]store.Authz, error) {
	return listJSON[store.Authz](s, "SELECT data FROM authzs WHERE processing")
}

// --- housekeeping ---

// Counts reports how many accounts, orders and authorizations exist.
func (s *Store) Counts() (store.Counts, error) {
	c, cancel := ctx()
	defer cancel()
	var n store.Counts
	err := s.pool.QueryRow(c, "SELECT (SELECT count(*) FROM accounts), (SELECT count(*) FROM orders), (SELECT count(*) FROM authzs)").
		Scan(&n.Accounts, &n.Orders, &n.Authzs)
	return n, err
}

// Sweep drops expired orders and authorizations (challenges go with them).
func (s *Store) Sweep(now time.Time) error {
	return s.tx(func(c context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(c, "DELETE FROM orders WHERE expires < $1", now); err != nil {
			return err
		}
		_, err := tx.Exec(c, "DELETE FROM authzs WHERE expires < $1", now)
		return err
	})
}

// --- certificates ---

// PutCert stores an issued certificate chain under its hex serial.
func (s *Store) PutCert(serial, accountID string, pemChain []byte, notAfter time.Time) error {
	if !serialRE.MatchString(serial) {
		return fmt.Errorf("bad serial %q", serial)
	}
	c, cancel := ctx()
	defer cancel()
	_, err := s.pool.Exec(c, "INSERT INTO certs (serial, account_id, not_after, pem) VALUES ($1, $2, $3, $4)", serial, accountID, notAfter, pemChain)
	return err
}

// Cert returns a stored certificate.
func (s *Store) Cert(serial string) (store.CertRecord, error) {
	if !serialRE.MatchString(serial) {
		return store.CertRecord{}, store.ErrNotFound
	}
	c, cancel := ctx()
	defer cancel()
	var r store.CertRecord
	err := s.pool.QueryRow(c, "SELECT pem, account_id, revoked FROM certs WHERE serial = $1", serial).Scan(&r.PEM, &r.Account, &r.Revoked)
	return r, notFound(err)
}

// MarkRevoked records a revocation; already reports a previous one.
func (s *Store) MarkRevoked(serial string) (bool, error) {
	if !serialRE.MatchString(serial) {
		return false, fmt.Errorf("bad serial %q", serial)
	}
	c, cancel := ctx()
	defer cancel()
	var revoked bool
	err := s.pool.QueryRow(c, `WITH old AS (SELECT revoked FROM certs WHERE serial = $1 FOR UPDATE)
		UPDATE certs SET revoked = true FROM old WHERE serial = $1 RETURNING old.revoked`, serial).Scan(&revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("certificate %s: %w", serial, store.ErrNotFound)
	}
	return revoked, err
}

// PruneCerts deletes the certificates that expired before before.
func (s *Store) PruneCerts(before time.Time) (int, error) {
	c, cancel := ctx()
	defer cancel()
	tag, err := s.pool.Exec(c, "DELETE FROM certs WHERE not_after < $1", before)
	return int(tag.RowsAffected()), err
}

// ClaimWork leases unfinished work to owner (see acme.Store). Rows another
// claimer holds locked are skipped, so concurrent claims split the work.
func (s *Store) ClaimWork(owner string, now time.Time, lease time.Duration, reclaimOwn bool) ([]store.Authz, []store.Order, error) {
	var zs []store.Authz
	var os []store.Order
	err := s.tx(func(c context.Context, tx pgx.Tx) error {
		zs, os = nil, nil
		cond := fmt.Sprintf("(lease_until <= $1 OR ($3 AND lease_owner = $2)) LIMIT %d FOR UPDATE SKIP LOCKED", store.ClaimLimit)
		rows, err := tx.Query(c, "SELECT data FROM authzs WHERE processing AND status = 'pending' AND "+cond, now, owner, reclaimOwn)
		if err != nil {
			return err
		}
		bs, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return err
		}
		for _, b := range bs {
			var z store.Authz
			if err := json.Unmarshal(b, &z); err != nil {
				return err
			}
			z.Lease = store.Lease{Owner: owner, Token: store.NewID(), Until: now.Add(lease)}
			if err := writeAuthz(c, tx, z); err != nil {
				return err
			}
			zs = append(zs, z)
		}
		rows, err = tx.Query(c, "SELECT data FROM orders WHERE status = 'processing' AND "+cond, now, owner, reclaimOwn)
		if err != nil {
			return err
		}
		if bs, err = pgx.CollectRows(rows, pgx.RowTo[[]byte]); err != nil {
			return err
		}
		for _, b := range bs {
			var o store.Order
			if err := json.Unmarshal(b, &o); err != nil {
				return err
			}
			o.Lease = store.Lease{Owner: owner, Token: store.NewID(), Until: now.Add(lease)}
			if err := writeOrder(c, tx, o); err != nil {
				return err
			}
			os = append(os, o)
		}
		return nil
	})
	return zs, os, err
}

// writeOrder and writeAuthz store an object and keep the queried columns,
// the lease included, in step with it.
func writeOrder(c context.Context, tx pgx.Tx, o store.Order) error {
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	_, err = tx.Exec(c, "UPDATE orders SET status = $2, expires = $3, lease_owner = $4, lease_until = $5, data = $6 WHERE id = $1",
		o.ID, o.Status, o.Expires, o.Lease.Owner, o.Lease.Until, b)
	return err
}

func writeAuthz(c context.Context, tx pgx.Tx, z store.Authz) error {
	b, err := json.Marshal(z)
	if err != nil {
		return err
	}
	_, err = tx.Exec(c, "UPDATE authzs SET status = $2, expires = $3, processing = $4, lease_owner = $5, lease_until = $6, data = $7 WHERE id = $1",
		z.ID, z.Status, z.Expires, store.ValidatingNow(z), z.Lease.Owner, z.Lease.Until, b)
	return err
}

// DeleteCert removes a certificate; an absent one is not an error.
func (s *Store) DeleteCert(serial string) error {
	if !serialRE.MatchString(serial) {
		return fmt.Errorf("bad serial %q", serial)
	}
	c, cancel := ctx()
	defer cancel()
	_, err := s.pool.Exec(c, "DELETE FROM certs WHERE serial = $1", serial)
	return err
}
