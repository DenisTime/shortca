package pgstore

import (
	"crypto/rand"
	"encoding/base64"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Nonces are anti-replay nonces shared by every replica (RFC 8555 §6.5): a
// nonce issued by one is accepted once by any, using the database's clock.
type Nonces struct{ s *Store }

// Nonces returns the shared nonce set.
func (s *Store) Nonces() *Nonces { return &Nonces{s} }

// Issue returns a fresh nonce. If the database is down the nonce is still
// returned; it will simply be refused (badNonce) and the client retries.
func (n *Nonces) Issue() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	v := base64.RawURLEncoding.EncodeToString(b)
	c, cancel := ctx()
	defer cancel()
	_, _ = n.s.pool.Exec(c, "INSERT INTO nonces (value) VALUES ($1)", v)
	return v
}

// Consume reports whether v was issued, unexpired and unused, and uses it
// up. An error is the database failing: the caller answers 503, not
// badNonce, which clients would retry forever.
func (n *Nonces) Consume(v string) (bool, error) {
	c, cancel := ctx()
	defer cancel()
	var fresh bool
	err := n.s.pool.QueryRow(c, "DELETE FROM nonces WHERE value = $1 RETURNING created > now() - interval '1 hour'", v).Scan(&fresh)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil && fresh, err
}

// Purge drops expired nonces.
func (n *Nonces) Purge() {
	c, cancel := ctx()
	defer cancel()
	_, _ = n.s.pool.Exec(c, "DELETE FROM nonces WHERE created < now() - interval '1 hour'")
}
