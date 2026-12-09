package pgstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5"

	"github.com/DenisTime/shortca/internal/ca"
)

// caFiles keeps the CA's material in the ca_files table. Private keys are
// sealed with AES-256-GCM under the key-encryption key (which never enters
// the database), with the file's name as associated data, so a sealed key
// cannot be swapped for another's. Creating the CA and rotating the
// intermediate take a session-level advisory lock, released if the
// process dies.
type caFiles struct {
	s    *Store
	aead cipher.AEAD
}

// CAFiles returns the CA's files in the database; kek is the 32-byte
// key-encryption key.
func (s *Store) CAFiles(kek []byte) (ca.Files, error) {
	if len(kek) != 32 {
		return nil, fmt.Errorf("the key-encryption key must be 32 bytes, got %d", len(kek))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &caFiles{s: s, aead: aead}, nil
}

func (f *caFiles) Read(name string) ([]byte, error) {
	c, cancel := ctx()
	defer cancel()
	var data []byte
	var sealed bool
	err := f.s.pool.QueryRow(c, "SELECT data, sealed FROM ca_files WHERE name = $1", name).Scan(&data, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%s: %w", name, fs.ErrNotExist)
	}
	if err != nil || !sealed {
		return data, err
	}
	n := f.aead.NonceSize()
	if len(data) < n {
		return nil, fmt.Errorf("%s: sealed data is truncated", name)
	}
	plain, err := f.aead.Open(nil, data[:n], data[n:], []byte(name))
	if err != nil {
		return nil, fmt.Errorf("%s cannot be unsealed: is this the right key-encryption key?", name)
	}
	return plain, nil
}

func (f *caFiles) Write(name string, b []byte, secret bool) error {
	if secret {
		nonce := make([]byte, f.aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		b = f.aead.Seal(nonce, nonce, b, []byte(name))
	}
	c, cancel := ctx()
	defer cancel()
	_, err := f.s.pool.Exec(c, `INSERT INTO ca_files (name, data, sealed) VALUES ($1, $2, $3)
		ON CONFLICT (name) DO UPDATE SET data = excluded.data, sealed = excluded.sealed`, name, b, secret)
	return err
}

func (f *caFiles) Remove(name string) error {
	c, cancel := ctx()
	defer cancel()
	_, err := f.s.pool.Exec(c, "DELETE FROM ca_files WHERE name = $1", name)
	return err
}

func (f *caFiles) Lock(ctx context.Context) (func(), error) {
	conn, err := f.s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock(hashtext('shortca-ca'))"); err != nil {
		conn.Release()
		return nil, err
	}
	return func() {
		// Bounded: a database that stopped answering must not hang the
		// caller. If the unlock fails, the connection is closed instead,
		// which ends the session and with it the lock.
		ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
		defer cancel()
		if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock(hashtext('shortca-ca'))"); err != nil {
			_ = conn.Hijack().Close(ctx)
			return
		}
		conn.Release()
	}, nil
}
