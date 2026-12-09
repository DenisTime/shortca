package ca

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// Files is where the CA keeps its material: root.pem, root.key,
// intermediate.pem, intermediate.key, intermediate-prev.pem and the staged
// intermediate-next.pem. A directory serves one replica; pgstore keeps
// them in the database, private keys sealed, for several.
type Files interface {
	// Read returns a file's content; an absent file is an error matching
	// fs.ErrNotExist.
	Read(name string) ([]byte, error)
	// Write replaces a file atomically. secret marks private key material.
	Write(name string, b []byte, secret bool) error
	// Remove deletes a file; an absent file is not an error.
	Remove(name string) error
	// Lock serialises creating the CA and rotating the intermediate
	// between replicas.
	Lock(ctx context.Context) (unlock func(), err error)
}

// Dir keeps the CA's files in a directory: keys mode 0600, every write
// atomic and durable. One process uses it, so Lock does nothing.
type Dir string

// Read implements Files.
func (d Dir) Read(name string) ([]byte, error) { return os.ReadFile(filepath.Join(string(d), name)) }

// Write implements Files.
func (d Dir) Write(name string, b []byte, secret bool) error {
	mode := os.FileMode(0o644)
	if secret {
		mode = 0o600
	}
	return writeFile(filepath.Join(string(d), name), b, mode)
}

// Remove implements Files.
func (d Dir) Remove(name string) error {
	if err := os.Remove(filepath.Join(string(d), name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(string(d))
}

// Lock implements Files.
func (d Dir) Lock(context.Context) (func(), error) { return func() {}, nil }
