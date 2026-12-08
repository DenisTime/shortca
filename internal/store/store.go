// Package store keeps shortca's state, all of it persisted: accounts and
// issued certificates, and also orders, authorizations and challenges. A
// CA restart must not lose an order in flight: cert-manager treats a 404
// on an order as a failed issuance and backs off for an hour, longer than
// a short-lived certificate has left. (An earlier design kept orders in
// memory; the kind chaos demo caught it.)
package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Statuses (RFC 8555 §7.1.6).
const (
	StatusPending     = "pending"
	StatusReady       = "ready"
	StatusProcessing  = "processing"
	StatusValid       = "valid"
	StatusInvalid     = "invalid"
	StatusDeactivated = "deactivated"
	StatusRevoked     = "revoked"
)

// Account is a registered ACME account.
type Account struct {
	ID         string          `json:"id"`
	Thumbprint string          `json:"thumbprint"`
	JWK        json.RawMessage `json:"jwk"`
	Contact    []string        `json:"contact,omitempty"`
	Status     string          `json:"status"`
	CreatedAt  time.Time       `json:"created_at"`
}

// Order is an ACME order.
type Order struct {
	ID          string
	AccountID   string
	Status      string
	Expires     time.Time
	Identifiers []string
	NotBefore   time.Time
	NotAfter    time.Time
	AuthzIDs    []string
	CertSerial  string
	Error       string
}

// Authz is an ACME authorization for one identifier.
type Authz struct {
	ID         string
	AccountID  string
	Identifier string
	Status     string
	Expires    time.Time
	Challenges []Challenge
}

// Challenge is one way to prove control of an identifier.
type Challenge struct {
	ID        string
	Type      string
	Token     string
	Status    string
	Validated time.Time
	Error     string
}

// Store is safe for concurrent use. Getters return copies.
type Store struct {
	mu         sync.Mutex
	dir        string
	accounts   map[string]*Account
	byThumb    map[string]string
	orders     map[string]*Order
	authzs     map[string]*Authz
	challenges map[string]string // challenge ID -> authz ID
}

// Open loads the persisted state in dir, creating dir if needed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, accounts: map[string]*Account{}, byThumb: map[string]string{},
		orders: map[string]*Order{}, authzs: map[string]*Authz{}, challenges: map[string]string{}}
	b, err := os.ReadFile(filepath.Join(dir, "accounts.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var list []*Account
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, fmt.Errorf("accounts.json is corrupt: %w", err)
		}
		for _, a := range list {
			s.accounts[a.ID] = a
			s.byThumb[a.Thumbprint] = a.ID
		}
	}
	if err := loadDir(filepath.Join(dir, "orders"), func(b []byte) error {
		var o Order
		if err := json.Unmarshal(b, &o); err != nil {
			return err
		}
		s.orders[o.ID] = &o
		return nil
	}); err != nil {
		return nil, err
	}
	if err := loadDir(filepath.Join(dir, "authz"), func(b []byte) error {
		var z Authz
		if err := json.Unmarshal(b, &z); err != nil {
			return err
		}
		s.authzs[z.ID] = &z
		for _, c := range z.Challenges {
			s.challenges[c.ID] = z.ID
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return s, nil
}

// loadDir feeds every *.json file in dir to f.
func loadDir(dir string, f func([]byte) error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		if !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		if err := f(b); err != nil {
			return fmt.Errorf("%s is corrupt: %w", filepath.Join(dir, e.Name()), err)
		}
	}
	return nil
}

// Each order and authorization is its own file, so a mutation costs one
// small write however many are pending.
func (s *Store) saveOrderLocked(o *Order) error {
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "orders", o.ID+".json"), b)
}

func (s *Store) saveAuthzLocked(z *Authz) error {
	b, err := json.Marshal(z)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "authz", z.ID+".json"), b)
}

// NewID returns a random URL-safe identifier.
func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// CreateAccount returns the account for a key thumbprint, creating and
// persisting it if needed; existed reports whether it was already there.
func (s *Store) CreateAccount(thumbprint string, jwk json.RawMessage, contact []string, now time.Time) (Account, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.byThumb[thumbprint]; ok {
		return *s.accounts[id], true, nil
	}
	a := &Account{ID: NewID(), Thumbprint: thumbprint, JWK: jwk, Contact: contact, Status: StatusValid, CreatedAt: now}
	s.accounts[a.ID] = a
	s.byThumb[thumbprint] = a.ID
	if err := s.saveAccountsLocked(); err != nil {
		delete(s.accounts, a.ID)
		delete(s.byThumb, thumbprint)
		return Account{}, false, err
	}
	return *a, false, nil
}

// UpdateAccount changes an account and persists it.
func (s *Store) UpdateAccount(id string, f func(*Account)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return errors.New("no such account")
	}
	f(a)
	return s.saveAccountsLocked()
}

func (s *Store) saveAccountsLocked() error {
	list := make([]*Account, 0, len(s.accounts))
	for _, a := range s.accounts {
		list = append(list, a)
	}
	b, err := json.Marshal(list) // not MarshalIndent: it would reformat the stored JWKs
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "accounts.json"), b)
}

// AccountByID looks an account up by its ID.
func (s *Store) AccountByID(id string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return Account{}, false
	}
	return *a, true
}

// AccountByThumbprint looks an account up by its key thumbprint.
func (s *Store) AccountByThumbprint(tp string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byThumb[tp]
	if !ok {
		return Account{}, false
	}
	return *s.accounts[id], true
}

// NewOrder stores an order and assigns its ID.
func (s *Store) NewOrder(o Order) (Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o.ID = NewID()
	s.orders[o.ID] = &o
	if err := s.saveOrderLocked(&o); err != nil {
		delete(s.orders, o.ID)
		return Order{}, err
	}
	return o, nil
}

// PendingOrders counts an account's orders that are not finished yet.
func (s *Store) PendingOrders(accountID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, o := range s.orders {
		if o.AccountID == accountID && (o.Status == StatusPending || o.Status == StatusReady || o.Status == StatusProcessing) {
			n++
		}
	}
	return n
}

// Order returns a copy of an order.
func (s *Store) Order(id string) (Order, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orders[id]
	if !ok {
		return Order{}, false
	}
	c := *o
	c.Identifiers = append([]string(nil), o.Identifiers...)
	c.AuthzIDs = append([]string(nil), o.AuthzIDs...)
	return c, true
}

// OrdersByAccount lists the (in-memory) order IDs of an account.
func (s *Store) OrdersByAccount(accountID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id, o := range s.orders {
		if o.AccountID == accountID {
			out = append(out, id)
		}
	}
	return out
}

// UpdateOrder changes an order atomically.
func (s *Store) UpdateOrder(id string, f func(*Order) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orders[id]
	if !ok {
		return errors.New("no such order")
	}
	if err := f(o); err != nil {
		return err
	}
	return s.saveOrderLocked(o)
}

// NewAuthz stores an authorization, assigning IDs to it and its challenges.
func (s *Store) NewAuthz(z Authz) (Authz, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z.ID = NewID()
	z.Challenges = append([]Challenge(nil), z.Challenges...)
	for i := range z.Challenges {
		z.Challenges[i].ID = NewID()
		s.challenges[z.Challenges[i].ID] = z.ID
	}
	s.authzs[z.ID] = &z
	if err := s.saveAuthzLocked(&z); err != nil {
		return Authz{}, err
	}
	return s.copyAuthz(&z), nil
}

// Processing returns the authorizations that have a challenge being
// validated: after a restart their validation must be resumed.
func (s *Store) Processing() []Authz {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Authz
	for _, z := range s.authzs {
		for _, c := range z.Challenges {
			if c.Status == StatusProcessing {
				out = append(out, s.copyAuthz(z))
				break
			}
		}
	}
	return out
}

func (s *Store) copyAuthz(z *Authz) Authz {
	c := *z
	c.Challenges = append([]Challenge(nil), z.Challenges...)
	return c
}

// Authz returns a copy of an authorization.
func (s *Store) Authz(id string) (Authz, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z, ok := s.authzs[id]
	if !ok {
		return Authz{}, false
	}
	return s.copyAuthz(z), true
}

// AuthzForChallenge finds the authorization a challenge belongs to.
func (s *Store) AuthzForChallenge(challengeID string) (Authz, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	zid, ok := s.challenges[challengeID]
	if !ok {
		return Authz{}, false
	}
	z, ok := s.authzs[zid]
	if !ok {
		return Authz{}, false
	}
	return s.copyAuthz(z), true
}

// UpdateAuthz changes an authorization atomically.
func (s *Store) UpdateAuthz(id string, f func(*Authz) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	z, ok := s.authzs[id]
	if !ok {
		return errors.New("no such authorization")
	}
	if err := f(z); err != nil {
		return err
	}
	return s.saveAuthzLocked(z)
}

// Sweep drops expired orders and authorizations.
func (s *Store) Sweep(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, o := range s.orders {
		if now.After(o.Expires) {
			delete(s.orders, id)
			_ = os.Remove(filepath.Join(s.dir, "orders", id+".json"))
		}
	}
	for id, z := range s.authzs {
		if now.After(z.Expires) {
			for _, c := range z.Challenges {
				delete(s.challenges, c.ID)
			}
			delete(s.authzs, id)
			_ = os.Remove(filepath.Join(s.dir, "authz", id+".json"))
		}
	}
}

var serialRE = regexp.MustCompile(`^[0-9a-f]{1,64}$`)

type certFile struct {
	Account string `json:"account"`
	PEM     []byte `json:"pem"`
	Revoked bool   `json:"revoked,omitempty"`
}

// PutCert persists an issued certificate chain under its hex serial.
func (s *Store) PutCert(serial, accountID string, pemChain []byte) error {
	if !serialRE.MatchString(serial) {
		return fmt.Errorf("bad serial %q", serial)
	}
	b, err := json.Marshal(certFile{Account: accountID, PEM: pemChain})
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "certs", serial+".json"), b)
}

// Cert returns a persisted certificate chain and the account that ordered it.
func (s *Store) Cert(serial string) (pemChain []byte, accountID string, ok bool) {
	if !serialRE.MatchString(serial) {
		return nil, "", false
	}
	b, err := os.ReadFile(filepath.Join(s.dir, "certs", serial+".json"))
	if err != nil {
		return nil, "", false
	}
	var f certFile
	if json.Unmarshal(b, &f) != nil {
		return nil, "", false
	}
	return f.PEM, f.Account, true
}

// MarkRevoked records a revocation; already reports a previous one.
func (s *Store) MarkRevoked(serial string) (already bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !serialRE.MatchString(serial) {
		return false, fmt.Errorf("bad serial %q", serial)
	}
	path := filepath.Join(s.dir, "certs", serial+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("unknown certificate %s", serial)
	}
	var f certFile
	if err := json.Unmarshal(b, &f); err != nil {
		return false, err
	}
	if f.Revoked {
		return true, nil
	}
	f.Revoked = true
	if b, err = json.Marshal(f); err != nil {
		return false, err
	}
	return false, writeAtomic(path, b)
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
