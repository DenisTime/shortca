// Package store keeps shortca's state, all of it persisted, one file per
// object: accounts and issued certificates, and also orders,
// authorizations and challenges. A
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

// ErrNotFound is returned (possibly wrapped) for an object that does not
// exist. Any other error is the store failing.
var ErrNotFound = errors.New("not found")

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
	EABKeyID   string          `json:"eab_kid,omitempty"` // the External Account Binding it registered with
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
	// CSR is stored with the move to "processing", so an issuance a crash
	// interrupted can be finished at the next start.
	CSR []byte `json:",omitempty"`
	// Lease is held by the replica issuing the certificate.
	Lease Lease `json:",omitzero"`
}

// Lease says which replica works on an object, until when, and with which
// token: a result is written only by the holder of the current token, so a
// worker whose lease expired and was claimed by another cannot overwrite
// the newer result.
type Lease struct {
	Owner string
	Token string
	Until time.Time
}

// Authz is an ACME authorization for one identifier.
type Authz struct {
	ID         string
	AccountID  string
	Identifier string
	Wildcard   bool // the order asked for "*.<Identifier>" (RFC 8555 §7.1.3)
	Status     string
	Expires    time.Time
	Challenges []Challenge
	Lease      Lease `json:",omitzero"` // held by the replica validating a challenge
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

// Open loads the persisted state in dir, creating dir if needed. Every
// object is its own file (accounts/, orders/, authz/, certs/), so a change
// costs one small write however much state there is.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		return nil, err
	}
	if err := removeTemps(filepath.Join(dir, "certs")); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, accounts: map[string]*Account{}, byThumb: map[string]string{},
		orders: map[string]*Order{}, authzs: map[string]*Authz{}, challenges: map[string]string{}}
	if err := loadDir(filepath.Join(dir, "accounts"), func(b []byte) error {
		var a Account
		if err := json.Unmarshal(b, &a); err != nil {
			return err
		}
		s.accounts[a.ID] = &a
		s.byThumb[a.Thumbprint] = a.ID
		return nil
	}); err != nil {
		return nil, err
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

// loadDir feeds every *.json file in dir to f, after removing temp files
// a crash left behind.
func loadDir(dir string, f func([]byte) error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := removeTemps(dir); err != nil {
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

func removeTemps(dir string) error {
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) saveAccountLocked(a *Account) error {
	b, err := json.Marshal(a) // not MarshalIndent: it would reformat the stored JWK
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "accounts", a.ID+".json"), b)
}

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
func (s *Store) CreateAccount(thumbprint string, jwk json.RawMessage, contact []string, eabKID string, now time.Time) (Account, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.byThumb[thumbprint]; ok {
		return *s.accounts[id], true, nil
	}
	a := &Account{ID: NewID(), Thumbprint: thumbprint, JWK: jwk, Contact: contact, Status: StatusValid, CreatedAt: now, EABKeyID: eabKID}
	if err := s.saveAccountLocked(a); err != nil {
		return Account{}, false, err
	}
	s.accounts[a.ID] = a
	s.byThumb[thumbprint] = a.ID
	return *a, false, nil
}

// UpdateAccount changes an account and persists it. The change is made
// on a copy, so a failed save leaves the account as it was.
func (s *Store) UpdateAccount(id string, f func(*Account)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return fmt.Errorf("account %s: %w", id, ErrNotFound)
	}
	c := *a
	c.Contact = append([]string(nil), a.Contact...)
	f(&c)
	if err := s.saveAccountLocked(&c); err != nil {
		return err
	}
	s.accounts[id] = &c
	return nil
}

// AccountByID looks an account up by its ID.
func (s *Store) AccountByID(id string) (Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return Account{}, ErrNotFound
	}
	return *a, nil
}

// AccountByThumbprint looks an account up by its key thumbprint.
func (s *Store) AccountByThumbprint(tp string) (Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byThumb[tp]
	if !ok {
		return Account{}, ErrNotFound
	}
	return *s.accounts[id], nil
}

// NewOrder stores an order and assigns its ID.
func (s *Store) NewOrder(o Order) (Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o.ID = NewID()
	if err := s.saveOrderLocked(&o); err != nil {
		return Order{}, err
	}
	s.orders[o.ID] = &o
	return copyOrder(&o), nil
}

// OrdersOf counts an account's orders, whatever their status: an invalid
// or valid order uses memory and disk until it expires just the same.
func (s *Store) OrdersOf(accountID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, o := range s.orders {
		if o.AccountID == accountID {
			n++
		}
	}
	return n, nil
}

// Counts is the size of the state, for global limits.
type Counts struct{ Accounts, Orders, Authzs int }

// Counts reports how many accounts, orders and authorizations exist.
func (s *Store) Counts() (Counts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Counts{Accounts: len(s.accounts), Orders: len(s.orders), Authzs: len(s.authzs)}, nil
}

// ProcessingOrders returns the orders caught between "processing" and
// "valid": after a restart their issuance must be finished.
func (s *Store) ProcessingOrders() ([]Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Order
	for _, o := range s.orders {
		if o.Status == StatusProcessing {
			out = append(out, copyOrder(o))
		}
	}
	return out, nil
}

func copyOrder(o *Order) Order {
	c := *o
	c.Identifiers = append([]string(nil), o.Identifiers...)
	c.AuthzIDs = append([]string(nil), o.AuthzIDs...)
	c.CSR = append([]byte(nil), o.CSR...)
	return c
}

// Order returns a copy of an order.
func (s *Store) Order(id string) (Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orders[id]
	if !ok {
		return Order{}, ErrNotFound
	}
	return copyOrder(o), nil
}

// OrdersByAccount lists the (in-memory) order IDs of an account.
func (s *Store) OrdersByAccount(accountID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id, o := range s.orders {
		if o.AccountID == accountID {
			out = append(out, id)
		}
	}
	return out, nil
}

// UpdateOrder changes an order atomically. The change is made on a copy,
// so a failed save leaves the order as it was.
func (s *Store) UpdateOrder(id string, f func(*Order) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orders[id]
	if !ok {
		return fmt.Errorf("order %s: %w", id, ErrNotFound)
	}
	c := copyOrder(o)
	if err := f(&c); err != nil {
		return err
	}
	if err := s.saveOrderLocked(&c); err != nil {
		return err
	}
	s.orders[id] = &c
	return nil
}

// NewAuthz stores an authorization, assigning IDs to it and its challenges.
func (s *Store) NewAuthz(z Authz) (Authz, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z.ID = NewID()
	z.Challenges = append([]Challenge(nil), z.Challenges...)
	for i := range z.Challenges {
		z.Challenges[i].ID = NewID()
	}
	if err := s.saveAuthzLocked(&z); err != nil {
		return Authz{}, err
	}
	for _, c := range z.Challenges {
		s.challenges[c.ID] = z.ID
	}
	s.authzs[z.ID] = &z
	return s.copyAuthz(&z), nil
}

// ValidAuthzNames returns the names an account holds valid, unexpired
// authorizations for; a wildcard authorization appears as "*.<name>".
func (s *Store) ValidAuthzNames(accountID string, now time.Time) (map[string]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := map[string]bool{}
	for _, z := range s.authzs {
		if z.AccountID == accountID && z.Status == StatusValid && now.Before(z.Expires) {
			if z.Wildcard {
				names["*."+z.Identifier] = true // covers the wildcard, not the base name
			} else {
				names[z.Identifier] = true
			}
		}
	}
	return names, nil
}

// Processing returns the authorizations that have a challenge being
// validated: after a restart their validation must be resumed.
func (s *Store) Processing() ([]Authz, error) {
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
	return out, nil
}

func (s *Store) copyAuthz(z *Authz) Authz {
	c := *z
	c.Challenges = append([]Challenge(nil), z.Challenges...)
	return c
}

// Authz returns a copy of an authorization.
func (s *Store) Authz(id string) (Authz, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z, ok := s.authzs[id]
	if !ok {
		return Authz{}, ErrNotFound
	}
	return s.copyAuthz(z), nil
}

// AuthzForChallenge finds the authorization a challenge belongs to.
func (s *Store) AuthzForChallenge(challengeID string) (Authz, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	zid, ok := s.challenges[challengeID]
	if !ok {
		return Authz{}, ErrNotFound
	}
	z, ok := s.authzs[zid]
	if !ok {
		return Authz{}, ErrNotFound
	}
	return s.copyAuthz(z), nil
}

// UpdateAuthz changes an authorization atomically, on a copy (see
// UpdateOrder).
func (s *Store) UpdateAuthz(id string, f func(*Authz) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	z, ok := s.authzs[id]
	if !ok {
		return fmt.Errorf("authorization %s: %w", id, ErrNotFound)
	}
	c := s.copyAuthz(z)
	if err := f(&c); err != nil {
		return err
	}
	if err := s.saveAuthzLocked(&c); err != nil {
		return err
	}
	s.authzs[id] = &c
	return nil
}

// Sweep drops expired orders and authorizations.
func (s *Store) Sweep(now time.Time) error {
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
	return nil
}

var serialRE = regexp.MustCompile(`^[0-9a-f]{1,64}$`)

type certFile struct {
	Account  string    `json:"account"`
	PEM      []byte    `json:"pem"`
	Revoked  bool      `json:"revoked,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
}

// PutCert persists an issued certificate chain under its hex serial.
func (s *Store) PutCert(serial, accountID string, pemChain []byte, notAfter time.Time) error {
	if !serialRE.MatchString(serial) {
		return fmt.Errorf("bad serial %q", serial)
	}
	b, err := json.Marshal(certFile{Account: accountID, PEM: pemChain, NotAfter: notAfter})
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(s.dir, "certs", serial+".json"), b); err != nil {
		return err
	}
	// The index entry comes second: a crash between the two leaves a
	// certificate that is never pruned, never an entry without a file. A
	// failed index write removes the certificate again (the issuance then
	// fails and the client retries), so no error leaves an orphan.
	hour := filepath.Join(s.dir, "certs", "by-expiry", notAfter.UTC().Format(expiryHour))
	err = os.MkdirAll(hour, 0o700)
	if err == nil {
		err = writeAtomic(filepath.Join(hour, serial), nil)
	}
	if err != nil {
		_ = os.Remove(filepath.Join(s.dir, "certs", serial+".json"))
		return fmt.Errorf("indexing certificate %s: %w", serial, err)
	}
	return nil
}

// CertRecord is an issued certificate as stored.
type CertRecord struct {
	PEM     []byte // the chain
	Account string // who ordered it
	Revoked bool
}

// Cert returns a persisted certificate.
func (s *Store) Cert(serial string) (CertRecord, error) {
	if !serialRE.MatchString(serial) {
		return CertRecord{}, ErrNotFound
	}
	b, err := os.ReadFile(filepath.Join(s.dir, "certs", serial+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return CertRecord{}, ErrNotFound
	}
	if err != nil {
		return CertRecord{}, err
	}
	var f certFile
	if err := json.Unmarshal(b, &f); err != nil {
		return CertRecord{}, fmt.Errorf("certificate %s is corrupt: %w", serial, err)
	}
	return CertRecord{PEM: f.PEM, Account: f.Account, Revoked: f.Revoked}, nil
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
		return false, fmt.Errorf("certificate %s: %w", serial, ErrNotFound)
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
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path)) // without it a power loss can undo the rename
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// expiryHour names an index directory: the UTC hour a certificate expires in.
const expiryHour = "2006010215"

// PruneCerts deletes the certificates that expired before before, using
// the expiry index (certs/by-expiry/<hour>/<serial>), so it touches only
// what it deletes. An hour directory goes only once its whole hour is
// before before. A certificate stored without an index entry is kept.
func (s *Store) PruneCerts(before time.Time) (int, error) {
	idx := filepath.Join(s.dir, "certs", "by-expiry")
	hours, err := os.ReadDir(idx)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	for _, h := range hours {
		t, err := time.Parse(expiryHour, h.Name())
		if err != nil || t.Add(time.Hour).After(before) {
			continue
		}
		serials, err := os.ReadDir(filepath.Join(idx, h.Name()))
		if err != nil {
			return n, err
		}
		for _, e := range serials {
			if !serialRE.MatchString(e.Name()) {
				continue
			}
			err := os.Remove(filepath.Join(s.dir, "certs", e.Name()+".json"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return n, err
			}
			if err == nil {
				n++
			}
		}
		if err := os.RemoveAll(filepath.Join(idx, h.Name())); err != nil {
			return n, err
		}
	}
	return n, nil
}

// Claimable reports whether work under lease l may be claimed by owner:
// the lease expired (or was never taken), or it is owner's own and owner
// asks to reclaim it (its first claim after a restart).
func Claimable(l Lease, owner string, now time.Time, reclaimOwn bool) bool {
	return !now.Before(l.Until) || (reclaimOwn && l.Owner == owner)
}

// ValidatingNow reports whether a challenge of z is being validated.
func ValidatingNow(z Authz) bool {
	for _, c := range z.Challenges {
		if c.Status == StatusProcessing {
			return true
		}
	}
	return false
}

// ClaimLimit is the most authorizations, and the most orders, one ClaimWork
// call takes: a restarted replica does not grab thousands of items only to
// queue them behind its validation slots while their leases run out.
const ClaimLimit = 100

// ClaimWork leases unfinished work to owner (see acme.Store).
func (s *Store) ClaimWork(owner string, now time.Time, lease time.Duration, reclaimOwn bool) ([]Authz, []Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zs []Authz
	var os []Order
	for id, z := range s.authzs {
		if len(zs) == ClaimLimit {
			break
		}
		if z.Status != StatusPending || !ValidatingNow(*z) || !Claimable(z.Lease, owner, now, reclaimOwn) {
			continue
		}
		c := s.copyAuthz(z)
		c.Lease = Lease{Owner: owner, Token: NewID(), Until: now.Add(lease)}
		if err := s.saveAuthzLocked(&c); err != nil {
			return zs, os, err
		}
		s.authzs[id] = &c
		zs = append(zs, s.copyAuthz(&c))
	}
	for id, o := range s.orders {
		if len(os) == ClaimLimit {
			break
		}
		if o.Status != StatusProcessing || !Claimable(o.Lease, owner, now, reclaimOwn) {
			continue
		}
		c := copyOrder(o)
		c.Lease = Lease{Owner: owner, Token: NewID(), Until: now.Add(lease)}
		if err := s.saveOrderLocked(&c); err != nil {
			return zs, os, err
		}
		s.orders[id] = &c
		os = append(os, copyOrder(&c))
	}
	return zs, os, nil
}

// DeleteCert removes a certificate; an absent one is not an error (its
// index entry, if any, is dropped by the next prune).
func (s *Store) DeleteCert(serial string) error {
	if !serialRE.MatchString(serial) {
		return fmt.Errorf("bad serial %q", serial)
	}
	if err := os.Remove(filepath.Join(s.dir, "certs", serial+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
