// Package acme is shortca's RFC 8555 server: JWS-authenticated requests,
// single-use nonces, the account / order / authorization / challenge state
// machine, HTTP-01 validation, finalization, download, revocation, and
// ACME Renewal Information (RFC 9773).
package acme

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/jose"
	"github.com/DenisTime/shortca/internal/store"
)

// Options configure the server.
type Options struct {
	BaseURL       string        // externally visible scheme://host[:port], no trailing slash
	Lifetime      time.Duration // default certificate lifetime (default 24h)
	MaxLifetime   time.Duration // longest validity a client may request (default 7 days)
	HTTP01Address string        // test clusters: dial this host:port for every HTTP-01 check
	DNSResolver   string        // dns-01 lookups go to this host:port (best: the authoritative server); empty = the system resolver
	Now           func() time.Time
	Logger        *slog.Logger

	// Limits on state. Registration is open to anyone who can reach the
	// CA, so per-account limits alone would not bound anything. Past a
	// limit, requests get rateLimited (429) with Retry-After.
	MaxOrdersPerAccount int // orders of any status until they expire (default 300)
	MaxTotalOrders      int // default 10,000
	MaxTotalAuthzs      int // default 50,000
	MaxAccounts         int // default 10,000
	MaxValidations      int // HTTP-01 checks in flight at once (default 64)

	// Nonces shares anti-replay nonces between replicas (pgstore); nil
	// keeps them in this process's memory.
	Nonces Nonces

	// ReplicaID names this replica in leases on unfinished work. It must
	// be stable across restarts of the same replica (a pod name) and
	// unique among running replicas; default "single" (one replica).
	ReplicaID string
	// Lease is how long unfinished work stays with the replica that holds
	// it before another may claim it (default 20 s); ClaimEvery is how
	// often each replica looks for such work (default 2 s).
	Lease, ClaimEvery time.Duration

	AccountsPerMinute int // new accounts, all clients together (default 60)

	// CertRetention is how long an issued certificate is kept after it
	// expires (default 30 days).
	CertRetention time.Duration

	// External Account Binding (RFC 8555 §7.3.4): HMAC keys by key ID,
	// issued by the CA's operator. With RequireEAB, registering needs one.
	EABKeys    map[string][]byte
	RequireEAB bool
}

// Server handles ACME requests.
type Server struct {
	ca          *ca.CA
	st          Store
	o           Options
	mux         *http.ServeMux
	nonces      Nonces
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	sem         chan struct{} // bounds concurrent validations
	id          string        // this replica, in leases
	newAccounts bucket

	validateTimeout time.Duration
}

// New wires a server to a CA and a store.
func New(c *ca.CA, st Store, o Options) *Server {
	if o.Lifetime == 0 {
		o.Lifetime = 24 * time.Hour
	}
	if o.MaxLifetime == 0 {
		o.MaxLifetime = 7 * 24 * time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	for _, l := range []struct {
		v   *int
		def int
	}{{&o.MaxOrdersPerAccount, 300}, {&o.MaxTotalOrders, 10_000}, {&o.MaxTotalAuthzs, 50_000},
		{&o.MaxAccounts, 10_000}, {&o.MaxValidations, 64}, {&o.AccountsPerMinute, 60}} {
		if *l.v <= 0 {
			*l.v = l.def
		}
	}
	if o.ReplicaID == "" {
		o.ReplicaID = "single"
	}
	if o.Lease <= 0 {
		o.Lease = 20 * time.Second
	}
	if o.ClaimEvery <= 0 {
		o.ClaimEvery = 2 * time.Second
	}
	if o.CertRetention <= 0 {
		o.CertRetention = 30 * 24 * time.Hour
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	o.BaseURL = strings.TrimSuffix(o.BaseURL, "/")
	ctx, cancel := context.WithCancel(context.Background())
	nonceSet := o.Nonces
	if nonceSet == nil {
		nonceSet = newNonces()
	}
	s := &Server{ca: c, st: st, o: o, mux: http.NewServeMux(), nonces: nonceSet, ctx: ctx, cancel: cancel,
		sem: make(chan struct{}, o.MaxValidations), validateTimeout: http01Timeout, id: o.ReplicaID}
	s.routes()
	if err := st.Sweep(o.Now()); err != nil { // state that expired while the CA was down
		o.Logger.Error("sweep", "err", err)
	}
	s.wg.Add(2)
	go s.sweep()
	go s.claimLoop()
	return s
}

// claimLoop finishes unfinished work: validations and issuances whose
// lease expired, because the replica holding them died (a 404 or a stuck
// order instead would make cert-manager count a failed issuance and back
// off for an hour). Its first claim, at start, also takes back this
// replica's own unexpired leases: they belong to its previous life.
func (s *Server) claimLoop() {
	defer s.wg.Done()
	s.claim(true)
	t := time.NewTicker(s.o.ClaimEvery)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.claim(false)
		}
	}
}

func (s *Server) claim(reclaimOwn bool) {
	authzs, orders, err := s.st.ClaimWork(s.id, s.o.Now(), s.o.Lease, reclaimOwn)
	if err != nil {
		s.o.Logger.Error("claiming unfinished work", "err", err)
	}
	for _, z := range authzs {
		acct, err := s.st.AccountByID(z.AccountID)
		if err != nil {
			continue
		}
		key, err := jose.ParseJWK(acct.JWK)
		if err != nil {
			continue
		}
		for _, c := range z.Challenges {
			if c.Status != store.StatusProcessing {
				continue
			}
			keyAuth, err := jose.KeyAuthorization(c.Token, key)
			if err != nil {
				continue
			}
			s.o.Logger.Info("resuming validation", "domain", z.Identifier, "replica", s.id)
			s.wg.Add(1)
			go func(zid, cid, typ, domain, token, lease string) {
				defer s.wg.Done()
				s.validate(zid, cid, typ, domain, token, keyAuth, lease)
			}(z.ID, c.ID, c.Type, z.Identifier, c.Token, z.Lease.Token)
		}
	}
	for _, o := range orders {
		s.o.Logger.Info("resuming issuance", "names", o.Identifiers, "replica", s.id)
		s.wg.Add(1)
		go func(id, lease string) {
			defer s.wg.Done()
			if p := s.issue(id, lease); p != nil {
				s.o.Logger.Error("resumed issuance failed", "order", id, "err", p)
			}
		}(o.ID, o.Lease.Token)
	}
}

// Close stops background work (validations, sweeping) and waits for it.
func (s *Server) Close() {
	s.cancel()
	s.wg.Wait()
}

func (s *Server) sweep() {
	defer s.wg.Done()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.sweepOnce(s.o.Now())
		}
	}
}

// sweepOnce is the minute's housekeeping: expired orders and
// authorizations, expired nonces, certificates past their retention, and
// the intermediate's rotation when it is due.
func (s *Server) sweepOnce(now time.Time) {
	if err := s.st.Sweep(now); err != nil {
		s.o.Logger.Error("sweep", "err", err)
	}
	s.nonces.Purge()
	if n, err := s.st.PruneCerts(now.Add(-s.o.CertRetention)); err != nil {
		s.o.Logger.Error("pruning certificates", "err", err)
	} else if n > 0 {
		s.o.Logger.Info("pruned expired certificates", "count", n)
	}
	if err := s.ca.Reload(); err != nil { // another replica may have rotated
		s.o.Logger.Error("reloading the CA", "err", err)
	}
	if rotated, err := s.ca.Rotate(now); err != nil {
		s.o.Logger.Error("intermediate rotation", "err", err)
	} else if rotated {
		s.o.Logger.Info("rotated the intermediate", "not_after", s.ca.Intermediate().NotAfter)
	}
}

const (
	pathDirectory   = "/directory"
	pathNewNonce    = "/acme/new-nonce"
	pathNewAccount  = "/acme/new-account"
	pathAccount     = "/acme/acct/"
	pathNewOrder    = "/acme/new-order"
	pathOrder       = "/acme/order/"
	pathAuthz       = "/acme/authz/"
	pathChallenge   = "/acme/chall/"
	pathFinalize    = "/acme/finalize/"
	pathCert        = "/acme/cert/"
	pathRevoke      = "/acme/revoke-cert"
	pathRenewalInfo = "/acme/renewal-info/"
)

func (s *Server) url(path string) string { return s.o.BaseURL + path }

// ServeHTTP adds the headers ACME responses carry, then routes. A nonce
// is minted only for POST responses and newNonce (RFC 8555 §6.5): minting
// one for every GET would let anyone fill the nonce set for free.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost || r.URL.Path == pathNewNonce {
		w.Header().Set("Replay-Nonce", s.nonces.Issue())
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Link", fmt.Sprintf("<%s>;rel=\"index\"", s.url(pathDirectory)))
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET "+pathDirectory, s.directory)
	s.mux.HandleFunc("HEAD "+pathNewNonce, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	s.mux.HandleFunc("GET "+pathNewNonce, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	s.mux.HandleFunc("POST "+pathNewAccount, s.post(jwkRequired, s.newAccount))
	s.mux.HandleFunc("POST "+pathAccount+"{id}", s.post(kidRequired, s.account))
	s.mux.HandleFunc("POST "+pathAccount+"{id}/orders", s.post(kidRequired, s.accountOrders))
	s.mux.HandleFunc("POST "+pathNewOrder, s.post(kidRequired, s.newOrder))
	s.mux.HandleFunc("POST "+pathOrder+"{id}", s.post(kidRequired, s.order))
	s.mux.HandleFunc("POST "+pathAuthz+"{id}", s.post(kidRequired, s.authz))
	s.mux.HandleFunc("POST "+pathChallenge+"{id}", s.post(kidRequired, s.challenge))
	s.mux.HandleFunc("POST "+pathFinalize+"{id}", s.post(kidRequired, s.finalize))
	s.mux.HandleFunc("POST "+pathCert+"{serial}", s.post(kidRequired, s.cert))
	s.mux.HandleFunc("POST "+pathRevoke, s.post(kidOrJWK, s.revoke))
	s.mux.HandleFunc("GET "+pathRenewalInfo+"{id}", s.renewalInfo)
}

func (s *Server) directory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"newNonce":    s.url(pathNewNonce),
		"newAccount":  s.url(pathNewAccount),
		"newOrder":    s.url(pathNewOrder),
		"revokeCert":  s.url(pathRevoke),
		"renewalInfo": s.url(pathRenewalInfo),
		"meta": map[string]any{
			"externalAccountRequired": s.o.RequireEAB,
			"website":                 "https://github.com/DenisTime/shortca",
		},
	})
}

// --- problems (RFC 8555 §6.7, RFC 7807) ---

type problem struct {
	Type       string   `json:"type"`
	Detail     string   `json:"detail"`
	Status     int      `json:"status"`
	Algorithms []string `json:"algorithms,omitempty"` // badSignatureAlgorithm (RFC 8555 §6.2)
}

func (p *problem) Error() string { return p.Type + ": " + p.Detail }

func newProblem(status int, typ, format string, args ...any) *problem {
	return &problem{Type: "urn:ietf:params:acme:error:" + typ, Detail: fmt.Sprintf(format, args...), Status: status}
}

func writeProblem(w http.ResponseWriter, p *problem) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// --- nonces (RFC 8555 §6.5): random, single use, bounded ---

type nonces struct {
	mu   sync.Mutex
	live map[string]time.Time
	max  int
}

const (
	nonceTTL = time.Hour
	nonceMax = 100_000
)

func newNonces() *nonces { return &nonces{live: map[string]time.Time{}, max: nonceMax} }

func (n *nonces) Issue() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	v := base64.RawURLEncoding.EncodeToString(b)
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.live) >= n.max {
		// Full of unexpired nonces: drop a tenth (map order is arbitrary),
		// so the cost is amortised instead of a full scan per request. A
		// client whose nonce was dropped gets badNonce and retries.
		drop := max(1, n.max/10)
		for k := range n.live {
			delete(n.live, k)
			if drop--; drop == 0 {
				break
			}
		}
	}
	n.live[v] = time.Now()
	return v
}

// Purge drops expired nonces; the server calls it every minute.
func (n *nonces) Purge() {
	cut := time.Now().Add(-nonceTTL)
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, t := range n.live {
		if t.Before(cut) {
			delete(n.live, k)
		}
	}
}

// Consume reports whether v was issued, unexpired and unused, and uses it up.
func (n *nonces) Consume(v string) (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	t, ok := n.live[v]
	delete(n.live, v)
	return ok && time.Since(t) < nonceTTL, nil
}

// --- authenticated POST (RFC 8555 §6.2, §6.3) ---

type keyRule int

const (
	jwkRequired keyRule = iota // newAccount
	kidRequired                // everything account-bound
	kidOrJWK                   // revokeCert: account key or certificate key
)

type request struct {
	jws     *jose.Signed
	account *store.Account // set when authenticated by kid
	key     any            // the verifying public key
}

const maxBody = 64 << 10

func (s *Server) post(rule keyRule, h func(http.ResponseWriter, *http.Request, *request) *problem) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p := s.authenticate(r, rule, func(req *request) *problem { return h(w, r, req) }); p != nil {
			writeProblem(w, p)
		}
	}
}

func (s *Server) authenticate(r *http.Request, rule keyRule, next func(*request) *problem) *problem {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/jose+json" {
		return newProblem(http.StatusUnsupportedMediaType, "malformed", "Content-Type must be application/jose+json")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return newProblem(http.StatusBadRequest, "malformed", "request body too large or unreadable")
	}
	jws, err := jose.ParseJWS(body)
	if err != nil {
		return newProblem(http.StatusBadRequest, "malformed", "%v", err)
	}
	h := jws.Header
	fresh, err := s.nonces.Consume(h.Nonce)
	if err != nil {
		return s.storeFailed(err)
	}
	if !fresh {
		return newProblem(http.StatusBadRequest, "badNonce", "nonce %q is unknown, expired or already used", h.Nonce)
	}
	if want := s.url(r.URL.Path); h.URL != want {
		return newProblem(http.StatusUnauthorized, "unauthorized", "JWS url %q does not match the request URL %q", h.URL, want)
	}
	if (h.KID == "") == (len(h.JWK) == 0) {
		return newProblem(http.StatusBadRequest, "malformed", "exactly one of jwk and kid must be present")
	}
	req := &request{jws: jws}
	switch {
	case len(h.JWK) > 0:
		if rule == kidRequired {
			return newProblem(http.StatusBadRequest, "malformed", "this endpoint requires kid, not jwk")
		}
		key, err := jose.ParseJWK(h.JWK)
		if err != nil {
			return newProblem(http.StatusBadRequest, "badPublicKey", "%v", err)
		}
		req.key = key
	default:
		if rule == jwkRequired {
			return newProblem(http.StatusBadRequest, "malformed", "newAccount requires jwk, not kid")
		}
		id, ok := strings.CutPrefix(h.KID, s.url(pathAccount))
		acct, err := s.st.AccountByID(id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return s.storeFailed(err)
		}
		if !ok || err != nil {
			return newProblem(http.StatusBadRequest, "accountDoesNotExist", "no account %q", h.KID)
		}
		if acct.Status != store.StatusValid {
			return newProblem(http.StatusUnauthorized, "unauthorized", "account is %s", acct.Status)
		}
		key, err := jose.ParseJWK(acct.JWK)
		if err != nil {
			return newProblem(http.StatusInternalServerError, "serverInternal", "stored account key: %v", err)
		}
		req.account, req.key = &acct, key
	}
	if err := jws.Verify(req.key); err != nil {
		if errors.Is(err, jose.ErrAlgorithm) {
			p := newProblem(http.StatusBadRequest, "badSignatureAlgorithm", "%v", err)
			p.Algorithms = jose.Algorithms
			return p
		}
		return newProblem(http.StatusUnauthorized, "unauthorized", "%v", err)
	}
	return next(req)
}

// decode parses a JSON payload; POST-as-GET payloads must be empty.
func decode(req *request, v any) *problem {
	if err := json.Unmarshal(req.jws.Payload, v); err != nil {
		return newProblem(http.StatusBadRequest, "malformed", "payload: %v", err)
	}
	return nil
}

func postAsGet(req *request) *problem {
	if len(req.jws.Payload) != 0 {
		return newProblem(http.StatusBadRequest, "malformed", "POST-as-GET requires an empty payload")
	}
	return nil
}
