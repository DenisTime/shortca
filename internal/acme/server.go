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
	BaseURL          string        // externally visible scheme://host[:port], no trailing slash
	Lifetime         time.Duration // default certificate lifetime (default 24h)
	MaxLifetime      time.Duration // longest notAfter a client may request (default 7 days)
	HTTP01Address    string        // test clusters: dial this host:port for every HTTP-01 check
	MaxPendingOrders int           // per account (default 300); more is rateLimited
	Now              func() time.Time
	Logger           *slog.Logger
}

// Server handles ACME requests.
type Server struct {
	ca     *ca.CA
	st     *store.Store
	o      Options
	mux    *http.ServeMux
	nonces *nonces
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New wires a server to a CA and a store.
func New(c *ca.CA, st *store.Store, o Options) *Server {
	if o.Lifetime == 0 {
		o.Lifetime = 24 * time.Hour
	}
	if o.MaxLifetime == 0 {
		o.MaxLifetime = 7 * 24 * time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxPendingOrders == 0 {
		o.MaxPendingOrders = 300
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	o.BaseURL = strings.TrimSuffix(o.BaseURL, "/")
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ca: c, st: st, o: o, mux: http.NewServeMux(), nonces: newNonces(), ctx: ctx, cancel: cancel}
	s.routes()
	s.wg.Add(1)
	go s.sweep()
	s.resume()
	return s
}

// resume restarts the validations that were in flight when the previous
// process stopped. The key authorization is rebuilt from the account's
// stored key and the challenge token.
func (s *Server) resume() {
	for _, z := range s.st.Processing() {
		acct, ok := s.st.AccountByID(z.AccountID)
		if !ok {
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
			s.o.Logger.Info("resuming validation", "domain", z.Identifier)
			s.wg.Add(1)
			go func(zid, cid, domain, token string) {
				defer s.wg.Done()
				s.validate(zid, cid, domain, token, keyAuth)
			}(z.ID, c.ID, z.Identifier, c.Token)
		}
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
			s.st.Sweep(s.o.Now())
		}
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

// ServeHTTP adds the headers every ACME response carries, then routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", s.nonces.issue())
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
			"externalAccountRequired": false,
			"website":                 "https://github.com/DenisTime/shortca",
		},
	})
}

// --- problems (RFC 8555 §6.7, RFC 7807) ---

type problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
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
}

const (
	nonceTTL = time.Hour
	nonceMax = 100_000
)

func newNonces() *nonces { return &nonces{live: map[string]time.Time{}} }

func (n *nonces) issue() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	v := base64.RawURLEncoding.EncodeToString(b)
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.live) >= nonceMax {
		cut := time.Now().Add(-nonceTTL)
		for k, t := range n.live {
			if t.Before(cut) || len(n.live) >= nonceMax {
				delete(n.live, k)
			}
		}
	}
	n.live[v] = time.Now()
	return v
}

// consume reports whether v was issued, unexpired and unused, and uses it up.
func (n *nonces) consume(v string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	t, ok := n.live[v]
	delete(n.live, v)
	return ok && time.Since(t) < nonceTTL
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
	if !s.nonces.consume(h.Nonce) {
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
		acct, found := s.st.AccountByID(id)
		if !ok || !found {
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
		if strings.Contains(err.Error(), "alg") {
			return newProblem(http.StatusBadRequest, "badSignatureAlgorithm", "%v", err)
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
