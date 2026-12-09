package acme

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/jose"
	"github.com/DenisTime/shortca/internal/store"
)

const pendingTTL = time.Hour // orders and authorizations

// --- accounts ---

func (s *Server) accountJSON(a store.Account) map[string]any {
	m := map[string]any{"status": a.Status, "orders": s.url(pathAccount + a.ID + "/orders")}
	if len(a.Contact) > 0 {
		m["contact"] = a.Contact
	}
	return m
}

func (s *Server) newAccount(w http.ResponseWriter, r *http.Request, req *request) *problem {
	var p struct {
		Contact                []string        `json:"contact"`
		OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	if pr := decode(req, &p); pr != nil {
		return pr
	}
	if pr := checkContacts(p.Contact); pr != nil {
		return pr
	}
	tp, err := jose.Thumbprint(req.key)
	if err != nil {
		return newProblem(http.StatusBadRequest, "badPublicKey", "%v", err)
	}
	if p.OnlyReturnExisting {
		a, err := s.st.AccountByThumbprint(tp)
		if errors.Is(err, store.ErrNotFound) {
			return newProblem(http.StatusBadRequest, "accountDoesNotExist", "no account for this key")
		}
		if err != nil {
			return s.storeFailed(err)
		}
		w.Header().Set("Location", s.url(pathAccount+a.ID))
		writeJSON(w, http.StatusOK, s.accountJSON(a))
		return nil
	}
	eabKID := ""
	switch a, err := s.st.AccountByThumbprint(tp); {
	case err == nil: // an existing key finds its account; no binding needed
		w.Header().Set("Location", s.url(pathAccount+a.ID))
		writeJSON(w, http.StatusOK, s.accountJSON(a))
		return nil
	case !errors.Is(err, store.ErrNotFound):
		return s.storeFailed(err)
	}
	switch {
	case len(p.ExternalAccountBinding) > 0 && string(p.ExternalAccountBinding) != "null":
		kid, err := verifyEAB(p.ExternalAccountBinding, req.jws.Header.JWK, s.url(pathNewAccount), s.o.EABKeys)
		if err != nil {
			return newProblem(http.StatusUnauthorized, "unauthorized", "%v", err)
		}
		eabKID = kid
	case s.o.RequireEAB:
		return newProblem(http.StatusUnauthorized, "externalAccountRequired", "this CA requires an external account binding to register")
	}
	counts, err := s.st.Counts()
	if err != nil {
		return s.storeFailed(err)
	}
	if counts.Accounts >= s.o.MaxAccounts {
		return rateLimited(w, "the CA has reached its limit of %d accounts", s.o.MaxAccounts)
	}
	if ok, wait := s.newAccounts.take(s.o.Now(), s.o.AccountsPerMinute); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
		return newProblem(http.StatusTooManyRequests, "rateLimited", "too many new accounts (limit %d a minute)", s.o.AccountsPerMinute)
	}
	a, existed, err := s.st.CreateAccount(tp, req.jws.Header.JWK, p.Contact, eabKID, s.o.Now())
	if err != nil {
		return s.storeFailed(err)
	}
	w.Header().Set("Location", s.url(pathAccount+a.ID))
	status := http.StatusCreated
	if existed {
		status = http.StatusOK
	}
	writeJSON(w, status, s.accountJSON(a))
	return nil
}

func checkContacts(contacts []string) *problem {
	for _, c := range contacts {
		if !strings.HasPrefix(c, "mailto:") {
			return newProblem(http.StatusBadRequest, "unsupportedContact", "only mailto: contacts are supported, got %q", c)
		}
	}
	return nil
}

// storeFailed is the answer when the CA's storage fails (a database
// outage, a full disk): 503, which ACME clients retry. The cause goes to
// the log only; it can name hosts and paths.
func (s *Server) storeFailed(err error) *problem {
	s.o.Logger.Error("storage", "err", err)
	return newProblem(http.StatusServiceUnavailable, "serverInternal", "the CA's storage is unavailable; try again shortly")
}

func rateLimited(w http.ResponseWriter, format string, args ...any) *problem {
	w.Header().Set("Retry-After", "60")
	return newProblem(http.StatusTooManyRequests, "rateLimited", format, args...)
}

func (s *Server) account(w http.ResponseWriter, r *http.Request, req *request) *problem {
	if r.PathValue("id") != req.account.ID {
		return newProblem(http.StatusUnauthorized, "unauthorized", "this is not your account")
	}
	if len(req.jws.Payload) > 0 {
		var p struct {
			Contact []string `json:"contact"`
			Status  string   `json:"status"`
		}
		if pr := decode(req, &p); pr != nil {
			return pr
		}
		if p.Status != "" && p.Status != store.StatusDeactivated {
			return newProblem(http.StatusBadRequest, "malformed", "status may only be set to deactivated")
		}
		if pr := checkContacts(p.Contact); pr != nil {
			return pr
		}
		if err := s.st.UpdateAccount(req.account.ID, func(a *store.Account) {
			if p.Contact != nil {
				a.Contact = p.Contact
			}
			if p.Status != "" {
				a.Status = p.Status
			}
		}); err != nil {
			return s.storeFailed(err)
		}
	}
	a, err := s.st.AccountByID(req.account.ID)
	if err != nil {
		return s.storeFailed(err)
	}
	writeJSON(w, http.StatusOK, s.accountJSON(a))
	return nil
}

func (s *Server) accountOrders(w http.ResponseWriter, r *http.Request, req *request) *problem {
	if pr := postAsGet(req); pr != nil {
		return pr
	}
	if r.PathValue("id") != req.account.ID {
		return newProblem(http.StatusUnauthorized, "unauthorized", "this is not your account")
	}
	ids, err := s.st.OrdersByAccount(req.account.ID)
	if err != nil {
		return s.storeFailed(err)
	}
	urls := []string{}
	for _, id := range ids {
		urls = append(urls, s.url(pathOrder+id))
	}
	writeJSON(w, http.StatusOK, map[string]any{"orders": urls})
	return nil
}

// --- orders ---

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validDNSName accepts LDH host names only. IP addresses (and anything
// with an all-numeric last label, which no TLD is) are rejected: an IP is a
// different ACME identifier type (RFC 8738), and accepting it as "dns"
// would let an account point the validator at any address.
func validDNSName(n string) bool {
	if len(n) == 0 || len(n) > 253 || net.ParseIP(n) != nil {
		return false
	}
	labels := strings.Split(n, ".")
	if len(labels) < 2 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

func (s *Server) newOrder(w http.ResponseWriter, r *http.Request, req *request) *problem {
	var p struct {
		Identifiers []struct{ Type, Value string } `json:"identifiers"`
		NotBefore   time.Time                      `json:"notBefore"`
		NotAfter    time.Time                      `json:"notAfter"`
	}
	if pr := decode(req, &p); pr != nil {
		return pr
	}
	if len(p.Identifiers) == 0 || len(p.Identifiers) > 100 {
		return newProblem(http.StatusBadRequest, "malformed", "an order needs 1 to 100 identifiers")
	}
	var names []string
	for _, id := range p.Identifiers {
		if id.Type != "dns" {
			return newProblem(http.StatusBadRequest, "unsupportedIdentifier", "identifier type %q is not supported", id.Type)
		}
		v := strings.ToLower(id.Value)
		// A wildcard is "*." and a valid name of at least two labels: no
		// "*.test", no wildcard in another position (RFC 8555 §7.1.3).
		if !validDNSName(strings.TrimPrefix(v, "*.")) {
			return newProblem(http.StatusBadRequest, "rejectedIdentifier", "%q is not a valid DNS name or wildcard", id.Value)
		}
		names = append(names, v)
	}
	names = ca.NormalizeNames(names)
	now := s.o.Now()
	if pr := s.checkValidity(now, p.NotBefore, p.NotAfter); pr != nil {
		return pr
	}
	mine, err := s.st.OrdersOf(req.account.ID)
	if err != nil {
		return s.storeFailed(err)
	}
	if mine >= s.o.MaxOrdersPerAccount {
		return rateLimited(w, "this account has %d orders, the limit; they expire %v after creation", s.o.MaxOrdersPerAccount, pendingTTL)
	}
	c, err := s.st.Counts()
	if err != nil {
		return s.storeFailed(err)
	}
	if c.Orders >= s.o.MaxTotalOrders || c.Authzs+len(names) > s.o.MaxTotalAuthzs {
		return rateLimited(w, "the CA has too many orders in flight; try again later")
	}
	expires := now.Add(pendingTTL)
	var authzIDs []string
	for _, n := range names {
		base, wild := strings.CutPrefix(n, "*.")
		chal := func(typ string) store.Challenge {
			return store.Challenge{Type: typ, Token: store.NewID() + store.NewID(), Status: store.StatusPending}
		}
		challenges := []store.Challenge{chal("http-01"), chal("dns-01")}
		if wild { // only a DNS record can prove control of a whole zone
			challenges = []store.Challenge{chal("dns-01")}
		}
		z, err := s.st.NewAuthz(store.Authz{
			AccountID: req.account.ID, Identifier: base, Wildcard: wild, Status: store.StatusPending, Expires: expires,
			Challenges: challenges,
		})
		if err != nil {
			return s.storeFailed(err)
		}
		authzIDs = append(authzIDs, z.ID)
	}
	o, err := s.st.NewOrder(store.Order{AccountID: req.account.ID, Status: store.StatusPending, Expires: expires,
		Identifiers: names, NotBefore: p.NotBefore, NotAfter: p.NotAfter, AuthzIDs: authzIDs})
	if err != nil {
		return s.storeFailed(err)
	}
	w.Header().Set("Location", s.url(pathOrder+o.ID))
	writeJSON(w, http.StatusCreated, s.orderJSON(o))
	return nil
}

// checkValidity bounds the requested validity period (RFC 8555 §7.4):
// whichever of notBefore / notAfter the client sets, the certificate may
// not be valid for longer than MaxLifetime, nor end later than
// MaxLifetime from now, nor start more than an hour ago.
func (s *Server) checkValidity(now, nb, na time.Time) *problem {
	if nb.IsZero() {
		nb = now
	}
	if na.IsZero() {
		na = nb.Add(s.o.Lifetime)
	}
	switch {
	case nb.Before(now.Add(-time.Hour)):
		return newProblem(http.StatusBadRequest, "malformed", "notBefore may be at most an hour in the past")
	case !na.After(nb):
		return newProblem(http.StatusBadRequest, "malformed", "notAfter must be after notBefore")
	case !na.After(now):
		return newProblem(http.StatusBadRequest, "malformed", "notAfter is in the past")
	case na.Sub(nb) > s.o.MaxLifetime:
		return newProblem(http.StatusBadRequest, "malformed", "the validity period may be at most %v", s.o.MaxLifetime)
	case na.After(now.Add(s.o.MaxLifetime)):
		return newProblem(http.StatusBadRequest, "malformed", "the certificate must expire within %v from now", s.o.MaxLifetime)
	}
	return nil
}

// liveAuthz returns an authorization, or store.ErrNotFound when it is
// missing or expired: expiry is enforced on every use, not only when the
// sweeper runs.
func (s *Server) liveAuthz(id string) (store.Authz, error) {
	z, err := s.st.Authz(id)
	if err != nil {
		return store.Authz{}, err
	}
	if s.o.Now().After(z.Expires) {
		return store.Authz{}, store.ErrNotFound
	}
	return z, nil
}

// authzName is the name an authorization proves: "*.<identifier>" for a
// wildcard.
func authzName(z store.Authz) string {
	if z.Wildcard {
		return "*." + z.Identifier
	}
	return z.Identifier
}

// refreshOrder moves a pending order to ready or invalid from its
// authorizations' states. Statuses only move forward, so reading the
// authorizations first and then updating is safe.
func (s *Server) refreshOrder(id string) (store.Order, error) {
	o, err := s.st.Order(id)
	if err != nil || o.Status != store.StatusPending {
		return o, err
	}
	all, invalid := true, ""
	for _, zid := range o.AuthzIDs {
		z, err := s.liveAuthz(zid)
		switch {
		case err != nil && !errors.Is(err, store.ErrNotFound):
			return o, err
		case err != nil:
			all, invalid = false, "an authorization expired"
		case z.Status == store.StatusInvalid:
			all, invalid = false, "authorization for "+authzName(z)+" failed"
		case z.Status == store.StatusDeactivated:
			all, invalid = false, "authorization for "+authzName(z)+" was deactivated"
		case z.Status != store.StatusValid:
			all = false
		}
	}
	if invalid == "" && !all {
		return o, nil
	}
	err = s.st.UpdateOrder(id, func(o *store.Order) error {
		if o.Status != store.StatusPending {
			return nil
		}
		if invalid != "" {
			o.Status, o.Error = store.StatusInvalid, invalid
		} else {
			o.Status = store.StatusReady
		}
		return nil
	})
	if err != nil {
		return o, err
	}
	return s.st.Order(id)
}

func (s *Server) orderJSON(o store.Order) map[string]any {
	ids := []map[string]string{}
	for _, n := range o.Identifiers {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
	}
	authz := []string{}
	for _, z := range o.AuthzIDs {
		authz = append(authz, s.url(pathAuthz+z))
	}
	m := map[string]any{
		"status": o.Status, "expires": o.Expires.UTC().Format(time.RFC3339),
		"identifiers": ids, "authorizations": authz, "finalize": s.url(pathFinalize + o.ID),
	}
	if !o.NotBefore.IsZero() {
		m["notBefore"] = o.NotBefore.UTC().Format(time.RFC3339)
	}
	if !o.NotAfter.IsZero() {
		m["notAfter"] = o.NotAfter.UTC().Format(time.RFC3339)
	}
	if o.CertSerial != "" {
		m["certificate"] = s.url(pathCert + o.CertSerial)
	}
	if o.Error != "" {
		m["error"] = newProblem(http.StatusForbidden, "unauthorized", "%s", o.Error)
	}
	return m
}

func (s *Server) ownOrder(id string, req *request) (store.Order, *problem) {
	o, err := s.refreshOrder(id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return o, s.storeFailed(err)
	}
	if err != nil || o.AccountID != req.account.ID || s.o.Now().After(o.Expires) {
		return o, newProblem(http.StatusNotFound, "malformed", "no such order")
	}
	return o, nil
}

func (s *Server) order(w http.ResponseWriter, r *http.Request, req *request) *problem {
	if pr := postAsGet(req); pr != nil {
		return pr
	}
	o, pr := s.ownOrder(r.PathValue("id"), req)
	if pr != nil {
		return pr
	}
	writeJSON(w, http.StatusOK, s.orderJSON(o))
	return nil
}

// --- authorizations and challenges ---

func (s *Server) challengeJSON(c store.Challenge) map[string]any {
	m := map[string]any{"type": c.Type, "url": s.url(pathChallenge + c.ID), "token": c.Token, "status": c.Status}
	if !c.Validated.IsZero() {
		m["validated"] = c.Validated.UTC().Format(time.RFC3339)
	}
	if c.Error != "" {
		m["error"] = newProblem(http.StatusForbidden, "incorrectResponse", "%s", c.Error)
	}
	return m
}

func (s *Server) authz(w http.ResponseWriter, r *http.Request, req *request) *problem {
	z, err := s.liveAuthz(r.PathValue("id"))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return s.storeFailed(err)
	}
	if err != nil || z.AccountID != req.account.ID {
		return newProblem(http.StatusNotFound, "malformed", "no such authorization")
	}
	if len(req.jws.Payload) > 0 { // RFC 8555 §7.5.2: deactivation
		var p struct {
			Status string `json:"status"`
		}
		if pr := decode(req, &p); pr != nil {
			return pr
		}
		if p.Status != store.StatusDeactivated {
			return newProblem(http.StatusBadRequest, "malformed", "status may only be set to deactivated")
		}
		if err := s.st.UpdateAuthz(z.ID, func(a *store.Authz) error {
			if a.Status != store.StatusPending && a.Status != store.StatusValid {
				return newProblem(http.StatusForbidden, "unauthorized", "an authorization that is %s cannot be deactivated", a.Status)
			}
			a.Status = store.StatusDeactivated
			return nil
		}); err != nil {
			if pp, ok := err.(*problem); ok {
				return pp
			}
			return s.storeFailed(err)
		}
		if z, err = s.st.Authz(z.ID); err != nil {
			return s.storeFailed(err)
		}
	}
	chals := []map[string]any{}
	for _, c := range z.Challenges {
		chals = append(chals, s.challengeJSON(c))
	}
	m := map[string]any{
		"identifier": map[string]string{"type": "dns", "value": z.Identifier},
		"status":     z.Status, "expires": z.Expires.UTC().Format(time.RFC3339), "challenges": chals,
	}
	if z.Wildcard {
		m["wildcard"] = true
	}
	writeJSON(w, http.StatusOK, m)
	return nil
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request, req *request) *problem {
	id := r.PathValue("id")
	z, err := s.st.AuthzForChallenge(id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return s.storeFailed(err)
	}
	if err != nil || z.AccountID != req.account.ID || s.o.Now().After(z.Expires) {
		return newProblem(http.StatusNotFound, "malformed", "no such challenge")
	}
	start, lease := false, s.newLease()
	if len(req.jws.Payload) > 0 { // a JSON object ("{}") asks the server to validate; empty is POST-as-GET
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(req.jws.Payload, &obj); err != nil || obj == nil {
			return newProblem(http.StatusBadRequest, "malformed", "a challenge response must be a JSON object, such as {}")
		}
		if err := s.st.UpdateAuthz(z.ID, func(a *store.Authz) error {
			// One validation per authorization at a time: the first result
			// decides it, and a second challenge stays pending meanwhile.
			for _, c := range a.Challenges {
				if c.Status == store.StatusProcessing {
					return nil
				}
			}
			for i := range a.Challenges {
				if a.Challenges[i].ID == id && a.Challenges[i].Status == store.StatusPending && a.Status == store.StatusPending {
					a.Challenges[i].Status = store.StatusProcessing
					a.Lease = lease
					start = true
				}
			}
			return nil
		}); err != nil {
			return s.storeFailed(err)
		}
	}
	if z, err = s.st.AuthzForChallenge(id); err != nil {
		return s.storeFailed(err)
	}
	var c store.Challenge
	for _, ch := range z.Challenges {
		if ch.ID == id {
			c = ch
		}
	}
	if start {
		keyAuth, err := jose.KeyAuthorization(c.Token, req.key)
		if err != nil {
			return newProblem(http.StatusInternalServerError, "serverInternal", "%v", err)
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.validate(z.ID, id, c.Type, z.Identifier, c.Token, keyAuth, lease.Token)
		}()
	}
	w.Header().Add("Link", "<"+s.url(pathAuthz+z.ID)+">;rel=\"up\"")
	writeJSON(w, http.StatusOK, s.challengeJSON(c))
	return nil
}

// errLeaseLost aborts a write by a replica whose lease was taken over.
var errLeaseLost = errors.New("the lease was taken over by another replica")

// newLease is a fresh lease for this replica.
func (s *Server) newLease() store.Lease {
	return store.Lease{Owner: s.id, Token: store.NewID(), Until: s.o.Now().Add(s.o.Lease)}
}

// validate runs a challenge's validation and records the result. leaseToken
// is the lease the caller holds on the authorization; the lease is renewed
// when the validation leaves the concurrency queue, and the result is
// written only if the token is still current.
func (s *Server) validate(authzID, challID, typ, domain, token, keyAuth, leaseToken string) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-s.ctx.Done():
		return // stopping: the challenge stays "processing" and is claimed again
	}
	if err := s.st.UpdateAuthz(authzID, func(z *store.Authz) error {
		if z.Lease.Token != leaseToken {
			return errLeaseLost
		}
		z.Lease.Until = s.o.Now().Add(s.o.Lease)
		return nil
	}); err != nil {
		return // taken over while queued, or the store failed: whoever holds the lease validates
	}
	var err error
	switch typ {
	case "dns-01":
		err = s.dns01(s.ctx, domain, keyAuth)
	case "http-01":
		err = s.http01(s.ctx, domain, token, keyAuth)
	default: // fail closed: never fall back to a weaker check
		err = &validationError{"unsupported challenge type " + typ, nil}
	}
	if s.ctx.Err() != nil {
		// The server is stopping: this is not a failed validation. Leave
		// the challenge "processing"; the next start resumes it.
		return
	}
	now := s.o.Now()
	_ = s.st.UpdateAuthz(authzID, func(z *store.Authz) error {
		// The result counts only for the validation still in progress: the
		// client may have deactivated the authorization meanwhile, and a
		// late result must not bring it back.
		if z.Lease.Token != leaseToken {
			return nil // taken over: the new holder's result stands
		}
		z.Lease = store.Lease{}
		if z.Status != store.StatusPending {
			// Deactivated (or expired) while it was being validated: the
			// result does not count, and the challenge must not stay
			// "processing", or every lease period would validate it again.
			for i := range z.Challenges {
				if z.Challenges[i].ID == challID && z.Challenges[i].Status == store.StatusProcessing {
					z.Challenges[i].Status, z.Challenges[i].Error = store.StatusInvalid, "the authorization is no longer pending"
				}
			}
			return nil
		}
		for i := range z.Challenges {
			if z.Challenges[i].ID != challID || z.Challenges[i].Status != store.StatusProcessing {
				continue
			}
			if err != nil {
				z.Challenges[i].Status, z.Challenges[i].Error = store.StatusInvalid, err.Error()
				z.Status = store.StatusInvalid
			} else {
				z.Challenges[i].Status, z.Challenges[i].Validated = store.StatusValid, now
				z.Status = store.StatusValid
			}
		}
		return nil
	})
	var cause error
	if ve, ok := err.(*validationError); ok {
		cause = ve.cause
	}
	s.o.Logger.Info("validation", "type", typ, "domain", domain, "ok", err == nil, "err", err, "cause", cause)
}

// --- finalization, download, revocation ---

func (s *Server) finalize(w http.ResponseWriter, r *http.Request, req *request) *problem {
	var p struct {
		CSR string `json:"csr"`
	}
	if pr := decode(req, &p); pr != nil {
		return pr
	}
	o, pr := s.ownOrder(r.PathValue("id"), req)
	if pr != nil {
		return pr
	}
	if o.Status != store.StatusReady {
		return newProblem(http.StatusForbidden, "orderNotReady", "order is %s, not ready", o.Status)
	}
	der, err := base64.RawURLEncoding.DecodeString(p.CSR)
	if err != nil {
		return newProblem(http.StatusBadRequest, "badCSR", "csr is not base64url: %v", err)
	}
	if _, err := ca.CheckCSR(der, o.Identifiers); err != nil {
		return newProblem(http.StatusBadRequest, "badCSR", "%v", err)
	}
	// The CSR is persisted with the move to "processing" (atomically, and
	// only from "ready": two racing finalizes cannot both win). If the CA
	// dies before the order is "valid", the next start finishes it.
	lease := s.newLease()
	if err := s.st.UpdateOrder(o.ID, func(o *store.Order) error {
		if o.Status != store.StatusReady {
			return newProblem(http.StatusForbidden, "orderNotReady", "order is %s, not ready", o.Status)
		}
		o.Status, o.CSR, o.Lease = store.StatusProcessing, der, lease
		return nil
	}); err != nil {
		if pp, ok := err.(*problem); ok {
			return pp
		}
		return s.storeFailed(err)
	}
	// A 409 from issue means another replica took the issuance over (this
	// one stalled past its lease): the order is or will be valid, so answer
	// with it. A 4xx here would count as a failed order for cert-manager.
	if pr := s.issue(o.ID, lease.Token); pr != nil && pr.Status != http.StatusConflict {
		return pr
	}
	o, err = s.st.Order(o.ID)
	if err != nil {
		return s.storeFailed(err)
	}
	w.Header().Set("Location", s.url(pathOrder+o.ID))
	writeJSON(w, http.StatusOK, s.orderJSON(o))
	return nil
}

// issue signs the certificate of an order in "processing" and makes the
// order valid. It is idempotent enough for a resume: a crash after the
// certificate is stored but before the order is valid issues a second
// certificate for the same key and names, which is harmless.
//
// token is the lease token the caller holds: every write is fenced by it,
// so a replica whose lease was taken over cannot overwrite the result.
func (s *Server) issue(orderID, token string) *problem {
	o, err := s.st.Order(orderID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return s.storeFailed(err)
	}
	if err != nil || o.Status != store.StatusProcessing {
		return newProblem(http.StatusNotFound, "malformed", "no order to issue")
	}
	if o.Lease.Token != token {
		return newProblem(http.StatusConflict, "serverInternal", "the order is being issued by another replica")
	}
	back := func() {
		_ = s.st.UpdateOrder(o.ID, func(o *store.Order) error {
			if o.Status == store.StatusProcessing && o.Lease.Token == token {
				o.Status, o.CSR, o.Lease = store.StatusReady, nil, store.Lease{}
			}
			return nil
		})
	}
	csr, err := ca.CheckCSR(o.CSR, o.Identifiers)
	if err != nil {
		back()
		return newProblem(http.StatusBadRequest, "badCSR", "%v", err)
	}
	// Backdate a little for client clock skew, but scale it with the
	// lifetime: a fixed minute would make a 10-second certificate expire
	// before it is issued (the chaos test caught exactly that).
	skew := min(time.Minute, s.o.Lifetime/10)
	notBefore := s.o.Now().Add(-skew).Truncate(time.Second)
	if !o.NotBefore.IsZero() {
		notBefore = o.NotBefore
	}
	notAfter := notBefore.Add(s.o.Lifetime)
	if !o.NotAfter.IsZero() {
		notAfter = o.NotAfter
	}
	if notAfter.Sub(notBefore) > s.o.MaxLifetime { // newOrder checked; this is the backstop
		notAfter = notBefore.Add(s.o.MaxLifetime)
	}
	chain, err := s.ca.Issue(csr, o.Identifiers, notBefore, notAfter)
	if err != nil {
		back()
		return newProblem(http.StatusInternalServerError, "serverInternal", "issuance: %v", err)
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	serial := leaf.SerialNumber.Text(16)
	var pemChain bytes.Buffer
	for _, c := range chain {
		_ = pem.Encode(&pemChain, &pem.Block{Type: "CERTIFICATE", Bytes: c})
	}
	if err := s.st.PutCert(serial, o.AccountID, pemChain.Bytes(), leaf.NotAfter); err != nil {
		back()
		return s.storeFailed(err)
	}
	if err := s.st.UpdateOrder(o.ID, func(o *store.Order) error {
		if o.Status != store.StatusProcessing || o.Lease.Token != token {
			return errLeaseLost // another replica took the order over; its result stands
		}
		o.Status, o.CertSerial, o.CSR, o.Lease = store.StatusValid, serial, nil, store.Lease{}
		return nil
	}); err != nil {
		if errors.Is(err, errLeaseLost) {
			// This certificate was stored but will never be served: the
			// order carries the other replica's. Delete it (never the
			// order's own).
			if cur, err := s.st.Order(o.ID); err == nil && cur.CertSerial != serial {
				_ = s.st.DeleteCert(serial)
			}
			return newProblem(http.StatusConflict, "serverInternal", "the order was taken over by another replica")
		}
		// Left in "processing" with its CSR and lease: when the lease
		// expires, a replica claims the order and finishes it.
		return s.storeFailed(err)
	}
	s.o.Logger.Info("issued", "names", o.Identifiers, "serial", serial, "not_after", leaf.NotAfter)
	return nil
}

func (s *Server) cert(w http.ResponseWriter, r *http.Request, req *request) *problem {
	if pr := postAsGet(req); pr != nil {
		return pr
	}
	rec, err := s.st.Cert(r.PathValue("serial"))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return s.storeFailed(err)
	}
	if err != nil || rec.Account != req.account.ID {
		return newProblem(http.StatusNotFound, "malformed", "no such certificate")
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write(rec.PEM)
	return nil
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, req *request) *problem {
	var p struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason"`
	}
	if pr := decode(req, &p); pr != nil {
		return pr
	}
	der, err := base64.RawURLEncoding.DecodeString(p.Certificate)
	if err != nil {
		return newProblem(http.StatusBadRequest, "malformed", "certificate is not base64url")
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || !s.issuedHere(leaf) {
		return newProblem(http.StatusNotFound, "malformed", "not a certificate issued by this CA")
	}
	if p.Reason != nil && (*p.Reason < 0 || *p.Reason > 10 || *p.Reason == 7) {
		return newProblem(http.StatusBadRequest, "badRevocationReason", "reason %d", *p.Reason)
	}
	serial := leaf.SerialNumber.Text(16)
	rec, err := s.st.Cert(serial)
	if errors.Is(err, store.ErrNotFound) {
		return newProblem(http.StatusNotFound, "malformed", "unknown certificate")
	}
	if err != nil {
		return s.storeFailed(err)
	}
	authorized := false
	if req.account != nil && req.account.ID != rec.Account {
		if authorized, err = s.authorizedFor(req.account.ID, leaf); err != nil {
			return s.storeFailed(err)
		}
	}
	switch {
	case req.account != nil && req.account.ID != rec.Account && !authorized:
		return newProblem(http.StatusForbidden, "unauthorized", "the account neither ordered this certificate nor holds valid authorizations for all its names")
	case req.account == nil:
		spki, err := x509.MarshalPKIXPublicKey(req.key)
		if err != nil || !bytes.Equal(spki, leaf.RawSubjectPublicKeyInfo) {
			return newProblem(http.StatusForbidden, "unauthorized", "the JWS key is not the certificate's key")
		}
	}
	already, err := s.st.MarkRevoked(serial)
	if errors.Is(err, store.ErrNotFound) { // pruned meanwhile
		return newProblem(http.StatusNotFound, "malformed", "unknown certificate")
	}
	if err != nil {
		return s.storeFailed(err)
	}
	if already {
		return newProblem(http.StatusBadRequest, "alreadyRevoked", "certificate %s is already revoked", serial)
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

// authorizedFor reports whether an account holds valid, unexpired
// authorizations for every name in c (RFC 8555 §7.6).
func (s *Server) authorizedFor(accountID string, c *x509.Certificate) (bool, error) {
	held, err := s.st.ValidAuthzNames(accountID, s.o.Now())
	if err != nil {
		return false, err
	}
	for _, n := range c.DNSNames {
		if !held[n] {
			return false, nil
		}
	}
	return len(c.DNSNames) > 0, nil
}

// issuedHere reports whether the current or the previous intermediate
// signed c.
func (s *Server) issuedHere(c *x509.Certificate) bool {
	for _, i := range s.ca.Issuers() {
		if c.CheckSignatureFrom(i) == nil {
			return true
		}
	}
	return false
}

// --- ACME Renewal Information (RFC 9773) ---

func (s *Server) renewalInfo(w http.ResponseWriter, r *http.Request) {
	aki, serialB64, ok := strings.Cut(r.PathValue("id"), ".")
	akiRaw, err1 := base64.RawURLEncoding.DecodeString(aki)
	serialRaw, err2 := base64.RawURLEncoding.DecodeString(serialB64)
	if !ok || err1 != nil || err2 != nil || len(serialRaw) == 0 {
		writeProblem(w, newProblem(http.StatusBadRequest, "malformed", "certificate ID must be base64url(AKI).base64url(serial)"))
		return
	}
	known := false
	for _, i := range s.ca.Issuers() {
		known = known || bytes.Equal(akiRaw, i.SubjectKeyId)
	}
	if !known {
		writeProblem(w, newProblem(http.StatusNotFound, "malformed", "not issued by this CA"))
		return
	}
	rec, err := s.st.Cert(new(big.Int).SetBytes(serialRaw).Text(16))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeProblem(w, s.storeFailed(err))
		return
	}
	block, _ := pem.Decode(rec.PEM)
	if err != nil || block == nil {
		writeProblem(w, newProblem(http.StatusNotFound, "malformed", "unknown certificate"))
		return
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeProblem(w, newProblem(http.StatusInternalServerError, "serverInternal", "%v", err))
		return
	}
	start, end := ca.Window(leaf)
	retry := min(6*time.Hour, max(time.Second, leaf.NotAfter.Sub(leaf.NotBefore)/12))
	if rec.Revoked {
		// A window entirely in the past means "renew now" (RFC 9773 §4.2).
		end = s.o.Now().Add(-time.Second)
		start = end.Add(-time.Minute)
	}
	w.Header().Set("Retry-After", strconvSeconds(retry))
	writeJSON(w, http.StatusOK, map[string]any{"suggestedWindow": map[string]string{
		"start": start.UTC().Format(time.RFC3339), "end": end.UTC().Format(time.RFC3339)}})
}

func strconvSeconds(d time.Duration) string {
	return big.NewInt(int64(d / time.Second)).String()
}
