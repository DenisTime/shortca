package acme

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
)

// dns01 checks for a TXT record at _acme-challenge.<domain> holding
// base64url(SHA-256(key authorization)) (RFC 8555 §8.4). Any matching
// record validates; the strings of one record are joined (the resolver
// does that). A CNAME works only when the server returns the whole chain:
// Go's resolver reads the TXT records in the answer and does not chase a
// CNAME on its own, so an authoritative server without recursion that
// answers with the CNAME alone fails the validation.
//
// With Options.DNSResolver every query goes to that server. Point it at
// the zone's authoritative server: a caching resolver may hold a negative
// answer from before the record was published.
func (s *Server) dns01(ctx context.Context, domain, keyAuth string) error {
	ctx, cancel := context.WithTimeout(ctx, s.validateTimeout)
	defer cancel()
	r, server := net.DefaultResolver, "the system resolver"
	if addr := s.o.DNSResolver; addr != "" {
		server = addr
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}}
	}
	name := "_acme-challenge." + domain
	records, err := r.LookupTXT(ctx, name+".") // fully qualified: no search domains
	if err != nil {
		// The cause (for the log only) names the server actually asked:
		// the error Go builds names the system resolver even when the
		// Dial override sent the query elsewhere.
		err = fmt.Errorf("asking %s: %w", server, err)
		var de *net.DNSError
		switch {
		case errors.As(err, &de) && de.IsNotFound:
			return &validationError{"no TXT record at " + name, err}
		case ctx.Err() != nil || (errors.As(err, &de) && de.IsTimeout):
			return &validationError{"no DNS answer for " + name + " in time", err}
		default:
			return &validationError{"the DNS lookup for " + name + " failed", err}
		}
	}
	sum := sha256.Sum256([]byte(keyAuth))
	want := []byte(base64.RawURLEncoding.EncodeToString(sum[:]))
	for _, rec := range records {
		if subtle.ConstantTimeCompare([]byte(rec), want) == 1 {
			return nil
		}
	}
	return &validationError{"no TXT record at " + name + " matches the key authorization", nil}
}
