package acme

import (
	"context"
	"strings"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"
)

// RFC 8555 §7.6: besides the ordering account and the certificate's key,
// an account holding valid authorizations for every name in the
// certificate may revoke it. Some of the names, or expired
// authorizations, are not enough.
func TestRevokeByAuthorizedAccount(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	owner := e.client()
	o := e.authorize(owner, "a.test", "b.test")
	ders, _, err := owner.CreateOrderCert(ctx, o.FinalizeURL, csrFor(t, "a.test", "b.test"), true)
	if err != nil {
		t.Fatal(err)
	}

	partial := e.client()
	e.authorize(partial, "a.test")
	if err := partial.RevokeCert(ctx, nil, ders[0], xacme.CRLReasonUnspecified); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("authorized for a.test only: %v, want unauthorized", err)
	}

	expired := e.client()
	e.authorize(expired, "a.test")
	e.authorize(expired, "b.test")
	e.acme.o.Now = func() time.Time { return time.Now().Add(2 * time.Hour) } // past the authorizations' expiry
	if err := expired.RevokeCert(ctx, nil, ders[0], xacme.CRLReasonUnspecified); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("expired authorizations: %v, want unauthorized", err)
	}
	e.acme.o.Now = time.Now

	full := e.client()
	e.authorize(full, "a.test", "b.test")
	if err := full.RevokeCert(ctx, nil, ders[0], xacme.CRLReasonKeyCompromise); err != nil {
		t.Fatalf("an account authorized for every name must be able to revoke: %v", err)
	}
}
