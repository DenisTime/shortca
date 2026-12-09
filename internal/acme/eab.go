package acme

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"hash"

	"github.com/DenisTime/shortca/internal/jose"
)

// verifyEAB checks an externalAccountBinding (RFC 8555 §7.3.4): a JWS,
// MACed with a key the CA's operator issued, whose payload is the public
// key of the account being registered. It returns the key ID.
//
// The payload must be the same key as the outer JWS (compared by RFC 7638
// thumbprint), or anyone who saw one binding could register their own key
// with it.
func verifyEAB(binding, outerJWK json.RawMessage, newAccountURL string, keys map[string][]byte) (string, error) {
	// The same strict parser as every request: case-sensitive member names,
	// no unknown or duplicate members, no "crit", no trailing data.
	jws, err := jose.ParseJWS(binding)
	if err != nil {
		return "", fmt.Errorf("externalAccountBinding: %w", err)
	}
	h := jws.Header
	newHash := map[string]func() hash.Hash{"HS256": sha256.New, "HS384": sha512.New384, "HS512": sha512.New}[h.Alg]
	switch {
	case newHash == nil:
		return "", fmt.Errorf("externalAccountBinding alg %q: want HS256, HS384 or HS512", h.Alg)
	case jws.HasHeader("nonce") || jws.HasHeader("jwk"): // RFC 8555 §7.3.4: MUST NOT be present, whatever the value
		return "", errors.New("externalAccountBinding must carry neither a nonce nor a jwk")
	case h.URL != newAccountURL:
		return "", fmt.Errorf("externalAccountBinding url %q is not the newAccount URL", h.URL)
	}
	key, ok := keys[h.KID]
	if !ok {
		return "", fmt.Errorf("unknown external account key ID %q", h.KID)
	}
	mac := hmac.New(newHash, key)
	mac.Write(jws.SigningInput())
	if !hmac.Equal(mac.Sum(nil), jws.Signature()) {
		return "", errors.New("externalAccountBinding MAC does not verify")
	}
	bound, err := jose.ParseJWK(jws.Payload)
	if err != nil {
		return "", fmt.Errorf("externalAccountBinding payload: %w", err)
	}
	outer, err := jose.ParseJWK(outerJWK)
	if err != nil {
		return "", err
	}
	tb, err1 := jose.Thumbprint(bound)
	to, err2 := jose.Thumbprint(outer)
	if err := errors.Join(err1, err2); err != nil || tb != to {
		return "", errors.New("externalAccountBinding binds a different key than the one registering")
	}
	return h.KID, nil
}
