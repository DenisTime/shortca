package acme

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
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
	var raw struct{ Protected, Payload, Signature string }
	dec := json.NewDecoder(bytes.NewReader(binding))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return "", fmt.Errorf("externalAccountBinding is not a flattened JWS: %w", err)
	}
	b64 := base64.RawURLEncoding.Strict()
	ph, err1 := b64.DecodeString(raw.Protected)
	payload, err2 := b64.DecodeString(raw.Payload)
	sig, err3 := b64.DecodeString(raw.Signature)
	if err := errors.Join(err1, err2, err3); err != nil {
		return "", fmt.Errorf("externalAccountBinding: %w", err)
	}
	var h struct {
		Alg   string          `json:"alg"`
		KID   string          `json:"kid"`
		URL   string          `json:"url"`
		Nonce json.RawMessage `json:"nonce"`
	}
	if err := json.Unmarshal(ph, &h); err != nil {
		return "", fmt.Errorf("externalAccountBinding header: %w", err)
	}
	newHash := map[string]func() hash.Hash{"HS256": sha256.New, "HS384": sha512.New384, "HS512": sha512.New}[h.Alg]
	switch {
	case newHash == nil:
		return "", fmt.Errorf("externalAccountBinding alg %q: want HS256, HS384 or HS512", h.Alg)
	case h.Nonce != nil:
		return "", errors.New("externalAccountBinding must not carry a nonce")
	case h.URL != newAccountURL:
		return "", fmt.Errorf("externalAccountBinding url %q is not the newAccount URL", h.URL)
	}
	key, ok := keys[h.KID]
	if !ok {
		return "", fmt.Errorf("unknown external account key ID %q", h.KID)
	}
	mac := hmac.New(newHash, key)
	mac.Write([]byte(raw.Protected + "." + raw.Payload))
	if !hmac.Equal(mac.Sum(nil), sig) {
		return "", errors.New("externalAccountBinding MAC does not verify")
	}
	bound, err := jose.ParseJWK(payload)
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
