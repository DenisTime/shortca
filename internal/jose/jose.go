// Package jose implements the parts of JWS (RFC 7515) and JWK (RFC 7517,
// RFC 7638) that ACME (RFC 8555 §6.2) uses: flattened JSON serialisation,
// ES256 / ES384 / RS256 / EdDSA signatures, public JWKs and thumbprints.
// It is deliberately strict: anything ACME does not allow is rejected.
package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
)

var b64 = base64.RawURLEncoding

// Header is the protected header of an ACME request.
type Header struct {
	Alg   string          `json:"alg"`
	Nonce string          `json:"nonce"`
	URL   string          `json:"url"`
	KID   string          `json:"kid,omitempty"`
	JWK   json.RawMessage `json:"jwk,omitempty"`
}

// Signed is a parsed, not yet verified, flattened JWS.
type Signed struct {
	Header    Header
	members   map[string]bool // the protected header's member names
	Payload   []byte          // decoded; empty for POST-as-GET
	protected string
	payload   string
	signature []byte
}

// ErrAlgorithm reports a JWS whose alg is not one ACME allows or does not
// match the key (RFC 8555 §6.2: badSignatureAlgorithm).
var ErrAlgorithm = errors.New("unsupported or mismatched signature algorithm")

// Algorithms are the JWS algorithms shortca accepts.
var Algorithms = []string{"ES256", "ES384", "RS256", "EdDSA"}

// strictObject parses exactly one JSON object with nothing after it.
// Member names are matched case-sensitively by the callers (Go's struct
// decoding would match "Protected" to "protected").
// A member name may appear once (RFC 7515 §5.2 allows rejecting
// duplicates), so a check and a use can never read different values.
func strictObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	m := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := t.(string)
		if !ok {
			return nil, errors.New("not a JSON object")
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("member %q appears twice", name)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		m[name] = v
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON object")
	}
	return m, nil
}

// stringMember reads an optional string member; a non-string is an error.
func stringMember(m map[string]json.RawMessage, name string) (string, error) {
	raw, ok := m[name]
	if !ok {
		return "", nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", fmt.Errorf("%q must be a string", name)
	}
	return v, nil
}

// HasHeader reports whether the protected header has a member name,
// whatever its value ("nonce": null included).
func (s *Signed) HasHeader(name string) bool { return s.members[name] }

// SigningInput is what the signature covers: protected "." payload.
func (s *Signed) SigningInput() []byte { return []byte(s.protected + "." + s.payload) }

// Signature is the decoded signature.
func (s *Signed) Signature() []byte { return s.signature }

// ParseJWS parses a flattened JSON JWS. Fields must be unpadded base64url;
// member names are case-sensitive; unknown members, trailing data and any
// "crit" header (shortca implements no JWS extensions) are rejected.
func ParseJWS(body []byte) (*Signed, error) {
	m, err := strictObject(body)
	if err != nil {
		return nil, fmt.Errorf("JWS: %w", err)
	}
	for k := range m {
		if k != "protected" && k != "payload" && k != "signature" {
			return nil, fmt.Errorf("JWS: unexpected member %q (flattened JSON serialisation only)", k)
		}
	}
	var raw [3]string
	for i, name := range []string{"protected", "payload", "signature"} {
		if _, ok := m[name]; !ok {
			return nil, fmt.Errorf("JWS: missing %q", name)
		}
		if raw[i], err = stringMember(m, name); err != nil {
			return nil, fmt.Errorf("JWS: %w", err)
		}
	}
	ph, err := b64.Strict().DecodeString(raw[0])
	if err != nil {
		return nil, fmt.Errorf("JWS protected header: %w", err)
	}
	payload, err := b64.Strict().DecodeString(raw[1])
	if err != nil {
		return nil, fmt.Errorf("JWS payload: %w", err)
	}
	sig, err := b64.Strict().DecodeString(raw[2])
	if err != nil {
		return nil, fmt.Errorf("JWS signature: %w", err)
	}
	s := &Signed{Payload: payload, protected: raw[0], payload: raw[1], signature: sig}
	h, err := strictObject(ph)
	if err != nil {
		return nil, fmt.Errorf("JWS protected header: %w", err)
	}
	s.members = map[string]bool{}
	for name := range h {
		s.members[name] = true
	}
	if _, ok := h["crit"]; ok {
		return nil, errors.New(`JWS protected header: "crit" names extensions shortca does not implement (RFC 7515 §4.1.11)`)
	}
	for name, dst := range map[string]*string{"alg": &s.Header.Alg, "nonce": &s.Header.Nonce, "url": &s.Header.URL, "kid": &s.Header.KID} {
		if *dst, err = stringMember(h, name); err != nil {
			return nil, fmt.Errorf("JWS protected header: %w", err)
		}
	}
	if j, ok := h["jwk"]; ok && string(j) != "null" {
		s.Header.JWK = j
	}
	return s, nil
}

// Verify checks the signature with pub. The header's alg must be one ACME
// allows and must match the key type and size.
func (s *Signed) Verify(pub crypto.PublicKey) error {
	input := []byte(s.protected + "." + s.payload)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var h crypto.Hash
		switch {
		case s.Header.Alg == "ES256" && k.Curve == elliptic.P256():
			h = crypto.SHA256
		case s.Header.Alg == "ES384" && k.Curve == elliptic.P384():
			h = crypto.SHA384
		default:
			return fmt.Errorf("%w: alg %q does not match an ECDSA %s key", ErrAlgorithm, s.Header.Alg, k.Curve.Params().Name)
		}
		n := (k.Curve.Params().BitSize + 7) / 8
		if len(s.signature) != 2*n {
			return fmt.Errorf("%s signature must be %d bytes (R||S), got %d", s.Header.Alg, 2*n, len(s.signature))
		}
		hh := h.New()
		hh.Write(input)
		r, ss := new(big.Int).SetBytes(s.signature[:n]), new(big.Int).SetBytes(s.signature[n:])
		if !ecdsa.Verify(k, hh.Sum(nil), r, ss) {
			return errors.New("JWS signature does not verify")
		}
	case *rsa.PublicKey:
		if s.Header.Alg != "RS256" {
			return fmt.Errorf("%w: alg %q does not match an RSA key", ErrAlgorithm, s.Header.Alg)
		}
		d := sha256.Sum256(input)
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], s.signature); err != nil {
			return errors.New("JWS signature does not verify")
		}
	case ed25519.PublicKey:
		if s.Header.Alg != "EdDSA" {
			return fmt.Errorf("%w: alg %q does not match an Ed25519 key", ErrAlgorithm, s.Header.Alg)
		}
		if !ed25519.Verify(k, input, s.signature) {
			return errors.New("JWS signature does not verify")
		}
	default:
		return fmt.Errorf("%w: unsupported key type %T", ErrAlgorithm, pub)
	}
	return nil
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	D   string `json:"d,omitempty"`
}

// ParseJWK parses a public JWK: EC P-256/P-384, RSA (2048 to 4096 bits,
// e = 65537: a huge modulus would cost seconds of CPU per unauthenticated
// request), or OKP Ed25519. A JWK that carries private key material is rejected.
func ParseJWK(raw []byte) (crypto.PublicKey, error) {
	var j jwk
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("JWK: %w", err)
	}
	if j.D != "" {
		return nil, errors.New("JWK contains private key material")
	}
	dec := func(s string) ([]byte, error) { return b64.Strict().DecodeString(s) }
	switch j.Kty {
	case "EC":
		curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}[j.Crv]
		if curve == nil {
			return nil, fmt.Errorf("JWK: unsupported curve %q", j.Crv)
		}
		x, err1 := dec(j.X)
		y, err2 := dec(j.Y)
		n := (curve.Params().BitSize + 7) / 8
		if err1 != nil || err2 != nil || len(x) != n || len(y) != n {
			return nil, errors.New("JWK: bad EC coordinates")
		}
		k, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, fmt.Errorf("JWK: %w", err)
		}
		return k, nil
	case "RSA":
		n, err1 := dec(j.N)
		e, err2 := dec(j.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 || len(n) == 0 || n[0] == 0 {
			return nil, errors.New("JWK: bad RSA parameters")
		}
		k := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if k.N.BitLen() < 2048 || k.N.BitLen() > 4096 || k.E != 65537 {
			return nil, fmt.Errorf("JWK: unsupported RSA key (%d bits, e=%d; want 2048-4096 bits, e=65537)", k.N.BitLen(), k.E)
		}
		return k, nil
	case "OKP":
		x, err := dec(j.X)
		if j.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("JWK: only Ed25519 OKP keys are supported")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("JWK: unsupported key type %q", j.Kty)
}

// canonical is the RFC 7638 form: required members only, in lexicographic
// order, no whitespace.
func canonical(pub crypto.PublicKey) ([]byte, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		n := (k.Curve.Params().BitSize + 7) / 8
		raw, err := k.Bytes()
		if err != nil {
			return nil, err
		}
		return fmt.Appendf(nil, `{"crv":%q,"kty":"EC","x":%q,"y":%q}`, k.Curve.Params().Name,
			b64.EncodeToString(raw[1:1+n]), b64.EncodeToString(raw[1+n:])), nil
	case *rsa.PublicKey:
		return fmt.Appendf(nil, `{"e":%q,"kty":"RSA","n":%q}`,
			b64.EncodeToString(big.NewInt(int64(k.E)).Bytes()), b64.EncodeToString(k.N.Bytes())), nil
	case ed25519.PublicKey:
		return fmt.Appendf(nil, `{"crv":"Ed25519","kty":"OKP","x":%q}`, b64.EncodeToString(k)), nil
	}
	return nil, fmt.Errorf("unsupported key type %T", pub)
}

// MarshalJWK returns the public JWK of pub (its RFC 7638 canonical form).
func MarshalJWK(pub crypto.PublicKey) (json.RawMessage, error) { return canonical(pub) }

// Thumbprint is the RFC 7638 SHA-256 JWK thumbprint, base64url.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	c, err := canonical(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return b64.EncodeToString(sum[:]), nil
}

// KeyAuthorization is token || "." || thumbprint (RFC 8555 §8.1).
func KeyAuthorization(token string, pub crypto.PublicKey) (string, error) {
	tp, err := Thumbprint(pub)
	if err != nil {
		return "", err
	}
	return token + "." + tp, nil
}
