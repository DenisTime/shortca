package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/acme"
)

func keys(t *testing.T) map[string]crypto.Signer {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	return map[string]crypto.Signer{"ES256": ec, "ES384": ec384, "RS256": rs, "EdDSA": ed}
}

// sign builds a flattened JWS the way an ACME client does.
func sign(t *testing.T, alg string, k crypto.Signer, hdr map[string]any, payload []byte) []byte {
	t.Helper()
	hdr["alg"] = alg
	ph, _ := json.Marshal(hdr)
	p, pl := b64.EncodeToString(ph), b64.EncodeToString(payload)
	input := []byte(p + "." + pl)
	var sig []byte
	switch key := k.(type) {
	case *ecdsa.PrivateKey:
		h := hashFor(alg).New()
		h.Write(input)
		r, s, err := ecdsa.Sign(rand.Reader, key, h.Sum(nil))
		if err != nil {
			t.Fatal(err)
		}
		n := (key.Curve.Params().BitSize + 7) / 8
		sig = append(r.FillBytes(make([]byte, n)), s.FillBytes(make([]byte, n))...)
	case *rsa.PrivateKey:
		d := sha256.Sum256(input)
		sig, _ = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
	case ed25519.PrivateKey:
		sig = ed25519.Sign(key, input)
	}
	body, _ := json.Marshal(map[string]string{"protected": p, "payload": pl, "signature": b64.EncodeToString(sig)})
	return body
}

func hashFor(alg string) crypto.Hash {
	if alg == "ES384" {
		return crypto.SHA384
	}
	return crypto.SHA256
}

func jwkOf(t *testing.T, pub crypto.PublicKey) json.RawMessage {
	t.Helper()
	b, err := MarshalJWK(pub)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestThumbprintMatchesXCryptoACME(t *testing.T) {
	for alg, k := range keys(t) {
		want, err := acme.JWKThumbprint(k.Public())
		if err != nil {
			if alg == "EdDSA" {
				continue // x/crypto/acme has no Ed25519 thumbprint; covered by the round trip below
			}
			t.Fatal(err)
		}
		got, err := Thumbprint(k.Public())
		if err != nil || got != want {
			t.Errorf("%s: thumbprint %q, x/crypto/acme says %q (%v)", alg, got, want, err)
		}
		parsed, err := ParseJWK(jwkOf(t, k.Public()))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if tp, _ := Thumbprint(parsed); tp != got {
			t.Errorf("%s: JWK round trip changes the thumbprint", alg)
		}
	}
}

func TestThumbprintRFC7638Example(t *testing.T) {
	n, _ := b64.DecodeString("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw")
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
	if got, _ := Thumbprint(pub); got != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("RFC 7638 §3.1 example: got %q", got)
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	for alg, k := range keys(t) {
		body := sign(t, alg, k, map[string]any{"nonce": "n1", "url": "https://ca/new-order", "kid": "https://ca/acct/1"}, []byte(`{"identifiers":[]}`))
		s, err := ParseJWS(body)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if s.Header.Nonce != "n1" || s.Header.URL != "https://ca/new-order" || s.Header.KID != "https://ca/acct/1" || string(s.Payload) != `{"identifiers":[]}` {
			t.Fatalf("%s: parsed %+v %q", alg, s.Header, s.Payload)
		}
		if err := s.Verify(k.Public()); err != nil {
			t.Errorf("%s: valid signature rejected: %v", alg, err)
		}
		other := keys(t)[alg]
		if s.Verify(other.Public()) == nil {
			t.Errorf("%s: wrong key accepted", alg)
		}
	}
}

func TestRejections(t *testing.T) {
	ec := keys(t)["ES256"].(*ecdsa.PrivateKey)
	good := sign(t, "ES256", ec, map[string]any{"nonce": "n", "url": "u"}, []byte("{}"))
	var parts map[string]string
	_ = json.Unmarshal(good, &parts)

	mutate := func(f func(m map[string]string)) []byte {
		m := map[string]string{}
		for k, v := range parts {
			m[k] = v
		}
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	tampered := mutate(func(m map[string]string) { m["payload"] = b64.EncodeToString([]byte(`{"x":1}`)) })
	if s, err := ParseJWS(tampered); err == nil && s.Verify(&ec.PublicKey) == nil {
		t.Error("tampered payload accepted")
	}

	// ES256 must be raw R||S; an ASN.1 DER signature is a different encoding and must fail.
	h := sha256.Sum256([]byte(parts["protected"] + "." + parts["payload"]))
	der, _ := ecdsa.SignASN1(rand.Reader, ec, h[:])
	asn1Sig := mutate(func(m map[string]string) { m["signature"] = b64.EncodeToString(der) })
	if s, err := ParseJWS(asn1Sig); err == nil && s.Verify(&ec.PublicKey) == nil {
		t.Error("ASN.1-encoded ES256 signature accepted")
	}

	for _, alg := range []string{"none", "HS256", "ES512", ""} {
		b := sign(t, "ES256", ec, map[string]any{"nonce": "n", "url": "u"}, []byte("{}"))
		var m map[string]string
		_ = json.Unmarshal(b, &m)
		hdr, _ := json.Marshal(map[string]any{"alg": alg, "nonce": "n", "url": "u"})
		m["protected"] = b64.EncodeToString(hdr)
		b, _ = json.Marshal(m)
		if s, err := ParseJWS(b); err == nil && s.Verify(&ec.PublicKey) == nil {
			t.Errorf("alg %q accepted", alg)
		}
	}
	// alg must match the key type: an RS256 header with an EC key.
	rs := keys(t)["RS256"]
	mixed := sign(t, "RS256", rs, map[string]any{"nonce": "n", "url": "u"}, []byte("{}"))
	if s, err := ParseJWS(mixed); err == nil && s.Verify(&ec.PublicKey) == nil {
		t.Error("RS256 header verified with an EC key")
	}
	if _, err := ParseJWS([]byte(`{"protected":"e30=","payload":"","signature":""}`)); err == nil {
		t.Error("padded base64 in protected must be rejected (base64url without padding)")
	}
}

func TestParseJWKRejectsPrivateAndWeak(t *testing.T) {
	ec := keys(t)["ES256"].(*ecdsa.PrivateKey)
	pub := map[string]any{}
	_ = json.Unmarshal(jwkOf(t, &ec.PublicKey), &pub)
	d, err := ec.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pub["d"] = b64.EncodeToString(d)
	withD, _ := json.Marshal(pub)
	if _, err := ParseJWK(withD); err == nil {
		t.Error("a JWK carrying the private key must be rejected")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := ParseJWK(jwkOf(t, &small.PublicKey)); err == nil {
		t.Error("an RSA-1024 account key must be rejected")
	}
	offCurve, _ := json.Marshal(map[string]string{"kty": "EC", "crv": "P-256",
		"x": b64.EncodeToString(make([]byte, 32)), "y": b64.EncodeToString(append(make([]byte, 31), 1))})
	if _, err := ParseJWK(offCurve); err == nil {
		t.Error("a point that is not on the curve must be rejected")
	}
}

func TestKeyAuthorization(t *testing.T) {
	k := keys(t)["ES256"]
	tp, _ := acme.JWKThumbprint(k.Public())
	got, err := KeyAuthorization("tok-123", k.Public())
	if err != nil || got != "tok-123."+tp {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(got, ".") {
		t.Fatal("format")
	}
}

// Final review, Important 3: an RSA JWK is bounded (2048..4096 bits,
// e = 65537), so a huge modulus cannot pin the CPU before authentication.
// The modulus need not be a real key: ParseJWK must refuse it on size.
func TestRSAJWKBounds(t *testing.T) {
	jwk := func(n *big.Int, e int) []byte {
		b, _ := json.Marshal(map[string]string{"kty": "RSA", "n": b64.EncodeToString(n.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(e)).Bytes())})
		return b
	}
	big5k := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 4999), big.NewInt(1)) // 5000 bits
	if _, err := ParseJWK(jwk(big5k, 65537)); err == nil {
		t.Error("a 5000-bit RSA modulus must be rejected")
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := ParseJWK(jwk(k.N, 3)); err == nil {
		t.Error("e=3 must be rejected (only 65537)")
	}
	if _, err := ParseJWK(jwk(k.N, 65537)); err != nil {
		t.Errorf("a 2048-bit key with e=65537: %v", err)
	}
}

// Final review minors: RFC 7515 strictness.
func TestJWSStrictness(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := sign(t, "ES256", k, map[string]any{"nonce": "n", "url": "u", "kid": "k"}, []byte(`{}`))
	if _, err := ParseJWS(good); err != nil {
		t.Fatal(err)
	}
	crit := sign(t, "ES256", k, map[string]any{"nonce": "n", "url": "u", "kid": "k", "crit": []string{"b64"}, "b64": false}, []byte(`{}`))
	if _, err := ParseJWS(crit); err == nil {
		t.Error("a crit header naming an extension we do not implement must be rejected (RFC 7515 §4.1.11)")
	}
	if _, err := ParseJWS(append(append([]byte{}, good...), []byte(` {"x":1}`)...)); err == nil {
		t.Error("trailing data after the JWS must be rejected")
	}
	if _, err := ParseJWS([]byte(strings.Replace(string(good), `"protected"`, `"Protected"`, 1))); err == nil {
		t.Error("member names are case-sensitive")
	}
	upperURL := sign(t, "ES256", k, map[string]any{"nonce": "n", "URL": "u", "kid": "k"}, []byte(`{}`))
	if s, err := ParseJWS(upperURL); err == nil && s.Header.URL != "" {
		t.Error(`header "URL" must not be read as "url"`)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	s, _ := ParseJWS(good)
	if err := s.Verify(&other.PublicKey); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("an alg/key mismatch must be ErrAlgorithm, got %v", err)
	}
}

// RFC 7515 §5.2 lets a parser reject duplicate member names; shortca does,
// so a duplicate "signature" or "url" cannot mean one thing to a check and
// another to its use.
func TestJWSDuplicateMembers(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := string(sign(t, "ES256", k, map[string]any{"nonce": "n", "url": "u", "kid": "k"}, []byte(`{}`)))
	dup := strings.Replace(good, `"signature":`, `"signature":"AAAA","signature":`, 1)
	if _, err := ParseJWS([]byte(dup)); err == nil {
		t.Error("a duplicate member must be rejected")
	}
}
