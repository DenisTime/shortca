package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"net/http"
	"strings"
	"testing"

	xacme "golang.org/x/crypto/acme"

	"github.com/DenisTime/shortca/internal/jose"
)

var eabKey = []byte("0123456789abcdef0123456789abcdef")

func eabEnv(t *testing.T) *env {
	e := newEnv(t)
	e.acme.o.RequireEAB = true
	e.acme.o.EABKeys = map[string][]byte{"team-a": eabKey}
	return e
}

// binding builds an externalAccountBinding JWS (RFC 8555 §7.3.4), MACed
// with the hash its alg names (SHA-256 for anything unknown).
func binding(alg, kid, url string, jwk []byte, key []byte) json.RawMessage {
	b64 := base64.RawURLEncoding
	ph, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "url": url})
	p, pl := b64.EncodeToString(ph), b64.EncodeToString(jwk)
	newHash := map[string]func() hash.Hash{"HS384": sha512.New384, "HS512": sha512.New}[alg]
	if newHash == nil {
		newHash = sha256.New
	}
	m := hmac.New(newHash, key)
	m.Write([]byte(p + "." + pl))
	out, _ := json.Marshal(map[string]string{"protected": p, "payload": pl, "signature": b64.EncodeToString(m.Sum(nil))})
	return out
}

func TestEABWithXCryptoACME(t *testing.T) {
	e := eabEnv(t)
	c := e.client()
	a, err := c.Register(context.Background(), &xacme.Account{ExternalAccountBinding: &xacme.ExternalAccountBinding{KID: "team-a", Key: eabKey}}, xacme.AcceptTOS)
	if err != nil {
		t.Fatalf("register with EAB: %v", err)
	}
	id := a.URI[len(e.srv.URL+"/acme/acct/"):]
	if acct, err := e.acme.st.AccountByID(id); err != nil || acct.EABKeyID != "team-a" {
		t.Fatalf("the account must record its EAB key ID: %+v", acct)
	}
	// An existing account key finds its account without a binding.
	if _, err := c.Register(context.Background(), &xacme.Account{}, xacme.AcceptTOS); err == nil || err != xacme.ErrAccountAlreadyExists {
		t.Fatalf("re-register: %v, want ErrAccountAlreadyExists", err)
	}
}

func TestEABRejections(t *testing.T) {
	e := eabEnv(t)
	newAcct := e.srv.URL + "/acme/new-account"
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r := &raw{e: e, key: k}
	jwk, _ := jose.MarshalJWK(k.Public())
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherJWK, _ := jose.MarshalJWK(other.Public())

	_, m, _ := r.post(newAcct, r.nonce(), nil, []byte(`{"termsOfServiceAgreed":true}`))
	wantProblem(t, m, "externalAccountRequired")

	for name, b := range map[string]json.RawMessage{
		"unknown kid":                binding("HS256", "team-z", newAcct, jwk, eabKey),
		"wrong HMAC key":             binding("HS256", "team-a", newAcct, jwk, []byte("another-key-of-32-bytes-length!!")),
		"alg none":                   binding("none", "team-a", newAcct, jwk, eabKey),
		"alg ES256":                  binding("ES256", "team-a", newAcct, jwk, eabKey),
		"url of another endpoint":    binding("HS256", "team-a", e.srv.URL+"/acme/new-order", jwk, eabKey),
		"payload is another account": binding("HS256", "team-a", newAcct, otherJWK, eabKey),
		"not a JWS":                  json.RawMessage(`"nope"`),
		"case-variant members":       caseVariant(binding("HS256", "team-a", newAcct, jwk, eabKey)),
		"duplicate signature":        dupSignature(binding("HS256", "team-a", newAcct, jwk, eabKey)),
		"crit header":                bindingHeader(map[string]any{"alg": "HS256", "kid": "team-a", "url": newAcct, "crit": []string{"exp"}}, jwk, eabKey),
		"uppercase ALG header":       bindingHeader(map[string]any{"ALG": "HS256", "kid": "team-a", "url": newAcct}, jwk, eabKey),
		"empty nonce":                bindingHeader(map[string]any{"alg": "HS256", "kid": "team-a", "url": newAcct, "nonce": ""}, jwk, eabKey),
		"null nonce":                 bindingHeader(map[string]any{"alg": "HS256", "kid": "team-a", "url": newAcct, "nonce": nil}, jwk, eabKey),
		"null jwk":                   bindingHeader(map[string]any{"alg": "HS256", "kid": "team-a", "url": newAcct, "jwk": nil}, jwk, eabKey),
	} {
		body, _ := json.Marshal(map[string]any{"termsOfServiceAgreed": true, "externalAccountBinding": b})
		code, m, _ := r.post(newAcct, r.nonce(), nil, body)
		if code == http.StatusCreated {
			t.Errorf("%s: account created", name)
			continue
		}
		if typ, _ := m["type"].(string); typ != "urn:ietf:params:acme:error:unauthorized" && typ != "urn:ietf:params:acme:error:malformed" {
			t.Errorf("%s: problem %q, want unauthorized or malformed", name, typ)
		}
	}
	body, _ := json.Marshal(map[string]any{"termsOfServiceAgreed": true, "externalAccountBinding": binding("HS256", "team-a", newAcct, jwk, eabKey)})
	if code, m, _ := r.post(newAcct, r.nonce(), nil, body); code != http.StatusCreated {
		t.Fatalf("a valid binding: %d %v", code, m)
	}
}

func TestDirectoryAdvertisesEAB(t *testing.T) {
	e := eabEnv(t)
	resp, err := http.Get(e.srv.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Meta struct {
			ExternalAccountRequired bool `json:"externalAccountRequired"`
		} `json:"meta"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&d)
	_ = resp.Body.Close()
	if !d.Meta.ExternalAccountRequired {
		t.Fatal("the directory must say externalAccountRequired")
	}
}

// The README claims HS384 and HS512 as well as HS256.
func TestEABAlgorithms(t *testing.T) {
	e := eabEnv(t)
	newAcct := e.srv.URL + "/acme/new-account"
	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		r := &raw{e: e, key: k}
		jwk, _ := jose.MarshalJWK(k.Public())
		body, _ := json.Marshal(map[string]any{"termsOfServiceAgreed": true, "externalAccountBinding": binding(alg, "team-a", newAcct, jwk, eabKey)})
		if code, m, _ := r.post(newAcct, r.nonce(), nil, body); code != http.StatusCreated {
			t.Errorf("%s: %d %v", alg, code, m)
		}
	}
}

// bindingHeader MACs a binding with an arbitrary protected header.
func bindingHeader(h map[string]any, jwk, key []byte) json.RawMessage {
	b64 := base64.RawURLEncoding
	ph, _ := json.Marshal(h)
	p, pl := b64.EncodeToString(ph), b64.EncodeToString(jwk)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(p + "." + pl))
	out, _ := json.Marshal(map[string]string{"protected": p, "payload": pl, "signature": b64.EncodeToString(m.Sum(nil))})
	return out
}

func caseVariant(b json.RawMessage) json.RawMessage {
	return json.RawMessage(strings.NewReplacer(`"protected"`, `"PROTECTED"`, `"payload"`, `"Payload"`).Replace(string(b)))
}

func dupSignature(b json.RawMessage) json.RawMessage {
	return json.RawMessage(strings.Replace(string(b), `"signature":`, `"signature":"AAAA","signature":`, 1))
}

// On a CA that does not require EAB, a valid binding is still verified and
// recorded, an invalid one refused, and "null" means no binding.
func TestEABOnOpenCA(t *testing.T) {
	e := newEnv(t)
	e.acme.o.EABKeys = map[string][]byte{"team-a": eabKey}
	newAcct := e.srv.URL + "/acme/new-account"
	register := func(b json.RawMessage) (int, map[string]any, *raw) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		r := &raw{e: e, key: k}
		jwk, _ := jose.MarshalJWK(k.Public())
		if b == nil {
			b = binding("HS256", "team-a", newAcct, jwk, eabKey)
		}
		body, _ := json.Marshal(map[string]any{"termsOfServiceAgreed": true, "externalAccountBinding": b})
		code, m, hdr := r.post(newAcct, r.nonce(), nil, body)
		r.kid = hdr.Get("Location")
		return code, m, r
	}
	code, _, r := register(nil)
	if code != http.StatusCreated {
		t.Fatalf("valid binding: %d", code)
	}
	id := r.kid[strings.LastIndex(r.kid, "/")+1:]
	if acct, err := e.acme.st.AccountByID(id); err != nil || acct.EABKeyID != "team-a" {
		t.Errorf("the binding must be recorded on an open CA: %+v %v", acct, err)
	}
	if code, m, _ := register(json.RawMessage(`{"protected":"x","payload":"y","signature":"z"}`)); code == http.StatusCreated {
		t.Errorf("an invalid binding must be refused on an open CA too: %v", m)
	}
	if code, m, _ := register(json.RawMessage(`null`)); code != http.StatusCreated {
		t.Errorf(`"externalAccountBinding": null on an open CA: %d %v`, code, m)
	}
}
