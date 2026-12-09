package acme

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

// postGet fetches a resource with POST-as-GET.
func (r *raw) postGet(url string) map[string]any {
	r.e.t.Helper()
	code, m, _ := r.post(url, r.nonce(), nil, nil)
	if code != http.StatusOK {
		r.e.t.Fatalf("POST-as-GET %s: %d %v", url, code, m)
	}
	return m
}

func challengeTypes(z map[string]any) []string {
	var out []string
	for _, c := range z["challenges"].([]any) {
		out = append(out, c.(map[string]any)["type"].(string))
	}
	slices.Sort(out)
	return out
}

// RFC 8555 §7.1.3: a wildcard identifier is authorized as its base name
// with "wildcard": true, and only dns-01 can prove it.
func TestWildcardOrderShape(t *testing.T) {
	e := newEnv(t)
	_, r := registered(t, e)
	code, o, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil,
		[]byte(`{"identifiers":[{"type":"dns","value":"*.w.test"},{"type":"dns","value":"w.test"}]}`))
	if code != http.StatusCreated {
		t.Fatalf("new-order: %d %v", code, o)
	}
	authzs := o["authorizations"].([]any)
	if len(authzs) != 2 {
		t.Fatalf("%d authorizations, want 2", len(authzs))
	}
	var wild, plain int
	for _, u := range authzs {
		z := r.postGet(u.(string))
		if v := z["identifier"].(map[string]any)["value"]; v != "w.test" {
			t.Errorf("authorization identifier %v, want the base name w.test", v)
		}
		switch z["wildcard"] {
		case true:
			wild++
			if got := challengeTypes(z); !slices.Equal(got, []string{"dns-01"}) {
				t.Errorf("wildcard challenges %v, want dns-01 only", got)
			}
		default:
			plain++
			if got := challengeTypes(z); !slices.Equal(got, []string{"dns-01", "http-01"}) {
				t.Errorf("challenges %v, want dns-01 and http-01", got)
			}
		}
	}
	if wild != 1 || plain != 1 {
		t.Errorf("wildcard %d, plain %d; want one each", wild, plain)
	}
}

func TestWildcardRules(t *testing.T) {
	e := newEnv(t)
	_, r := registered(t, e)
	for _, v := range []string{"*.test", "a.*.b.test", "*.*.b.test", "*", "*w.test"} {
		_, m, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"`+v+`"}]}`))
		if typ, _ := m["type"].(string); typ != "urn:ietf:params:acme:error:rejectedIdentifier" {
			t.Errorf("%q: problem %q, want rejectedIdentifier", v, typ)
		}
	}
}

// Review Focus 1: an authorization runs one validation at a time; a second
// challenge posted while the first is processing stays pending.
func TestOneValidationPerAuthorization(t *testing.T) {
	e := newEnv(t)
	release := make(chan struct{})
	defer close(release)
	e.resp.handler = func(w http.ResponseWriter, r *http.Request) { <-release }
	_, r := registered(t, e)
	_, o, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`))
	z := r.postGet(o["authorizations"].([]any)[0].(string))
	urls := map[string]string{}
	for _, c := range z["challenges"].([]any) {
		m := c.(map[string]any)
		urls[m["type"].(string)] = m["url"].(string)
	}
	if _, m, _ := r.post(urls["http-01"], r.nonce(), nil, []byte(`{}`)); m["status"] != "processing" {
		t.Fatalf("http-01: %v", m)
	}
	time.Sleep(100 * time.Millisecond)
	if _, m, _ := r.post(urls["dns-01"], r.nonce(), nil, []byte(`{}`)); m["status"] != "pending" {
		t.Fatalf("dns-01 while http-01 is processing: %v, want pending", m)
	}
}
