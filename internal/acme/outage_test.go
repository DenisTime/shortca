package acme

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/pgstore"
	"github.com/DenisTime/shortca/internal/pgtest"
)

// Review Focus 5: when the database goes away, requests fail fast with a
// 503 problem (ACME clients retry those), nothing panics, and service comes
// back by itself when the database does.
func TestDatabaseOutage(t *testing.T) {
	url := pgtest.URL(t)
	st, err := pgstore.Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c, _ := ca.Load(t.TempDir(), time.Now())
	e := &env{t: t, ca: c, resp: &responder{answers: map[string]string{}}}
	e.srv = httptest.NewUnstartedServer(nil)
	e.srv.Start()
	e.acme = New(c, st, Options{BaseURL: e.srv.URL, Nonces: st.Nonces(), ReplicaID: "r1"})
	e.srv.Config.Handler = e.acme
	defer func() { e.srv.Close(); e.acme.Close() }()
	_, r := registered(t, e)

	admin, name := dbAdmin(t, url)
	setConnections := func(allow bool) {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(c, "ALTER DATABASE "+name+" WITH ALLOW_CONNECTIONS "+map[bool]string{true: "true", false: "false"}[allow]); err != nil {
			t.Fatal(err)
		}
		if !allow {
			_, _ = admin.Exec(c, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", name)
		}
	}
	nonce := r.nonce()
	setConnections(false)
	start := time.Now()
	code, m, _ := r.post(e.srv.URL+"/acme/new-order", nonce, nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`))
	if code != http.StatusServiceUnavailable || time.Since(start) > 7*time.Second {
		t.Fatalf("during the outage: %d %v after %v, want a 503 within the operation timeout", code, m, time.Since(start))
	}
	if d, _ := m["detail"].(string); strings.Contains(d, name) || strings.Contains(d, "/") {
		t.Errorf("the problem leaks database details: %q", d)
	}
	setConnections(true)
	deadline := time.Now().Add(15 * time.Second)
	for {
		code, m, _ := r.post(e.srv.URL+"/acme/new-order", r.nonce(), nil, []byte(`{"identifiers":[{"type":"dns","value":"a.test"}]}`))
		if code == http.StatusCreated {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the database came back: %d %v", code, m)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// dbAdmin connects to the cluster's postgres database as an admin and
// returns the test database's name.
func dbAdmin(t *testing.T, url string) (*pgx.Conn, string) {
	t.Helper()
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	name := cfg.Database
	cfg.Database = "postgres"
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn, name
}
