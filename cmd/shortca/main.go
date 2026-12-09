// Command shortca is a small ACME CA for short-lived certificates.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DenisTime/shortca/internal/acme"
	"github.com/DenisTime/shortca/internal/ca"
	"github.com/DenisTime/shortca/internal/pgstore"
	"github.com/DenisTime/shortca/internal/store"
)

const usage = `shortca: a small ACME CA for short-lived certificates.

Usage:
  shortca serve [flags]     run the ACME server (HTTPS)
  shortca root  --state DIR print the root certificate (creating the CA if needed)

Serve flags:
  --state DIR              CA keys, accounts and certificates (default ./shortca-state)
  --listen ADDR            default :14000
  --tls-names NAMES        names for the server's own TLS certificate (default localhost);
                           it is issued by shortca's own CA and renewed in place
  --tls-cert FILE          serve this certificate instead (with --tls-key), reloaded when it changes
  --tls-key FILE
  --database-url URL       keep the CA and its state in PostgreSQL, so several replicas can serve
  --kek-file FILE          with --database-url: the key-encryption key sealing the CA's private keys
                           in the database (32 random bytes, base64: openssl rand -base64 32)
  --replica-id NAME        with --database-url: this replica's stable name (default: the host name)
  --base-url URL           how clients reach the server (default https://<first tls name>:<port>)
  --lifetime 24h           certificate lifetime
  --max-lifetime 168h      the longest notAfter a client may ask for
  --http01-address H:P     send every HTTP-01 check to this address (test clusters)
  --dns-resolver H:P       send dns-01 lookups to this DNS server (best: the zone's authoritative server)
  --eab-keys FILE          External Account Binding keys, "kid base64url-key" per line
  --require-eab            registering needs an External Account Binding
  --accounts-per-minute 60 new accounts per minute, all clients together
  --cert-retention 720h    keep issued certificates this long after they expire

The ACME directory is <base-url>/directory. Clients must trust the root ("shortca root").
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 1
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "shortca:", err)
		return 1
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	state := fs.String("state", "shortca-state", "")
	dbURL := fs.String("database-url", "", "")
	kekFile := fs.String("kek-file", "", "")
	switch args[0] {
	case "root":
		if err := fs.Parse(args[1:]); err != nil {
			return 1
		}
		b, err := openBackend(*state, *dbURL, *kekFile)
		if err != nil {
			return fail(err)
		}
		defer b.close()
		_ = pem.Encode(stdout, &pem.Block{Type: "CERTIFICATE", Bytes: b.ca.Roots()[0].Raw})
		return 0
	case "serve":
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 1
	}

	listen := fs.String("listen", ":14000", "")
	tlsNames := fs.String("tls-names", "localhost", "")
	baseURL := fs.String("base-url", "", "")
	lifetime := fs.Duration("lifetime", 24*time.Hour, "")
	maxLifetime := fs.Duration("max-lifetime", 7*24*time.Hour, "")
	http01 := fs.String("http01-address", "", "")
	dnsResolver := fs.String("dns-resolver", "", "")
	eabFile := fs.String("eab-keys", "", "")
	requireEAB := fs.Bool("require-eab", false, "")
	accountsPerMinute := fs.Int("accounts-per-minute", 60, "")
	retention := fs.Duration("cert-retention", 30*24*time.Hour, "")
	tlsCert := fs.String("tls-cert", "", "")
	tlsKey := fs.String("tls-key", "", "")
	replicaID := fs.String("replica-id", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}
	if *lifetime <= 0 || *maxLifetime < *lifetime {
		return fail(errors.New("--lifetime must be positive and at most --max-lifetime"))
	}
	if *retention <= 0 {
		return fail(errors.New("--cert-retention must be positive (pruning cannot be turned off; use a long retention)"))
	}
	if *dnsResolver != "" {
		if _, port, err := net.SplitHostPort(*dnsResolver); err != nil || port == "" {
			return fail(fmt.Errorf("--dns-resolver %q: want host:port, such as 10.0.0.53:53", *dnsResolver))
		}
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return fail(errors.New("--tls-cert and --tls-key go together"))
	}
	var eabKeys map[string][]byte
	if *eabFile != "" {
		var err error
		if eabKeys, err = loadEABKeys(*eabFile); err != nil {
			return fail(fmt.Errorf("--eab-keys: %w", err))
		}
	}
	if *requireEAB && len(eabKeys) == 0 {
		return fail(errors.New("--require-eab needs --eab-keys with at least one key"))
	}
	names := strings.Split(*tlsNames, ",")
	_, port, err := net.SplitHostPort(*listen)
	if err != nil {
		return fail(fmt.Errorf("--listen: %w", err))
	}
	if *baseURL == "" {
		*baseURL = "https://" + net.JoinHostPort(names[0], port)
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	b, err := openBackend(*state, *dbURL, *kekFile)
	if err != nil {
		return fail(err)
	}
	defer b.close()
	c := b.ca
	if *replicaID == "" && *dbURL != "" {
		// Stable across restarts of one replica (a pod keeps its name when
		// its container restarts), distinct between replicas.
		*replicaID, _ = os.Hostname()
	}
	var getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	if *tlsCert != "" {
		getCert = (&fileCert{certPath: *tlsCert, keyPath: *tlsKey, now: time.Now,
			logf: func(format string, args ...any) { logger.Warn(fmt.Sprintf(format, args...)) }}).GetCertificate
	} else {
		getCert = (&certRotator{ca: c, names: names, now: time.Now}).GetCertificate
	}
	if _, err := getCert(nil); err != nil { // fail at start, not at the first handshake
		return fail(err)
	}
	srv := acme.New(c, b.store, acme.Options{BaseURL: *baseURL, Lifetime: *lifetime, MaxLifetime: *maxLifetime,
		Nonces: b.nonces, ReplicaID: *replicaID,
		HTTP01Address: *http01, DNSResolver: *dnsResolver, Logger: logger, EABKeys: eabKeys, RequireEAB: *requireEAB,
		AccountsPerMinute: *accountsPerMinute, CertRetention: *retention})
	defer srv.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.Handle("/", srv)
	hs := &http.Server{
		Addr: *listen, Handler: mux,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{GetCertificate: getCert, MinVersion: tls.VersionTLS12},
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServeTLS("", "") }()
	logger.Info("serving", "directory", *baseURL+"/directory", "lifetime", lifetime.String(), "replica", *replicaID, "database", *dbURL != "")
	select {
	case err := <-errc:
		return fail(err)
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil {
		return fail(err)
	}
	logger.Info("stopped")
	return 0
}

// certRotator serves the server's own TLS certificate, issued from its CA
// (so clients trust exactly one root) and renewed at 2/3 of its lifetime
// without a restart. A certificate issued once at start would take every
// ACME client down with it on the day it expired, crash or no crash.
type certRotator struct {
	ca    *ca.CA
	names []string
	now   func() time.Time

	mu   sync.Mutex
	cur  *tls.Certificate
	renw time.Time
}

const serverCertLifetime = 7 * 24 * time.Hour

func (r *certRotator) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.cur != nil && now.Before(r.renw) {
		return r.cur, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return r.fallback(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: r.names}, key)
	if err != nil {
		return r.fallback(err)
	}
	csr, err := ca.CheckCSR(der, r.names)
	if err != nil {
		return r.fallback(err)
	}
	notBefore := now.Add(-time.Minute)
	chain, err := r.ca.Issue(csr, ca.NormalizeNames(r.names), notBefore, notBefore.Add(serverCertLifetime))
	if err != nil {
		return r.fallback(err)
	}
	r.cur = &tls.Certificate{Certificate: chain, PrivateKey: key}
	r.renw = notBefore.Add(serverCertLifetime * 2 / 3)
	return r.cur, nil
}

// fallback keeps serving the current certificate if a renewal fails (it
// is still valid for a third of its lifetime); it only fails with none.
func (r *certRotator) fallback(err error) (*tls.Certificate, error) {
	if r.cur != nil {
		return r.cur, nil
	}
	return nil, err
}

// loadEABKeys reads External Account Binding keys: one "kid base64url-key"
// per line; blank lines and lines starting with # are ignored. Keys are at
// least 16 bytes (HMAC keys shorter than that are guessable).
func loadEABKeys(path string) (map[string][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	keys := map[string][]byte{}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("%s:%d: want \"kid base64url-key\"", path, i+1)
		}
		key, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(f[1], "="))
		if err != nil {
			return nil, fmt.Errorf("%s:%d: key is not base64url: %w", path, i+1, err)
		}
		if len(key) < 16 {
			return nil, fmt.Errorf("%s:%d: key of %d bytes is too short (at least 16)", path, i+1, len(key))
		}
		if _, dup := keys[f[0]]; dup {
			return nil, fmt.Errorf("%s:%d: key ID %q appears twice", path, i+1, f[0])
		}
		keys[f[0]] = key
	}
	return keys, nil
}

// fileCert serves a certificate managed outside shortca (cert-manager
// writing a Secret, for example). The files are read again at most every
// 30 seconds and reloaded when their content changed; a pair that does not
// load (a write in progress, a mistake) leaves the last good one serving.
// Content, not modification time: two writes in one clock tick share an
// mtime.
type fileCert struct {
	certPath, keyPath string
	now               func() time.Time
	logf              func(format string, args ...any)

	mu       sync.Mutex
	cur      *tls.Certificate
	loaded   []byte // cert and key bytes of cur
	failed   string // what the last failed reload read, so it is logged once
	lastRead time.Time
}

const fileCertRecheck = 30 * time.Second

func (f *fileCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if f.cur != nil && now.Sub(f.lastRead) < fileCertRecheck {
		return f.cur, nil
	}
	f.lastRead = now
	certPEM, err1 := os.ReadFile(f.certPath)
	keyPEM, err2 := os.ReadFile(f.keyPath)
	if err := errors.Join(err1, err2); err != nil {
		return f.keep("read:"+err.Error(), err)
	}
	both := append(append([]byte{}, certPEM...), keyPEM...)
	if f.cur != nil && bytes.Equal(both, f.loaded) {
		return f.cur, nil
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return f.keep(string(both), err)
	}
	if f.cur != nil {
		f.log("reloaded the TLS certificate from %s", f.certPath)
	}
	f.cur, f.loaded, f.failed = &c, both, ""
	return f.cur, nil
}

// keep serves the last good pair after a failed load, logging the failure
// once per change of what was read: a pair that silently stopped loading
// would only show itself on the day the old certificate expires.
func (f *fileCert) keep(read string, err error) (*tls.Certificate, error) {
	if f.cur == nil {
		return nil, fmt.Errorf("TLS certificate: %w", err)
	}
	if read != f.failed {
		f.failed = read
		f.log("reloading the TLS certificate from %s failed (%v); keeping the last good pair, which expires %s",
			f.certPath, err, f.cur.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return f.cur, nil
}

func (f *fileCert) log(format string, args ...any) {
	if f.logf != nil {
		f.logf(format, args...)
	}
}

// backend is where the CA's keys and state live: a directory (one replica)
// or PostgreSQL (several replicas, keys sealed under the key-encryption key).
type backend struct {
	ca     *ca.CA
	store  acme.Store
	nonces acme.Nonces // nil: each process keeps its own
	close  func()
}

func openBackend(state, dbURL, kekFile string) (*backend, error) {
	if (dbURL == "") != (kekFile == "") {
		return nil, errors.New("--database-url and --kek-file go together")
	}
	if dbURL == "" {
		c, err := ca.Load(filepath.Join(state, "ca"), time.Now())
		if err != nil {
			return nil, err
		}
		st, err := store.Open(filepath.Join(state, "store"))
		if err != nil {
			return nil, err
		}
		return &backend{ca: c, store: st, close: func() {}}, nil
	}
	kek, err := readKEK(kekFile)
	if err != nil {
		return nil, fmt.Errorf("--kek-file: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := pgstore.Open(ctx, dbURL)
	if err != nil {
		return nil, fmt.Errorf("--database-url: %w", err)
	}
	files, err := st.CAFiles(kek)
	if err != nil {
		st.Close()
		return nil, err
	}
	c, err := ca.LoadFiles(files, time.Now())
	if err != nil {
		st.Close()
		return nil, err
	}
	return &backend{ca: c, store: st, nonces: st.Nonces(), close: st.Close}, nil
}

// readKEK reads a key-encryption key: 32 random bytes, base64 encoded
// (`openssl rand -base64 32`).
func readKEK(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		return nil, errors.New("want 32 random bytes, base64 encoded (openssl rand -base64 32)")
	}
	return k, nil
}
