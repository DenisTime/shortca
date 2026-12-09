// Package pgtest gives tests a fresh PostgreSQL database: from
// SHORTCA_TEST_DATABASE_URL when set (CI), otherwise from a throwaway
// cluster started with the local initdb and pg_ctl on a Unix socket (no TCP
// port, so no firewall or VPN gets in the way). Without either, tests are
// skipped, except under CI, where they fail.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5"
)

var (
	once    sync.Once
	admin   string // admin connection string of the shared server
	cluster string // data directory of a cluster we started (stopped by Main)
	bin     string
	initErr error
)

// Main runs the tests and stops a cluster this package started. Call it
// from TestMain: os.Exit(pgtest.Main(m)).
func Main(m *testing.M) int {
	code := m.Run()
	if cluster != "" {
		_ = exec.Command(filepath.Join(bin, "pg_ctl"), "-D", cluster, "-m", "immediate", "-s", "stop").Run()
		_ = os.RemoveAll(filepath.Dir(cluster))
	}
	return code
}

// URL returns a connection string to a new, empty database, dropped when
// the test ends.
func URL(t testing.TB) string {
	t.Helper()
	once.Do(setup)
	if initErr != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("PostgreSQL is required in CI: %v", initErr)
		}
		t.Skipf("no PostgreSQL for this test (%v); set SHORTCA_TEST_DATABASE_URL or install initdb/pg_ctl", initErr)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "t_" + hex.EncodeToString(b)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), admin)
		if err == nil {
			_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			_ = c.Close(context.Background())
		}
	})
	return withDatabase(admin, name)
}

func withDatabase(conn, db string) string {
	if u, err := url.Parse(conn); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		u.Path = "/" + db
		return u.String()
	}
	return conn + " dbname=" + db // keyword/value form
}

func setup() {
	if u := os.Getenv("SHORTCA_TEST_DATABASE_URL"); u != "" {
		admin = u
		return
	}
	bin = findBin()
	if bin == "" {
		initErr = fmt.Errorf("initdb and pg_ctl not found")
		return
	}
	reapStale(bin)
	root, err := os.MkdirTemp("", "pgt") // short: Unix socket paths are limited to ~100 bytes
	if err != nil {
		initErr = err
		return
	}
	if err := os.WriteFile(filepath.Join(root, "owner.pid"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		initErr = err
		return
	}
	data, sock := filepath.Join(root, "data"), root
	if out, err := exec.Command(filepath.Join(bin, "initdb"), "-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8", "--no-sync").CombinedOutput(); err != nil {
		initErr = fmt.Errorf("initdb: %v: %s", err, out)
		return
	}
	opts := fmt.Sprintf("-k %s -c listen_addresses='' -c fsync=off -c max_connections=200", sock)
	if out, err := exec.Command(filepath.Join(bin, "pg_ctl"), "-D", data, "-o", opts, "-w", "-s", "-l", filepath.Join(root, "log"), "start").CombinedOutput(); err != nil {
		initErr = fmt.Errorf("pg_ctl start: %v: %s", err, out)
		return
	}
	cluster = data
	admin = fmt.Sprintf("host=%s user=postgres dbname=postgres sslmode=disable", sock)
}

func findBin() string {
	if p, err := exec.LookPath("pg_ctl"); err == nil {
		if _, err := exec.LookPath("initdb"); err == nil {
			return filepath.Dir(p)
		}
	}
	dirs, _ := filepath.Glob("/usr/lib/postgresql/*/bin")
	sort.Sort(sort.Reverse(sort.StringSlice(dirs))) // the newest version first
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Join(d, "initdb")); err == nil {
			return d
		}
	}
	return ""
}

// reapStale stops and removes the clusters of test binaries that died
// without cleaning up (a timeout, a kill): each cluster names its owner's
// process ID in owner.pid. A cluster whose owner is alive, or whose owner
// cannot be checked, is left alone.
func reapStale(bin string) {
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), "pgt*"))
	for _, d := range dirs {
		b, err := os.ReadFile(filepath.Join(d, "owner.pid"))
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 0 || pid == os.Getpid() {
			continue
		}
		if err := syscall.Kill(pid, 0); err == nil || errors.Is(err, syscall.EPERM) {
			continue // alive (or another user's process): not ours to judge
		}
		_ = exec.Command(filepath.Join(bin, "pg_ctl"), "-D", filepath.Join(d, "data"), "-m", "immediate", "-s", "stop").Run()
		_ = os.RemoveAll(d)
	}
}
