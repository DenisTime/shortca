package pgtest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestMain(m *testing.M) {
	if os.Getenv("PGTEST_LEAK") == "1" { // a test binary that dies without cleaning up
		setup()
		if initErr != nil {
			fmt.Fprintln(os.Stderr, initErr)
			os.Exit(2)
		}
		fmt.Print(filepath.Dir(cluster))
		os.Exit(0)
	}
	os.Exit(Main(m))
}

func TestFreshDatabases(t *testing.T) {
	a, b := URL(t), URL(t)
	if a == b {
		t.Fatal("each call must give a new database")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var one int
	if err := conn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("query: %v", err)
	}
}

// A cluster whose test binary died is reaped by the next setup; a cluster
// whose owner is alive is not.
func TestReapStaleClusters(t *testing.T) {
	if os.Getenv("SHORTCA_TEST_DATABASE_URL") != "" || findBin() == "" {
		t.Skip("no local cluster is started here")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "PGTEST_LEAK=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("leaking a cluster: %v", err)
	}
	leaked := strings.TrimSpace(string(out))
	if _, err := os.Stat(filepath.Join(leaked, "data", "postmaster.pid")); err != nil {
		t.Fatalf("the leaked cluster is not running: %v", err)
	}
	alive, _ := os.MkdirTemp("", "pgt")
	defer func() { _ = os.RemoveAll(alive) }()
	_ = os.WriteFile(filepath.Join(alive, "owner.pid"), []byte("1"), 0o600) // pid 1 is always alive

	reapStale(findBin())
	if _, err := os.Stat(leaked); !os.IsNotExist(err) {
		_ = exec.Command(filepath.Join(findBin(), "pg_ctl"), "-D", filepath.Join(leaked, "data"), "-m", "immediate", "-s", "stop").Run()
		_ = os.RemoveAll(leaked)
		t.Fatal("a cluster whose owner died must be reaped")
	}
	if _, err := os.Stat(alive); err != nil {
		t.Fatal("a cluster whose owner is alive must be left alone")
	}
}
