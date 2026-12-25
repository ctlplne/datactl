package estate

import (
	"context"
	"net"
	"time"
)

// TB is the part of testing.TB the helpers use.
type TB interface {
	Helper()
	Fatalf(format string, args ...any)
	Cleanup(func())
	TempDir() string
}

// FreePort returns a loopback port that is free now.
func FreePort(tb TB) int {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("free port: %v", err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// FreeBlock returns a base port whose next 32 ports are free.
func FreeBlock(tb TB) int {
	tb.Helper()
	for base := 30000 + int(time.Now().UnixNano()%20000); ; base += 40 {
		if base > 60000 {
			base = 30000
		}
		ok := true
		for p := base; p < base+32; p++ {
			if !portFree(p) {
				ok = false
				break
			}
		}
		if ok {
			return base
		}
	}
}

// StartCluster starts a private PostgreSQL cluster under a temporary directory,
// loads one tenant's dataset SQL (sqlDir holds 01_roles.sql ...) into database
// appdb and returns the administrator DSN. The cluster is stopped and removed
// when the test ends. It uses only its own directory and port.
func StartCluster(tb TB, sqlDir string) string {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c := cluster{Dir: tb.TempDir() + "/pg", Port: FreePort(tb), User: "lab", Password: randToken(16)}
	tb.Cleanup(func() { _ = c.stop(context.Background()) })
	if err := c.initdb(ctx); err != nil {
		tb.Fatalf("initdb: %v", err)
	}
	if err := c.start(ctx, c.Dir+".log"); err != nil {
		tb.Fatalf("start: %v", err)
	}
	if err := c.ensureLoaded(ctx, "appdb", sqlDir); err != nil {
		tb.Fatalf("load dataset: %v", err)
	}
	return c.dsn("appdb")
}
