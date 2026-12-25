package evalpg

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
)

// standIn answers on the socket of a data directory like a PostgreSQL that is
// busy: it turns connections away for a while, and creating a database takes
// its time.
type standIn struct {
	ready  time.Time     // connections before this are told to wait
	create time.Duration // how long CREATE DATABASE takes

	mu      sync.Mutex
	turned  int
	created int
}

func (s *standIn) serve(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "dctlpg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, ".s.PGSQL.5432"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.session(c)
		}
	}()
	return dsn(dir, "postgres", "datactl_owner", "x") + "&default_query_exec_mode=simple_protocol"
}

func (s *standIn) session(c net.Conn) {
	defer func() { _ = c.Close() }()
	b := pgproto3.NewBackend(c, c)
	if _, err := b.ReceiveStartupMessage(); err != nil {
		return
	}
	if time.Now().Before(s.ready) {
		s.mu.Lock()
		s.turned++
		s.mu.Unlock()
		b.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "57P03", Message: "the database system is starting up"})
		_ = b.Flush()
		return
	}
	b.Send(&pgproto3.AuthenticationOk{})
	b.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
	b.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
	b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	_ = b.Flush()
	for {
		m, err := b.Receive()
		if err != nil {
			return
		}
		q, ok := m.(*pgproto3.Query)
		if !ok {
			return
		}
		tag := "SELECT 1"
		if strings.HasPrefix(q.String, "CREATE DATABASE") {
			time.Sleep(s.create)
			s.mu.Lock()
			s.created++
			s.mu.Unlock()
			tag = "CREATE DATABASE"
		} else {
			b.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("exists"), DataTypeOID: 16, DataTypeSize: 1}}})
			b.Send(&pgproto3.DataRow{Values: [][]byte{[]byte("f")}})
		}
		b.Send(&pgproto3.CommandComplete{CommandTag: []byte(tag)})
		b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if b.Flush() != nil {
			return
		}
	}
}

func hurry(t *testing.T, silence, attempt time.Duration) {
	t.Helper()
	s, a := patience, tryFor
	patience, tryFor = silence, attempt
	t.Cleanup(func() { patience, tryFor = s, a })
}

// TestRecoveryIsNotInterrupted: after a crash PostgreSQL first repeats what was
// not yet in its files. Stopping it then, because it takes long, would make the
// next start begin again, and the installation would never come back.
func TestRecoveryIsNotInterrupted(t *testing.T) {
	hurry(t, 300*time.Millisecond, time.Second)
	s := &standIn{ready: time.Now().Add(1500 * time.Millisecond)}
	in := &Instance{done: make(chan struct{}), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := in.prepare(context.Background(), s.serve(t)); err != nil {
		t.Fatalf("a server that recovers was given up: %v", err)
	}
	if s.turned < 3 || s.created != 1 {
		t.Fatalf("turned away %d times, created %d databases: this test proves nothing", s.turned, s.created)
	}
}

// TestASlowDiskFinishesTheFirstStart: creating the database copies a few
// megabytes, which takes longer than a connection attempt on a slow disk.
func TestASlowDiskFinishesTheFirstStart(t *testing.T) {
	hurry(t, 400*time.Millisecond, 200*time.Millisecond)
	s := &standIn{create: 1200 * time.Millisecond}
	in := &Instance{done: make(chan struct{}), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := in.prepare(context.Background(), s.serve(t)); err != nil {
		t.Fatalf("the first start gave up while the database was being created: %v", err)
	}
	if s.created != 1 {
		t.Fatalf("the database was created %d times", s.created)
	}
}

func TestASilentServerIsGivenUp(t *testing.T) {
	hurry(t, 300*time.Millisecond, 100*time.Millisecond)
	in := &Instance{done: make(chan struct{}), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	start := time.Now()
	err := in.prepare(context.Background(), dsn("/tmp/dctlpg-nobody-is-here", "postgres", "datactl_owner", "x"))
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("got %v", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("it took %s to give up", took)
	}
}

// TestAFailedStartSaysWhy: the reason must be in the message, because the log
// of a throwaway database is gone when somebody wants to read it.
func TestAFailedStartSaysWhy(t *testing.T) {
	bin := t.TempDir()
	write := func(name, script string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil { //nolint:gosec // a program that this test runs
			t.Fatal(err)
		}
	}
	write("initdb", "mkdir -p \"$2\" && echo 16 > \"$2/PG_VERSION\"\n")
	write("postgres", `echo '2026-12-25 14:37:09 UTC [1] LOG:  starting PostgreSQL' >&2
echo '2026-12-25 14:37:09 UTC [1] FATAL:  could not create shared memory segment: No space left on device' >&2
exit 1
`)
	for _, scratch := range []bool{false, true} {
		dir := t.TempDir()
		_, err := Start(context.Background(), Options{Dir: dir, Bin: bin, Scratch: scratch, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err == nil || !strings.Contains(err.Error(), "could not create shared memory segment: No space left on device") {
			t.Fatalf("scratch %v: the message hides the reason: %v", scratch, err)
		}
		if strings.Contains(err.Error(), dir) == scratch {
			t.Errorf("scratch %v: the message must name the log only when it stays: %v", scratch, err)
		}
	}
}

// TestTheDatabaseLogHoldsNoValues: PostgreSQL quotes the values of a duplicate
// key and the statement that failed. Neither belongs in a log.
func TestTheDatabaseLogHoldsNoValues(t *testing.T) {
	dir := t.TempDir()
	in, err := Start(context.Background(), options(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Stop)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, in.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()
	for _, q := range []string{"CREATE TEMP TABLE people (email text UNIQUE)", "INSERT INTO people VALUES ('mara.lindqvist@example.com')"} {
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Exec(ctx, "INSERT INTO people VALUES ('mara.lindqvist@example.com')"); err == nil {
		t.Fatal("the second row was accepted")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, err := os.ReadFile(filepath.Join(dir, "postgres.log"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "mara.lindqvist") {
			t.Fatalf("the log quotes a value:\n%s", b)
		}
		if strings.Contains(string(b), "duplicate key") {
			return // the error itself is still there for the operator
		}
		if time.Now().After(deadline) {
			t.Fatalf("the error never reached the log:\n%s", b)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
