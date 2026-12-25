package scan_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/netx"
)

// directory is a source that holds identities and no data objects, as an LDAP
// directory does: it has principals and memberships and lists nothing.
type directory struct {
	mu     sync.Mutex
	people []string
	err    error // returned by ReadAccess after the facts, for example ErrIncomplete
}

func (d *directory) set(f func(*directory)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(d)
}

func (d *directory) Descriptor() connector.Descriptor {
	return connector.Descriptor{Kind: "directory-test", Title: "Directory", Family: "identity",
		Operations: []connector.Operation{{Name: "permissions", Support: "yes"}}}
}
func (d *directory) Endpoints(connector.Config) ([]netx.Rule, error) { return nil, nil }
func (d *directory) Open(context.Context, connector.Config) (connector.Session, error) {
	return &dirSession{d}, nil
}

type dirSession struct{ d *directory }

func (s *dirSession) Check(context.Context) (connector.CheckReport, error) {
	return connector.CheckReport{Reachable: true}, nil
}
func (s *dirSession) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}
func (s *dirSession) Close() error { return nil }
func (s *dirSession) Discover(_ context.Context, _ connector.Scope, _ string, _ func(connector.Object) error, checkpoint func(string) error) error {
	return checkpoint("")
}

func (s *dirSession) ReadAccess(_ context.Context, _ connector.Scope, emit func(connector.AccessFact) error) error {
	s.d.mu.Lock()
	defer s.d.mu.Unlock()
	if err := emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: "guid:staff"}, Kind: "group", Name: "Staff"}}); err != nil {
		return err
	}
	for _, p := range s.d.people {
		if err := emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: "guid:" + p}, Kind: "user", Name: p}}); err != nil {
			return err
		}
	}
	for _, p := range s.d.people {
		if err := emit(connector.AccessFact{Membership: &connector.Membership{Member: "guid:" + p, Group: "guid:staff", Inherits: true}}); err != nil {
			return err
		}
	}
	return s.d.err
}

var dir = &directory{}

func init() {
	connector.Register(dirConnector{dir})
}

// dirConnector gives the shared directory its own kind.
type dirConnector struct{ *directory }

func (c dirConnector) Descriptor() connector.Descriptor { return c.directory.Descriptor() }

func newDirFixture(t *testing.T) *fixture {
	f := newFixture(t, "full")
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE sources SET kind = 'directory-test'")
		return err
	})
	return f
}

func counts(t *testing.T, f *fixture) (principals, memberships, live int) {
	t.Helper()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM principals WHERE ended_at IS NULL), (SELECT count(*) FROM memberships WHERE ended_at IS NULL), (SELECT count(*) FROM objects)`).Scan(&principals, &memberships, &live)
	})
	return
}

// TestSourceWithoutDataObjectsRuns covers a directory: a full scan lists
// nothing, reads principals and memberships, and succeeds.
func TestSourceWithoutDataObjectsRuns(t *testing.T) {
	dir.set(func(d *directory) { d.people, d.err = []string{"alice", "bob"}, nil })
	f := newDirFixture(t)
	for _, kind := range []string{"full", "access"} {
		status, c := f.run(t, kind)
		if status != "succeeded" || !c.AccessSupported || c.Principals != 3 || c.Memberships != 2 || c.Listed != 0 {
			t.Fatalf("%s scan: status %s counts %+v", kind, status, c)
		}
	}
	if p, m, o := counts(t, f); p != 3 || m != 2 || o != 0 {
		t.Fatalf("stored %d principals, %d memberships, %d objects", p, m, o)
	}
	// A person who left the directory ends with the next complete read.
	dir.set(func(d *directory) { d.people = []string{"alice"} })
	if status, _ := f.run(t, "access"); status != "succeeded" {
		t.Fatalf("status %s", status)
	}
	if p, m, _ := counts(t, f); p != 2 || m != 1 {
		t.Fatalf("after bob left: %d principals, %d memberships", p, m)
	}
}

// TestIncompleteAccessReadKeepsOpenFacts: a connector that says its read was
// incomplete gets a partial scan, its facts are stored, and nothing it did
// not report again is ended.
func TestIncompleteAccessReadKeepsOpenFacts(t *testing.T) {
	dir.set(func(d *directory) { d.people, d.err = []string{"alice", "bob"}, nil })
	f := newDirFixture(t)
	if status, _ := f.run(t, "access"); status != "succeeded" {
		t.Fatalf("status %s", status)
	}
	// The next read stops early: bob is not reported, and says why.
	dir.set(func(d *directory) {
		d.people = []string{"alice"}
		d.err = fmt.Errorf("group Staff: member list interrupted: %w", connector.ErrIncomplete)
	})
	status, c := f.run(t, "access")
	if status != "partial" || c.AccessIncomplete == "" || c.Principals != 2 {
		t.Fatalf("status %s counts %+v", status, c)
	}
	if p, m, _ := counts(t, f); p != 3 || m != 2 {
		t.Fatalf("an incomplete read ended facts: %d principals, %d memberships", p, m)
	}
	// A complete read afterwards ends bob.
	dir.set(func(d *directory) { d.err = nil })
	if status, _ := f.run(t, "access"); status != "succeeded" {
		t.Fatalf("status %s", status)
	}
	if p, m, _ := counts(t, f); p != 2 || m != 1 {
		t.Fatalf("after a complete read: %d principals, %d memberships", p, m)
	}
	// Other errors still fail the scan and end nothing.
	dir.set(func(d *directory) { d.people, d.err = []string{"alice"}, errors.New("boom") })
	if status, _ := f.run(t, "access"); status != "failed" {
		t.Fatalf("status %s", status)
	}
	dir.set(func(d *directory) { d.err = nil })
}
