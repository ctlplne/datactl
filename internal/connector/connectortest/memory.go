// Package connectortest provides an in-memory connector for tests of the scan
// pipeline and the API.
package connectortest

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Memory is a connector over an in-memory store that a test can change.
type Memory struct {
	mu     sync.Mutex
	kind   string
	Files  map[string]string
	Denied map[string]bool
	Tables map[string][][]string // the first column is Name, the second Card
	// Columns names the columns of a table that has others than Name and Card.
	Columns  map[string][]string
	Broken   error
	Password string // the password that the last session was opened with
	// Page makes listings checkpoint after this many objects; 0 checkpoints once
	// at the end.
	Page int
	// Step, when set, runs before every object is listed, opened or read. Tests
	// use it to interrupt a scan at any point.
	Step func()
	// Feed gives the store a feed of changes, as providers of shared drives
	// have. Forget makes it lose everything before now.
	Feed    bool
	history []event
	first   int // the oldest event that the feed still has
	// Grants are the readers of a file. A store with a feed also tells them for
	// single files.
	Grants map[string][]string
	Looked []string // files whose permissions were asked for one by one
}

// Clear empties the store and takes back everything that a test set.
func (m *Memory) Clear() {
	m.Files, m.Denied, m.Tables, m.Grants = map[string]string{}, map[string]bool{}, map[string][][]string{}, map[string][]string{}
	m.Broken, m.Password, m.Page, m.Step = nil, "", 0, nil
	m.Feed, m.history, m.first, m.Looked, m.Columns = false, nil, 0, nil, nil
}

// event is one entry of the feed.
type event struct {
	name    string
	deleted bool
	claimed bool // the feed says deleted although the file is there
}

// Put writes a file and tells the feed.
func (m *Memory) Put(name, body string) {
	m.Files[name] = body
	m.history = append(m.history, event{name: name})
}

// Drop deletes a file and tells the feed.
func (m *Memory) Drop(name string) {
	delete(m.Files, name)
	m.history = append(m.history, event{name: name, deleted: true})
}

// Claim makes the feed call a file deleted that is still there.
func (m *Memory) Claim(name string) {
	m.history = append(m.history, event{name: name, deleted: true, claimed: true})
}

// Touch tells the feed about a file whose readers changed.
func (m *Memory) Touch(name string) { m.history = append(m.history, event{name: name}) }

// Forget makes the feed lose what it has.
func (m *Memory) Forget() { m.first = len(m.history) + 1; m.history = append(m.history, event{}) }

func (m *Memory) step() {
	if m.Step != nil {
		m.Step()
	}
}

// New returns an empty store that registers under kind.
func New(kind string) *Memory { return &Memory{kind: kind} }

// Set changes the store while no session reads it.
func (m *Memory) Set(f func(*Memory)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f(m)
}

// Descriptor implements connector.Connector.
func (m *Memory) Descriptor() connector.Descriptor {
	return connector.Descriptor{Kind: m.kind, Title: "Memory", Family: "file",
		Settings: []connector.Setting{{Key: "label", Title: "Label"}, {Key: "host", Title: "Host"}, {Key: "tls_mode", Title: "TLS mode", Binds: true},
			{Key: "password", Title: "Password", Secret: true}},
		Permissions: []connector.Permission{{Operation: "discover", Grant: "read", Why: "lists objects"}},
		Operations:  []connector.Operation{{Name: "discover", Support: "yes"}, {Name: "sample", Support: "yes"}, {Name: "full_read", Support: "yes"}}}
}

// Endpoints implements connector.Connector.
func (m *Memory) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	if h := cfg.Settings["host"]; h != "" {
		return []netx.Rule{{Host: h, Port: 443, Purpose: "memory"}}, nil
	}
	return nil, nil
}

// Open implements connector.Connector.
func (m *Memory) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	var seen string
	if cfg.Secrets != nil {
		var err error
		if seen, err = cfg.Secrets(ctx, "password"); err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Password = seen
	if m.Feed {
		return &fed{&session{m}}, m.Broken
	}
	return &session{m}, m.Broken
}

// fed is a session of a store with a feed of changes.
type fed struct{ *session }

func (s *session) file(name string) connector.Object {
	state := connector.StatePresent
	if s.m.Denied[name] {
		state = connector.StateDenied
	}
	body := s.m.Files[name]
	return connector.Object{Ref: connector.Ref{Namespace: "store", ID: "f:" + name, Path: name, Revision: fmt.Sprint(len(body), body[:min(8, len(body))])}, Parent: "root", Kind: "file", Name: name, Size: int64(len(body)), State: state}
}

// ReadDelta implements connector.DeltaReader. Entries of the feed name a file;
// what is told about it is how it is now, as with real providers.
func (s *fed) ReadDelta(_ context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	now := strconv.Itoa(len(s.m.history))
	if cursor == "" {
		return "at:" + now, nil
	}
	from, err := strconv.Atoi(strings.TrimPrefix(cursor, "at:"))
	if err != nil || from < s.m.first {
		return "", connector.ErrCursorExpired
	}
	for _, e := range s.m.history[from:] {
		s.m.step()
		if ok, _ := scope.Match(e.name); !ok {
			continue
		}
		c := connector.Change{Kind: "delete", Object: connector.Object{Ref: connector.Ref{ID: "f:" + e.name}}}
		if _, there := s.m.Files[e.name]; there && !e.claimed {
			c = connector.Change{Kind: "upsert", Object: s.file(e.name)}
		} else if !e.deleted {
			continue
		}
		if err := emit(c); err != nil {
			return "", err
		}
	}
	return "at:" + now, nil
}

func (s *fed) grants(name string, emit func(connector.AccessFact) error) error {
	for _, who := range s.m.Grants[name] {
		if err := emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: "p:" + who}, Kind: "user", Name: who}}); err != nil {
			return err
		}
		if err := emit(connector.AccessFact{Grant: &connector.Grant{Principal: "p:" + who, Resource: "f:" + name, Actions: []string{"read"}, Effect: "allow"}}); err != nil {
			return err
		}
	}
	return nil
}

// ReadAccess implements connector.AccessReader.
func (s *fed) ReadAccess(_ context.Context, _ connector.Scope, emit func(connector.AccessFact) error) error {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	for _, name := range slices.Sorted(maps(s.m.Files)) {
		if err := s.grants(name, emit); err != nil {
			return err
		}
	}
	return nil
}

// ReadObjectAccess implements connector.ObjectAccessReader.
func (s *fed) ReadObjectAccess(_ context.Context, refs []connector.Ref, emit func(connector.AccessFact) error) error {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	for _, ref := range refs {
		s.m.Looked = append(s.m.Looked, ref.Path)
		if err := s.grants(ref.Path, emit); err != nil {
			return err
		}
	}
	return nil
}

type session struct{ m *Memory }

func (s *session) Check(context.Context) (connector.CheckReport, error) {
	return connector.CheckReport{Reachable: true, Identity: "reader", ReadProof: "listed the store"}, nil
}
func (s *session) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}
func (s *session) Close() error { return nil }

func (s *session) Discover(_ context.Context, scope connector.Scope, cursor string, deliver func(connector.Object) error, checkpoint func(string) error) error {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	from, _ := strconv.Atoi(cursor)
	at := 0
	emit := func(o connector.Object) error {
		if at++; at <= from {
			return nil // listed before the checkpoint
		}
		s.m.step()
		if err := deliver(o); err != nil {
			return err
		}
		if s.m.Page > 0 && at%s.m.Page == 0 {
			return checkpoint(strconv.Itoa(at))
		}
		return nil
	}
	if err := emit(connector.Object{Ref: connector.Ref{Namespace: "store", ID: "root", Path: ""}, Kind: "folder", Name: "store"}); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps(s.m.Files)) {
		if ok, _ := scope.Match(name); !ok {
			continue
		}
		if err := emit(s.file(name)); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps(s.m.Tables)) {
		rows := s.m.Tables[name]
		columns := []connector.Column{{Name: "Name"}, {Name: "Card"}}
		if names := s.m.Columns[name]; names != nil {
			columns = nil
			for _, n := range names {
				columns = append(columns, connector.Column{Name: n})
			}
		}
		if err := emit(connector.Object{Ref: connector.Ref{Namespace: "store", ID: "t:" + name, Path: name, Revision: fmt.Sprint(len(rows))}, Parent: "root", Kind: "table", Name: name,
			Rows: int64(len(rows)), Columns: columns}); err != nil {
			return err
		}
	}
	return checkpoint(strconv.Itoa(max(at, from)))
}

func maps[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func (s *session) OpenObject(_ context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	s.m.step()
	body, ok := s.m.Files[ref.Path]
	if !ok {
		return nil, connector.ObjectVersion{}, connector.ErrNotFound
	}
	if s.m.Denied[ref.Path] {
		return nil, connector.ObjectVersion{}, connector.ErrDenied
	}
	v := connector.ObjectVersion{Revision: fmt.Sprint(len(body), body[:min(8, len(body))]), Size: int64(len(body))}
	r := io.Reader(strings.NewReader(body))
	if plan.MaxBytes > 0 {
		r = io.LimitReader(r, plan.MaxBytes)
	}
	return io.NopCloser(r), v, nil
}

func (s *session) ReadTable(_ context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	var st connector.ReadStats
	for i, r := range s.m.Tables[ref.Path] {
		s.m.step()
		if plan.MaxRows > 0 && st.Rows >= plan.MaxRows {
			return st, nil
		}
		vals := make([]*string, len(r))
		for j := range r {
			vals[j] = &r[j]
		}
		if err := emit(connector.Row{Number: int64(i + 1), Values: vals}); err != nil {
			return st, err
		}
		st.Rows++
	}
	st.Complete = true
	return st, nil
}
