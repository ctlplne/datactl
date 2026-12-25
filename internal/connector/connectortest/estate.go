package connectortest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Estate is a provider in memory with people, groups, files and permissions
// that can be changed. It behaves like a real one where that matters: every
// edit gives a permission a new version, anybody can edit at any time, and
// answers can get lost.
type Estate struct {
	mu      sync.Mutex
	kind    string
	next    int
	people  []string
	groups  []string
	files   []string
	members map[[2]string]string // member and group to version
	grants  map[[2]string]string // holder and file to version
	effects []string

	// Hook, when set, runs around every call of the change session and every
	// reading of permissions. Phase is "before" or "after". An error from it is
	// returned to the caller; after an effect that means a lost answer. The
	// effect itself has happened by then.
	Hook func(op, ref, phase string) error
}

// NewEstate returns an empty estate that registers under kind.
func NewEstate(kind string) *Estate {
	return &Estate{kind: kind, members: map[[2]string]string{}, grants: map[[2]string]string{}}
}

// Reset empties the estate and builds it from lines such as "ann in staff",
// "staff on payroll.csv". Groups are what somebody is in. A name that ends in
// @partner is a role of another organisation.
func (e *Estate) Reset(lines ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.people, e.groups, e.files, e.effects, e.Hook = nil, nil, nil, nil, nil
	e.members, e.grants = map[[2]string]string{}, map[[2]string]string{}
	for _, l := range lines {
		if a, b, ok := strings.Cut(l, " in "); ok {
			e.name(&e.groups, b)
			e.members[[2]string{a, b}] = e.version()
		}
	}
	for _, l := range lines {
		holder, _, member := strings.Cut(l, " in ")
		if !member {
			who, file, _ := strings.Cut(l, " on ")
			holder = who
			e.name(&e.files, file)
			e.grants[[2]string{who, file}] = e.version()
		}
		if !slices.Contains(e.groups, holder) {
			e.name(&e.people, holder)
		}
	}
}

func (e *Estate) name(list *[]string, s string) {
	if !slices.Contains(*list, s) {
		*list = append(*list, s)
	}
}

func (e *Estate) version() string {
	e.next++
	return "v" + strconv.Itoa(e.next)
}

// Edit changes a permission the way a colleague would, outside datactl. A line
// that starts with "no " removes it.
func (e *Estate) Edit(line string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	line, gone := strings.CutPrefix(line, "no ")
	m, key, err := e.find(line)
	if err != nil {
		panic(err) // a mistake in the test
	}
	if gone {
		delete(m, key)
	} else {
		if e.name(&e.people, key[0]); slices.Contains(e.groups, key[0]) {
			e.people = slices.DeleteFunc(e.people, func(p string) bool { return p == key[0] })
		}
		m[key] = e.version()
	}
	e.effects = append(e.effects, "colleague: "+map[bool]string{true: "no ", false: ""}[gone]+line)
}

// Lines returns the permissions as Reset takes them, sorted.
func (e *Estate) Lines() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for k := range e.members {
		out = append(out, k[0]+" in "+k[1])
	}
	for k := range e.grants {
		out = append(out, k[0]+" on "+k[1])
	}
	slices.Sort(out)
	return out
}

// Effects returns everything that changed the estate, in order.
func (e *Estate) Effects() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.effects)
}

// SetHook installs or removes the hook.
func (e *Estate) SetHook(h func(op, ref, phase string) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Hook = h
}

func (e *Estate) hook(op, ref, phase string) error {
	e.mu.Lock()
	h := e.Hook
	e.mu.Unlock()
	if h == nil {
		return nil
	}
	return h(op, ref, phase)
}

// Descriptor implements connector.Connector.
func (e *Estate) Descriptor() connector.Descriptor {
	return connector.Descriptor{Kind: e.kind, Title: "Estate", Family: "file",
		Settings:    []connector.Setting{{Key: "label", Title: "Label"}, {Key: "change_user", Title: "Account for changes", Group: "changes"}, {Key: "change_password", Title: "Password", Secret: true, Group: "changes"}},
		Permissions: []connector.Permission{{Operation: "discover", Grant: "read", Why: "lists objects"}},
		Operations:  []connector.Operation{{Name: "discover", Support: "yes"}, {Name: "access", Support: "yes"}},
		Changes:     []connector.ChangeKind{{ID: "remove_membership", Title: "Remove a member from a group", Grant: "group administrator"}}}
}

// Endpoints implements connector.Connector.
func (e *Estate) Endpoints(connector.Config) ([]netx.Rule, error) { return nil, nil }

// Open implements connector.Connector.
func (e *Estate) Open(context.Context, connector.Config) (connector.Session, error) {
	return &reader{e}, e.hook("open", "", "before")
}

type reader struct{ e *Estate }

func (*reader) Check(context.Context) (connector.CheckReport, error) {
	return connector.CheckReport{Reachable: true, Identity: "reader", ReadProof: "listed the estate"}, nil
}

func (*reader) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}

func (*reader) Close() error { return nil }

func (r *reader) Discover(_ context.Context, _ connector.Scope, _ string, emit func(connector.Object) error, checkpoint func(string) error) error {
	r.e.mu.Lock()
	files := slices.Clone(r.e.files)
	r.e.mu.Unlock()
	for _, f := range files {
		if err := emit(connector.Object{Ref: connector.Ref{Namespace: "estate", ID: "file:" + f, Path: f, Revision: "1"}, Kind: "file", Name: f, State: connector.StatePresent}); err != nil {
			return err
		}
	}
	return checkpoint("end")
}

// ReadAccess implements connector.AccessReader.
func (r *reader) ReadAccess(_ context.Context, _ connector.Scope, emit func(connector.AccessFact) error) error {
	if err := r.e.hook("access", "", "before"); err != nil {
		return err
	}
	r.e.mu.Lock()
	var facts []connector.AccessFact
	for _, p := range r.e.people {
		kind, attrs := "user", map[string]string(nil)
		switch {
		case p == "everyone" || p == "anonymous":
			kind = p // stands for people nobody listed
		case strings.HasSuffix(p, "@partner"):
			// A role at another organisation. Who uses it is not known here.
			kind, attrs = "role", map[string]string{"outside": "true", "members": connector.MembersUnknown}
		}
		facts = append(facts, connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{Namespace: "estate", ID: p}, Kind: kind, Name: p, Attributes: attrs}})
	}
	for _, g := range r.e.groups {
		facts = append(facts, connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{Namespace: "estate", ID: g}, Kind: "group", Name: g}})
	}
	for k := range r.e.members {
		facts = append(facts, connector.AccessFact{Membership: &connector.Membership{Member: k[0], Group: k[1], Inherits: true, ChangeRef: k[0] + " in " + k[1]}})
	}
	for k := range r.e.grants {
		facts = append(facts, connector.AccessFact{Grant: &connector.Grant{Resource: "file:" + k[1], Principal: k[0], Actions: []string{"read"}, Native: "read", Effect: "allow", ChangeRef: k[0] + " on " + k[1]}})
	}
	r.e.mu.Unlock()
	for _, f := range facts {
		if err := emit(f); err != nil {
			return err
		}
	}
	return r.e.hook("access", "", "after")
}

// OpenChanger implements connector.ChangeOpener.
func (e *Estate) OpenChanger(_ context.Context, cfg connector.Config) (connector.Changer, error) {
	user := cfg.Settings["change_user"]
	if user == "" {
		return nil, errors.New("estate: no account for changes")
	}
	return &editor{e, user}, e.hook("connect", "", "before")
}

type editor struct {
	e    *Estate
	user string
}

func (c *editor) Close() error { return nil }

func (c *editor) Identity(context.Context) (string, error) { return c.user, nil }

func (e *Estate) find(ref string) (map[[2]string]string, [2]string, error) {
	if a, b, ok := strings.Cut(ref, " in "); ok {
		return e.members, [2]string{a, b}, nil
	}
	if a, b, ok := strings.Cut(ref, " on "); ok {
		return e.grants, [2]string{a, b}, nil
	}
	return nil, [2]string{}, fmt.Errorf("estate: unknown reference %q", ref)
}

func (c *editor) Inspect(_ context.Context, ref string) (connector.Target, error) {
	if err := c.e.hook("inspect", ref, "before"); err != nil {
		return connector.Target{}, err
	}
	c.e.mu.Lock()
	defer c.e.mu.Unlock()
	m, key, err := c.e.find(ref)
	if err != nil {
		return connector.Target{}, err
	}
	v, ok := m[key]
	return connector.Target{Applied: !ok, Version: v, Text: "permission " + ref, Statement: "remove " + ref, Undo: "add " + ref}, nil
}

func (c *editor) Apply(_ context.Context, ref string, expect connector.Target) error {
	return c.do("apply", ref, func(m map[[2]string]string, key [2]string) error {
		if v, ok := m[key]; !ok || v != expect.Version {
			return connector.ErrConflict
		}
		delete(m, key)
		c.e.effects = append(c.e.effects, "datactl: no "+ref)
		return nil
	})
}

func (c *editor) Revert(_ context.Context, ref string, was connector.Target) error {
	return c.do("revert", ref, func(m map[[2]string]string, key [2]string) error {
		if _, ok := m[key]; ok {
			return connector.ErrConflict
		}
		m[key] = was.Version
		c.e.effects = append(c.e.effects, "datactl: "+ref)
		return nil
	})
}

func (c *editor) do(op, ref string, fn func(map[[2]string]string, [2]string) error) error {
	if err := c.e.hook(op, ref, "before"); err != nil {
		return err
	}
	c.e.mu.Lock()
	m, key, err := c.e.find(ref)
	if err == nil {
		err = fn(m, key)
	}
	c.e.mu.Unlock()
	if err != nil {
		return err
	}
	return c.e.hook(op, ref, "after")
}
