package opensearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// target is what a change reference names.
type target struct {
	Op    string   `json:"op"` // "mapping" or "grant"
	Role  string   `json:"role"`
	Field string   `json:"field,omitempty"` // users or backend_roles
	Entry string   `json:"entry,omitempty"`
	Names []string `json:"names,omitempty"` // the index patterns of a role entry
	Priv  string   `json:"priv,omitempty"`
}

func ref(t target) string {
	b, err := json.Marshal(t)
	if err != nil {
		return ""
	}
	return string(b)
}

func mappingRef(role, field, entry string) string {
	return ref(target{Op: "mapping", Role: role, Field: field, Entry: entry})
}

func grantRef(role string, names []string, priv string) string {
	return ref(target{Op: "grant", Role: role, Names: names, Priv: priv})
}

var changeRequests = []allowed{
	rule("GET", `/`),
	rule("GET", `/_plugins/_security/authinfo`),
	rule("GET", `/_security/_authenticate`),
	rule("GET", `/_plugins/_security/api/rolesmapping/`+segment),
	rule("PATCH", `/_plugins/_security/api/rolesmapping/`+segment),
	rule("GET", `/_security/role/`+segment),
	rule("PUT", `/_security/role/`+segment),
}

type changer struct{ s *session }

// OpenChanger implements connector.ChangeOpener. The user for changes is never
// the one that scans.
func (*conn) OpenChanger(ctx context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if set.changeUser == "" || set.changeUser == set.user {
		return nil, errors.New("opensearch: a user for changes other than the one that scans is needed")
	}
	basic := set
	basic.auth = "basic"
	c, err := newClient(ctx, cfg, basic, set.changeUser, "change_password", changeRequests)
	if err != nil {
		return nil, err
	}
	s := &session{set: set, cfg: cfg, c: c}
	if err := s.root(ctx); err != nil {
		c.close()
		return nil, err
	}
	return &changer{s: s}, nil
}

func (c *changer) Close() error { return c.s.Close() }

func (c *changer) Identity(ctx context.Context) (string, error) {
	who, err := c.s.whoAmI(ctx)
	if err != nil {
		return "", err
	}
	if who.name != c.s.set.changeUser {
		return "", fmt.Errorf("%w: the credential for changes does not belong to the user for changes", connector.ErrDenied)
	}
	return who.name, nil
}

func (c *changer) parse(raw string) (target, error) {
	var t target
	bad := fmt.Errorf("%w: not a change reference of this connector", connector.ErrImpossible)
	if json.Unmarshal([]byte(raw), &t) != nil || t.Role == "" || strings.ContainsAny(t.Role, "/?#") {
		return t, bad
	}
	switch {
	case t.Op == "mapping" && !c.s.elastic && (t.Field == "users" || t.Field == "backend_roles") && t.Entry != "":
	case t.Op == "grant" && c.s.elastic && len(t.Names) > 0 && t.Priv != "":
	default:
		return t, bad
	}
	return t, nil
}

// document is the state of what a change is about.
type document struct {
	raw     map[string]any
	version string
	holds   bool // the entry or privilege is there
	alone   bool // it is the last privilege of its entry
}

func strs(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// entries are the index entries of a role with exactly these patterns.
func entries(doc map[string]any, names []string) []map[string]any {
	var out []map[string]any
	list, _ := doc["indices"].([]any)
	for _, x := range list {
		if e, ok := x.(map[string]any); ok && slices.Equal(strs(e["names"]), names) {
			out = append(out, e)
		}
	}
	return out
}

func (c *changer) read(ctx context.Context, t target) (document, error) {
	var d document
	path := securityAPI + "rolesmapping/" + url.PathEscape(t.Role)
	if t.Op == "grant" {
		path = "/_security/role/" + url.PathEscape(t.Role)
	}
	var out map[string]map[string]any
	if err := c.s.c.get(ctx, path, nil, &out); err != nil {
		return d, err
	}
	d.raw = out[t.Role]
	if d.raw == nil {
		return d, connector.ErrNotFound
	}
	b, err := json.Marshal(d.raw)
	if err != nil {
		return d, errors.New("opensearch: the document cannot be encoded")
	}
	d.version = digest(string(b))
	if t.Op == "mapping" {
		d.holds = slices.Contains(strs(d.raw[t.Field]), t.Entry)
		return d, nil
	}
	if m, ok := d.raw["metadata"].(map[string]any); ok && m["_reserved"] == true {
		return d, fmt.Errorf("%w: a built-in role cannot be changed", connector.ErrImpossible)
	}
	found := entries(d.raw, t.Names)
	if len(found) != 1 {
		return d, fmt.Errorf("%w: the role does not have exactly one entry for these indices", connector.ErrImpossible)
	}
	privs := strs(found[0]["privileges"])
	d.holds = slices.Contains(privs, t.Priv)
	d.alone = d.holds && len(privs) == 1
	return d, nil
}

// Inspect reads the live document.
func (c *changer) Inspect(ctx context.Context, raw string) (connector.Target, error) {
	t, err := c.parse(raw)
	if err != nil {
		return connector.Target{}, err
	}
	d, err := c.read(ctx, t)
	if err != nil {
		return connector.Target{}, err
	}
	if d.alone {
		// The entry would have to go with its query and field rules, and those
		// can quote values, so they are not kept for a way back.
		return connector.Target{}, fmt.Errorf("%w: this is the only privilege of its entry; remove the entry at the source", connector.ErrImpossible)
	}
	out := connector.Target{Applied: !d.holds, Version: d.version}
	if t.Op == "mapping" {
		out.Text = fmt.Sprintf("%s in %s of the role mapping %s", t.Entry, t.Field, t.Role)
		out.Statement = fmt.Sprintf("PATCH %srolesmapping/%s: replace /%s without %s", securityAPI, t.Role, t.Field, t.Entry)
		out.Undo = fmt.Sprintf("PATCH %srolesmapping/%s: restore %s in /%s", securityAPI, t.Role, t.Entry, t.Field)
	} else {
		out.Text = fmt.Sprintf("the privilege %s on %s of the role %s", t.Priv, strings.Join(t.Names, ", "), t.Role)
		out.Statement = fmt.Sprintf("PUT /_security/role/%s without the privilege %s", t.Role, t.Priv)
		out.Undo = fmt.Sprintf("PUT /_security/role/%s with the privilege %s", t.Role, t.Priv)
	}
	// Neither product has a condition on a write of a security document, so the
	// person who approves is told what that means.
	out.Text += ". An edit of this document by somebody else made in the same second as the change would be lost"
	return out, nil
}

// write puts the entry or privilege there or takes it away.
func (c *changer) write(ctx context.Context, t target, d document, present bool) error {
	with := func(list []string, v string) []string {
		out := slices.DeleteFunc(slices.Clone(list), func(x string) bool { return x == v })
		if present {
			out = append(out, v)
		}
		return out
	}
	var err error
	if t.Op == "mapping" {
		// OpenSearch can omit an empty array after the last member is
		// removed. JSON Patch add sets an object member whether or not
		// it already exists, while replace requires an existing member.
		op := "replace"
		if present {
			op = "add"
		}
		err = c.s.c.do(ctx, http.MethodPatch, securityAPI+"rolesmapping/"+url.PathEscape(t.Role), nil,
			[]any{map[string]any{"op": op, "path": "/" + t.Field, "value": with(strs(d.raw[t.Field]), t.Entry)}}, nil)
	} else {
		e := entries(d.raw, t.Names)[0]
		e["privileges"] = with(strs(e["privileges"]), t.Priv)
		delete(d.raw, "transient_metadata") // the server writes it
		err = c.s.c.do(ctx, http.MethodPut, "/_security/role/"+url.PathEscape(t.Role), nil, d.raw, nil)
	}
	if err == nil {
		// Look again: the answer of the write alone does not show what is there.
		after, err := c.read(ctx, t)
		if err != nil || after.holds != present {
			return fmt.Errorf("%w: the document does not show the change", connector.ErrUncertain)
		}
		return nil
	}
	var e *apiError
	if errors.As(err, &e) && e.status < 500 {
		return err
	}
	return fmt.Errorf("%w: %w", connector.ErrUncertain, err)
}

// Apply reads the document again and writes only if it is as it was reviewed.
func (c *changer) Apply(ctx context.Context, raw string, expect connector.Target) error {
	t, err := c.parse(raw)
	if err != nil {
		return err
	}
	d, err := c.read(ctx, t)
	if err != nil {
		return err
	}
	if d.version != expect.Version || !d.holds || d.alone {
		return connector.ErrConflict
	}
	return c.write(ctx, t, d, false)
}

// Revert puts back what Apply took when nothing took its place.
func (c *changer) Revert(ctx context.Context, raw string, _ connector.Target) error {
	t, err := c.parse(raw)
	if err != nil {
		return err
	}
	d, err := c.read(ctx, t)
	if err != nil {
		return err
	}
	if d.holds {
		return connector.ErrConflict
	}
	return c.write(ctx, t, d, true)
}
