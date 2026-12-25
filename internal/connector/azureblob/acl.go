package azureblob

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

// dirACL is the access control list of one file or folder.
type dirACL struct {
	owner, group string
	entries      []aclEntry
	raw          string
	perms        string
}

func (t *dirACL) mask() (aclEntry, bool) {
	for _, e := range t.entries {
		if !e.Default && e.Type == "mask" {
			return e, true
		}
	}
	return aclEntry{}, false
}

// effective applies the mask to the entries it limits: named users, the owning
// group and named groups. The owner and other are never masked.
func (t *dirACL) effective(e aclEntry) aclEntry {
	if m, ok := t.mask(); ok && (e.Type == "user" && e.ID != "" || e.Type == "group") {
		e.R, e.W, e.X = e.R && m.R, e.W && m.W, e.X && m.X
	}
	return e
}

func (t *dirACL) find(typ, id string) (aclEntry, bool) {
	for _, e := range t.entries {
		if !e.Default && e.Type == typ && e.ID == id {
			return t.effective(e), true
		}
	}
	return aclEntry{}, false
}

func (t *dirACL) hasGroups() bool {
	for _, e := range t.entries {
		if !e.Default && e.Type == "group" {
			return true
		}
	}
	return false
}

// traverse decides whether the identity has execute on a folder on the way to
// an object: "ok", "missing" or "unknown" where membership of groups would
// decide.
func (t *dirACL) traverse(class, oid string) string {
	ok := func(b bool) string {
		if b {
			return "ok"
		}
		return "missing"
	}
	otherX := func() string {
		o, _ := t.find("other", "")
		return ok(o.X)
	}
	switch class {
	case "owner", "named_user":
		if t.owner == oid {
			e, _ := t.find("user", "")
			return ok(e.X)
		}
		if e, found := t.find("user", oid); found {
			return ok(e.X)
		}
		if t.hasGroups() {
			return "unknown"
		}
		return otherX()
	case "owning_group", "named_group":
		if t.group == oid {
			e, _ := t.find("group", "")
			return ok(e.X)
		}
		if e, found := t.find("group", oid); found {
			return ok(e.X)
		}
		return otherX()
	}
	return otherX()
}

func combine(states []string) string {
	out := "ok"
	for _, s := range states {
		switch s {
		case "missing":
			return "missing"
		case "unknown":
			out = "unknown"
		}
	}
	return out
}

func (s *session) getACL(ctx context.Context, container, name string) (*dirACL, error) {
	p := blobPath(container, name)
	if name == "" {
		p += "/"
	}
	resp, err := s.do(ctx, call{method: http.MethodHead, base: s.set.dfs, path: p, query: url.Values{"action": {"getAccessControl"}, "upn": {"false"}}}) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
	if err != nil {
		return nil, fmt.Errorf("azureblob GetAccessControl: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, readError(resp).wrap("GetAccessControl")
	}
	h := resp.Header
	cloudhttp.Drain(resp)
	entries, err := parseACL(h.Get("x-ms-acl"))
	if err != nil {
		return nil, errors.New("azureblob GetAccessControl: the ACL could not be parsed")
	}
	return &dirACL{owner: strings.ToLower(h.Get("x-ms-owner")), group: strings.ToLower(h.Get("x-ms-group")), entries: entries, raw: h.Get("x-ms-acl"), perms: h.Get("x-ms-permissions")}, nil
}

type dfsPath struct {
	name string
	dir  bool
}

// listPaths pages through the file system listing and calls fn for each path.
func (s *session) listPaths(ctx context.Context, container string, fn func(dfsPath) error) error {
	cont := ""
	for pages := 0; pages < 1_000_000; pages++ {
		q := url.Values{"resource": {"filesystem"}, "recursive": {"true"}, "maxResults": {"5000"}, "upn": {"false"}}
		if cont != "" {
			q.Set("continuation", cont)
		}
		resp, err := s.do(ctx, call{method: http.MethodGet, base: s.set.dfs, path: blobPath(container, ""), query: q}) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
		if err != nil {
			return fmt.Errorf("azureblob ListPaths: %w", err)
		}
		if resp.StatusCode/100 != 2 {
			return readError(resp).wrap("ListPaths")
		}
		next := resp.Header.Get("x-ms-continuation")
		b, err := cloudhttp.ReadLimited(resp, maxJSON)
		if err != nil {
			return fmt.Errorf("azureblob ListPaths: %w", err)
		}
		pg, err := parseDFSPaths(b)
		if err != nil {
			return errors.New("azureblob ListPaths: response could not be parsed")
		}
		for _, p := range pg.Paths {
			if err := fn(dfsPath{name: p.Name, dir: p.IsDirectory == "true"}); err != nil {
				return err
			}
		}
		if next == "" {
			return nil
		}
		if next == cont {
			return errors.New("azureblob ListPaths: service repeated its continuation token")
		}
		cont = next
	}
	return errors.New("azureblob ListPaths: too many pages")
}

// acls emits the ACL grants of one file system of a hierarchical namespace
// account. Each ACL costs one request, bounded by max_acl_reads; whatever is
// left unread is reported as incomplete.
func (a *accessEmitter) acls(ctx context.Context, c containerInfo, scope connector.Scope) error {
	s := a.s
	budget := s.set.maxACL
	root, err := s.getACL(ctx, c.name, "")
	if err != nil {
		a.fail(fmt.Errorf("container %s root ACL: %w", c.name, err))
		return nil
	}
	dirs := map[string]*dirACL{"": root}
	unread, denied := 0, 0
	err = s.listPaths(ctx, c.name, func(p dfsPath) error {
		name := strings.Trim(p.name, "/")
		if ok, _ := scope.Match(c.name + "/" + name); !ok && (!p.dir || !scope.MayContain(c.name+"/"+name)) {
			return nil
		}
		if budget <= 0 {
			unread++
			return nil
		}
		budget--
		t, err := s.getACL(ctx, c.name, name)
		switch {
		case errors.Is(err, connector.ErrDenied):
			denied++
			return nil
		case errors.Is(err, connector.ErrNotFound):
			return nil // removed since the listing
		case err != nil:
			return err
		}
		if p.dir {
			dirs[name] = t
		}
		var chain []*dirACL
		for d := parentOf(name); ; d = parentOf(d) {
			if t, ok := dirs[d]; ok {
				chain = append(chain, t)
			} else {
				chain = append(chain, nil)
			}
			if d == "" {
				break
			}
		}
		return a.aclGrants(c, name, p.dir, t, chain)
	})
	if err != nil {
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, ErrThrottled) {
			a.fail(fmt.Errorf("container %s file and folder ACLs: %w", c.name, err))
			return nil
		}
		return err
	}
	if denied > 0 {
		a.fail(fmt.Errorf("container %s: the ACLs of %d paths could not be read: %w", c.name, denied, connector.ErrDenied))
	}
	if unread > 0 {
		a.fail(fmt.Errorf("%w: the ACLs of %d paths in container %s were not read (max_acl_reads=%d)", connector.ErrIncomplete, unread, c.name, s.set.maxACL))
	}
	return nil
}

func parentOf(name string) string {
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		return name[:i]
	}
	return ""
}

// aclGrants turns one ACL into grants on the object. chain lists the ACLs of
// the folders above it, nearest first and the container root last; a nil entry
// is a folder whose ACL was not read.
func (a *accessEmitter) aclGrants(c containerInfo, name string, dir bool, t *dirACL, chain []*dirACL) error {
	s := a.s
	id := s.objectID(c.name, name, "")
	var defaults []string
	for _, e := range t.entries {
		if e.Default {
			defaults = append(defaults, fmtEntry(e))
		}
	}
	var namedIDs []string
	for _, e := range t.entries {
		if !e.Default && e.ID != "" && (e.Type == "user" || e.Type == "group") {
			namedIDs = append(namedIDs, "azure:principal:"+strings.ToLower(e.ID))
		}
	}
	named := strings.Join(namedIDs, "|")
	for _, e := range t.entries {
		if e.Default || e.Type == "mask" {
			continue
		}
		var class string
		oid := e.ID
		var who principalRef
		switch {
		case e.Type == "user" && e.ID == "":
			class, oid = "owner", t.owner
			who = ownerRef(t.owner)
		case e.Type == "user":
			class = "named_user"
			who = oidRef(e.ID, "")
		case e.Type == "group" && e.ID == "":
			class, oid = "owning_group", t.group
			who = oidRef(t.group, "Group")
		case e.Type == "group":
			class = "named_group"
			who = oidRef(e.ID, "Group")
		case e.Type == "other":
			class = "other"
			who = principalRef{id: "azure:acl-other", kind: "everyone", name: "Any other identity (ACL class other)"}
		default:
			continue
		}
		eff := t.effective(e)
		var actions []string
		switch {
		case dir:
			if eff.R && eff.X {
				actions = append(actions, "list")
			}
			if eff.W && eff.X {
				actions = append(actions, "write", "delete")
			}
		default:
			if eff.R {
				actions = append(actions, "read")
			}
			if eff.W {
				actions = append(actions, "write")
			}
		}
		if class == "owner" {
			actions = append(actions, "admin") // only the owner may change the ACL
		}
		if len(actions) == 0 {
			continue
		}
		var states []string
		for _, anc := range chain {
			if anc == nil {
				states = append(states, "unknown")
				continue
			}
			states = append(states, anc.traverse(class, oid))
		}
		attrs := map[string]string{"source": "acl", "resource_scope": "object", "acl_named": named, "acl_class": class, "acl_owner": t.owner, "acl_group": t.group, "acl_entry": fmtEntry(e),
			"effective": fmtEntry(eff), "traverse": combine(states), "container": c.name, "posix_permissions": t.perms}
		if m, ok := t.mask(); ok {
			attrs["mask"] = fmtEntry(m)
		}
		if len(defaults) > 0 {
			attrs["default_acl"] = strings.Join(defaults, ",")
		}
		slices.Sort(actions)
		if err := a.grant(connector.Grant{Resource: id, Actions: slices.Compact(actions), Native: "ACL " + fmtEntry(e), Effect: "allow", Attributes: attrs,
			ChangeRef: "acl:" + c.name + "/" + name + "#" + fmtEntry(e)}, who); err != nil {
			return err
		}
	}
	return nil
}

func ownerRef(owner string) principalRef {
	if strings.HasPrefix(owner, "$") {
		return principalRef{id: "azure:principal:" + owner, kind: "external", name: owner + " (no owner assigned; reachable with the account key)"}
	}
	return oidRef(owner, "")
}

func fmtEntry(e aclEntry) string {
	b := []byte("---")
	if e.R {
		b[0] = 'r'
	}
	if e.W {
		b[1] = 'w'
	}
	if e.X {
		b[2] = 'x'
	}
	p := ""
	if e.Default {
		p = "default:"
	}
	return p + e.Type + ":" + e.ID + ":" + string(b)
}
