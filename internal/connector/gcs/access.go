package gcs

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

var allActions = []string{"admin", "delete", "list", "read", "write"}

// roleActions maps predefined roles to the normalised actions they give on
// objects. A role that is not listed is unknown, and unknown is never clean:
// it is reported with every action and an open condition.
var roleActions = map[string][]string{
	"roles/storage.admin":                    {"admin", "delete", "list", "read", "write"},
	"roles/storage.objectAdmin":              {"admin", "delete", "list", "read", "write"},
	"roles/storage.objectUser":               {"delete", "list", "read", "write"},
	"roles/storage.objectViewer":             {"list", "read"},
	"roles/storage.objectCreator":            {"write"},
	"roles/storage.legacyBucketOwner":        {"admin", "delete", "list", "write"},
	"roles/storage.legacyBucketWriter":       {"delete", "list", "write"},
	"roles/storage.legacyBucketReader":       {"list"},
	"roles/storage.legacyObjectOwner":        {"admin", "read"},
	"roles/storage.legacyObjectReader":       {"read"},
	"roles/storage.hmacKeyAdmin":             {},
	"roles/storage.insightsCollectorService": {},
	"roles/owner":                            {"admin", "delete", "list", "read", "write"},
	"roles/editor":                           {"delete", "list", "read", "write"},
	"roles/viewer":                           {"list", "read"},
}

type principalRef struct {
	id, kind, name string
	disabled       bool
	attrs          map[string]string
}

// memberRef maps an IAM member string to a principal.
func memberRef(m string) principalRef {
	deleted := false
	if r, ok := strings.CutPrefix(m, "deleted:"); ok {
		m, deleted = r, true
	}
	if i := strings.IndexByte(m, '?'); i >= 0 {
		m = m[:i] // the uid of a deleted principal is not part of the name
	}
	p := principalRef{id: "gcs:" + m, kind: "external", name: m, disabled: deleted, attrs: map[string]string{"member": m}}
	if deleted {
		p.id = "gcs:deleted:" + m
		p.attrs["deleted"] = "true"
	}
	switch kind, rest, _ := strings.Cut(m, ":"); {
	case m == "allUsers":
		p.kind, p.name = "anonymous", "Anyone, including unauthenticated callers"
	case m == "allAuthenticatedUsers":
		p.kind, p.name = "everyone", "Anyone with a Google account or service account"
	case kind == "user":
		p.kind, p.name = "user", rest
	case kind == "serviceAccount":
		p.kind, p.name = "service", rest
	case kind == "group", kind == "domain":
		p.kind, p.name = "group", rest
	case kind == "principalSet":
		p.kind = "group"
	case kind == "projectOwner", kind == "projectEditor", kind == "projectViewer":
		p.kind, p.name = "group", kind+" of project "+rest
	}
	return p
}

type accessEmitter struct {
	s    *session
	emit func(connector.AccessFact) error
	seen map[string]bool
	errs []error
	// listed holds the convenience groups whose members the project policy
	// names; the members of every other group are unknown.
	listed map[string]bool
}

// readers marks who stands behind a principal when the source cannot say: a
// group whose members it does not reveal, and whether people outside the
// organisation can be among them.
func (a *accessEmitter) readers(p principalRef) (string, map[string]string) {
	kind, attrs := p.kind, cloneMap(p.attrs)
	switch {
	case p.id == "gcs:allUsers" || p.id == "gcs:allAuthenticatedUsers":
		attrs["outside"] = "true"
		if p.id == "gcs:allAuthenticatedUsers" {
			attrs["members"] = connector.MembersUnknown
		}
	case kind == "group" && !a.listed[p.id]:
		attrs["members"] = connector.MembersUnknown
		if strings.HasPrefix(p.id, "gcs:principalSet:") {
			attrs["outside"] = "true" // identities that another provider vouches for
		}
	}
	return kind, attrs
}

func (a *accessEmitter) principal(p principalRef) error {
	if a.seen[p.id] {
		return nil
	}
	a.seen[p.id] = true
	kind, attrs := a.readers(p)
	pr := &connector.Principal{Ref: connector.Ref{ID: p.id, Path: p.name}, Kind: kind, Name: p.name, Attributes: attrs}
	if p.disabled {
		off := false
		pr.Enabled = &off
	}
	return a.emit(connector.AccessFact{Principal: pr})
}

func (a *accessEmitter) grant(g connector.Grant, p principalRef) error {
	if err := a.principal(p); err != nil {
		return err
	}
	g.Principal = p.id
	return a.emit(connector.AccessFact{Grant: &g})
}

// fail records what broke off for the whole project, so that nothing of it is
// taken for gone.
func (a *accessEmitter) fail(err error) {
	a.errs = append(a.errs, fmt.Errorf("%w: %w", connector.ErrIncomplete, err))
}

// closed reports one bucket or object whose permissions could not be read. What
// was known about it stays, and the rest of the project is read as usual.
func (a *accessEmitter) closed(object, why string) error {
	return a.emit(connector.AccessFact{Gap: &connector.Gap{Object: object, Reason: why}})
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+4)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ReadAccess reports who can reach the data and why: IAM of buckets and
// managed folders, project IAM, ACLs while uniform bucket-level access is off,
// public access prevention and HMAC keys. IAM conditions are kept as text and
// leave the answer open. What could not be read is returned as an error after
// the facts, never as silence.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	bs, err := s.buckets(ctx, scope)
	if err != nil {
		return err
	}
	a := &accessEmitter{s: s, emit: emit, seen: map[string]bool{}, listed: map[string]bool{}}
	var project *policyJSON
	if s.set.projectIAM {
		p, err := s.projectPolicy(ctx)
		if err != nil {
			a.fail(fmt.Errorf("project IAM policy: %w", err))
		} else {
			project = p
			if err := a.projectGroups(p); err != nil {
				return err
			}
		}
	}
	for _, b := range bs {
		if !b.known {
			if b.err != nil && !errors.Is(b.err, connector.ErrNotFound) {
				if err := a.closed(bucketID(b.name), "the bucket could not be read"); err != nil {
					return err
				}
			}
			continue
		}
		if err := a.bucket(ctx, b, project, scope); err != nil {
			return err
		}
	}
	if s.set.hmac {
		if err := a.hmacKeys(ctx); err != nil {
			return err
		}
	}
	return errors.Join(a.errs...)
}

func (s *session) projectPolicy(ctx context.Context) (*policyJSON, error) {
	body, _ := json.Marshal(map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}})
	var p policyJSON
	err := s.getJSON(ctx, "GetProjectIamPolicy", call{method: http.MethodPost, base: s.set.crm, path: "/v1/projects/" + url.PathEscape(s.set.project) + ":getIamPolicy", body: body, aud: audCRM}, &p)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// projectGroups connects the legacy convenience groups to the members that the
// project policy puts in them.
func (a *accessEmitter) projectGroups(p *policyJSON) error {
	groups := map[string]string{"roles/owner": "projectOwner", "roles/editor": "projectEditor", "roles/viewer": "projectViewer"}
	for _, b := range p.Bindings {
		kind, ok := groups[b.Role]
		if !ok || b.Condition != nil {
			continue
		}
		g := memberRef(kind + ":" + a.s.set.project)
		a.listed[g.id] = true
		if err := a.principal(g); err != nil {
			return err
		}
		for _, m := range b.Members {
			mp := memberRef(m)
			if err := a.principal(mp); err != nil {
				return err
			}
			if err := a.emit(connector.AccessFact{Membership: &connector.Membership{Member: mp.id, Group: g.id, Inherits: true,
				Attributes: map[string]string{"source": "project_iam", "role": b.Role}}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// bindings turns a policy into grants. target describes where they apply.
type target struct {
	resource string
	source   string
	scope    string // all (the bucket and everything in it), objects (a key pattern) or object
	pattern  string
	ref      string
	bucket   string
	pap      string
	extra    map[string]string
}

func (a *accessEmitter) bindings(p *policyJSON, t target) error {
	for _, b := range p.Bindings {
		acts, known := roleActions[b.Role]
		cond := ""
		if !known {
			acts = allActions
			cond = "unknown: role " + b.Role + " is not mapped to actions (custom or unlisted role)"
		}
		if len(acts) == 0 {
			continue
		}
		if b.Condition != nil {
			cond = joinCond(cond, "unknown: IAM condition not evaluated: "+clip(strings.TrimSpace(b.Condition.Title+": "+b.Condition.Expression), 300))
		}
		for _, m := range b.Members {
			who := memberRef(m)
			c := cond
			if who.kind == "anonymous" || who.kind == "everyone" {
				switch t.pap {
				case "enforced":
					continue // public access prevention switches these bindings off
				case "inherited":
					c = joinCond(c, "unknown: organisation policy storage.publicAccessPrevention was not read")
				}
			}
			attrs := map[string]string{"source": t.source, "resource_scope": t.scope, "role": b.Role, "member": m, "bucket": t.bucket}
			if t.scope == "objects" {
				attrs["key_pattern"] = t.pattern
			}
			for k, v := range t.extra {
				attrs[k] = v
			}
			handle := t.ref + "|" + b.Role + "|" + m
			if b.Condition != nil {
				handle += "|" + b.Condition.Title
			}
			if err := a.grant(connector.Grant{Resource: t.resource, Actions: slices.Clone(acts), Native: "role " + b.Role, Effect: "allow", Condition: c, Attributes: attrs, ChangeRef: handle}, who); err != nil {
				return err
			}
		}
	}
	return nil
}

func joinCond(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

func (a *accessEmitter) iamPolicy(ctx context.Context, op, path string) (*policyJSON, error) {
	var p policyJSON
	if err := a.s.getJSON(ctx, op, call{method: http.MethodGet, base: a.s.set.api, path: path, query: url.Values{"optionsRequestedPolicyVersion": {"3"}}}, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (a *accessEmitter) bucket(ctx context.Context, b bucketInfo, project *policyJSON, scope connector.Scope) error {
	s := a.s
	prot := protection(b.j)
	pap := b.j.IAMConfiguration
	papMode := ""
	if pap != nil {
		papMode = pap.PAP
	}
	ubla := b.j.IAMConfiguration != nil && b.j.IAMConfiguration.UBLA != nil && b.j.IAMConfiguration.UBLA.Enabled
	base := target{resource: bucketID(b.name), scope: "all", bucket: b.name, pap: papMode, extra: map[string]string{
		"uniform_bucket_level_access": prot["uniform_bucket_level_access"], "public_access_prevention": prot["public_access_prevention"]}}
	// Bucket IAM.
	if p, err := a.iamPolicy(ctx, "GetBucketIamPolicy", bucketPath(b.name, "iam")); err != nil {
		if err := a.closed(bucketID(b.name), "the IAM policy of the bucket could not be read"); err != nil {
			return err
		}
	} else {
		t := base
		t.source, t.ref = "bucket_iam", "bucketiam:"+b.name
		if err := a.bindings(p, t); err != nil {
			return err
		}
	}
	// Project IAM reaches every bucket of the project.
	if project != nil {
		t := base
		t.source, t.ref = "project_iam", "projectiam:"+s.set.project
		if err := a.bindings(project, t); err != nil {
			return err
		}
	}
	// Managed folders.
	if b.j.HNS == nil || !b.j.HNS.Enabled {
		if err := a.managedFolderIAM(ctx, b, base, scope); err != nil {
			return err
		}
	}
	// ACLs only count while uniform bucket-level access is off.
	if ubla {
		return nil
	}
	if b.j.IAMConfiguration == nil || b.j.IAMConfiguration.UBLA == nil {
		if err := a.closed(bucketID(b.name), "whether ACLs apply is unknown because uniform bucket-level access was not reported"); err != nil {
			return err
		}
	}
	return a.acls(ctx, b, base, scope)
}

func (a *accessEmitter) managedFolderIAM(ctx context.Context, b bucketInfo, base target, scope connector.Scope) error {
	names, err := a.s.managedFolders(ctx, b.name)
	if err != nil && !errors.Is(err, connector.ErrIncomplete) {
		if errors.Is(err, connector.ErrDenied) {
			return a.closed(base.resource, "the managed folders of the bucket could not be listed")
		}
		return nil // not supported on this bucket is not a gap
	}
	if err != nil {
		if err := a.closed(base.resource, "the bucket has more managed folders than are read"); err != nil {
			return err
		}
	}
	for _, n := range names {
		if ok, _ := scope.Match(b.name + "/" + n); !ok && !scope.MayContain(b.name+"/"+n) {
			continue
		}
		if strings.ContainsAny(n, "*?") {
			if err := a.closed(base.resource, "a managed folder name contains a pattern character and is not matched"); err != nil {
				return err
			}
			continue
		}
		p, err := a.iamPolicy(ctx, "GetManagedFolderIamPolicy", bucketPath(b.name, "managedFolders", url.PathEscape(n), "iam"))
		if err != nil {
			if err := a.closed(base.resource, "the IAM policy of a managed folder could not be read"); err != nil {
				return err
			}
			continue
		}
		t := base
		t.source, t.scope, t.pattern, t.ref = "managed_folder_iam", "objects", n+"*", "managedfolder:"+b.name+"/"+n
		t.extra = cloneMap(base.extra)
		t.extra["managed_folder"] = n
		if err := a.bindings(p, t); err != nil {
			return err
		}
	}
	return nil
}

// aclPrincipal maps an ACL entity to a principal.
func aclPrincipal(e aclJSON) principalRef {
	kind, name := entityKind(e.Entity)
	id := "gcs:" + e.Entity
	switch {
	case e.Entity == "allUsers":
		id = "gcs:allUsers"
		name = "Anyone, including unauthenticated callers"
	case e.Entity == "allAuthenticatedUsers":
		id = "gcs:allAuthenticatedUsers"
		name = "Anyone with a Google account or service account"
	case strings.HasPrefix(e.Entity, "user-"):
		id = "gcs:user:" + name
		if strings.HasSuffix(name, ".gserviceaccount.com") {
			id, kind = "gcs:serviceAccount:"+name, "service"
		}
	case strings.HasPrefix(e.Entity, "group-"):
		id = "gcs:group:" + name
	case strings.HasPrefix(e.Entity, "domain-"):
		id = "gcs:domain:" + strings.TrimPrefix(e.Entity, "domain-")
	}
	return principalRef{id: id, kind: kind, name: name, attrs: map[string]string{"acl_entity": e.Entity}}
}

var bucketACLActions = map[string][]string{
	"READER": {"list"},
	"WRITER": {"delete", "list", "write"},
	"OWNER":  {"admin", "delete", "list", "write"},
}

var objectACLActions = map[string][]string{
	"READER": {"read"},
	"OWNER":  {"admin", "read"},
}

func (a *accessEmitter) aclGrant(resource string, e aclJSON, actions map[string][]string, base target, source, scope, pattern, native, cond string) error {
	acts, ok := actions[e.Role]
	if !ok {
		return a.closed(resource, "an access control list names a role that is not understood")
	}
	who := aclPrincipal(e)
	c := cond
	if who.kind == "anonymous" || who.kind == "everyone" {
		switch base.pap {
		case "enforced":
			return nil
		case "inherited":
			c = joinCond(c, "unknown: organisation policy storage.publicAccessPrevention was not read")
		}
	}
	attrs := map[string]string{"source": source, "resource_scope": scope, "acl_role": e.Role, "acl_entity": e.Entity, "bucket": base.bucket}
	if pattern != "" {
		attrs["key_pattern"] = pattern
	}
	return a.grant(connector.Grant{Resource: resource, Actions: slices.Clone(acts), Native: native + " " + e.Role + " for " + e.Entity, Effect: "allow", Condition: c, Attributes: attrs,
		ChangeRef: source + ":" + base.bucket + "|" + e.Entity + "|" + e.Role}, who)
}

// acls reads bucket ACLs, the default object ACL and the object ACLs of a
// bucket whose uniform bucket-level access is off. Object ACLs come with the
// listing at no request of their own.
func (a *accessEmitter) acls(ctx context.Context, b bucketInfo, base target, scope connector.Scope) error {
	s := a.s
	var full bucketJSON
	if err := s.getJSON(ctx, "GetBucketACL", call{method: http.MethodGet, base: s.set.api, path: bucketPath(b.name), query: url.Values{"projection": {"full"}}}, &full); err != nil {
		return a.closed(bucketID(b.name), "the access control lists of the bucket could not be read")
	}
	for _, e := range full.ACL {
		if err := a.aclGrant(bucketID(b.name), e, bucketACLActions, base, "bucket_acl", "all", "", "bucket ACL", ""); err != nil {
			return err
		}
	}
	for _, e := range full.DefaultACL {
		if err := a.aclGrant(bucketID(b.name), e, objectACLActions, base, "default_object_acl", "objects", "*", "default object ACL",
			"applies only to objects created from now on; existing objects keep their own ACL"); err != nil {
			return err
		}
	}
	// Object ACLs.
	read, tok := 0, ""
	prefix := literalPrefix(b.name, scope)
	for {
		q := url.Values{"projection": {"full"}, "maxResults": {fmt.Sprint(s.set.pageSize)}, "fields": {"items(name,acl),nextPageToken"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		if prefix != "" {
			q.Set("prefix", prefix)
		}
		var l objectList
		if err := s.getJSON(ctx, "ListObjectACLs", call{method: http.MethodGet, base: s.set.api, path: bucketPath(b.name, "o"), query: q}, &l); err != nil {
			return a.closed(bucketID(b.name), "the access control lists of the objects could not be read")
		}
		for _, o := range l.Items {
			if ok, _ := scope.Match(b.name + "/" + o.Name); !ok {
				continue
			}
			if read >= s.set.maxACL {
				if err := a.closed(objectID(b.name, o.Name, ""), "max_acl_objects was reached before the object was read"); err != nil {
					return err
				}
				continue
			}
			read++
			for _, e := range o.ACL {
				if err := a.aclGrant(objectID(b.name, o.Name, ""), e, objectACLActions, base, "object_acl", "object", "", "object ACL", ""); err != nil {
					return err
				}
			}
		}
		if l.NextPageToken == "" || l.NextPageToken == tok {
			return nil
		}
		tok = l.NextPageToken
	}
}

// hmacKeys reports HMAC keys as identities that act as their service account.
func (a *accessEmitter) hmacKeys(ctx context.Context) error {
	s := a.s
	tok := ""
	for pages := 0; pages < 1000; pages++ {
		q := url.Values{"maxResults": {"250"}}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		var l struct {
			Items []struct {
				AccessID string `json:"accessId"`
				Email    string `json:"serviceAccountEmail"`
				State    string `json:"state"`
			} `json:"items"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := s.getJSON(ctx, "ListHmacKeys", call{method: http.MethodGet, base: s.set.api, path: "/storage/v1/projects/" + url.PathEscape(s.set.project) + "/hmacKeys", query: q}, &l); err != nil {
			a.fail(fmt.Errorf("HMAC keys: %w", err))
			return nil
		}
		for _, k := range l.Items {
			if k.AccessID == "" || strings.ContainsAny(k.AccessID, " /") {
				continue
			}
			hp := principalRef{id: "gcs:hmac:" + k.AccessID, kind: "service", name: "HMAC key " + k.AccessID, disabled: k.State != "ACTIVE",
				attrs: map[string]string{"service_account": k.Email, "state": k.State, "credential": "hmac"}}
			sa := memberRef("serviceAccount:" + k.Email)
			if err := a.principal(hp); err != nil {
				return err
			}
			if err := a.principal(sa); err != nil {
				return err
			}
			if err := a.emit(connector.AccessFact{Membership: &connector.Membership{Member: hp.id, Group: sa.id, Inherits: true,
				Attributes: map[string]string{"source": "hmac_key", "state": k.State}}}); err != nil {
				return err
			}
		}
		if l.NextPageToken == "" || l.NextPageToken == tok {
			return nil
		}
		tok = l.NextPageToken
	}
	return nil
}
