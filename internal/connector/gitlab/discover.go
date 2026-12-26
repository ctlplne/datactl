package gitlab

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/codehost"
)

type share struct {
	Group   int64  `json:"group_id"`
	Level   int    `json:"group_access_level"`
	Expires string `json:"expires_at"`
}

type group struct {
	ID     int64    `json:"id"`
	Path   string   `json:"full_path"`
	Parent int64    `json:"parent_id"`
	Shares *[]share `json:"shared_with_groups"`
	IPs    string   `json:"ip_restriction_ranges"`
}

type project struct {
	ID         int64    `json:"id"`
	Path       string   `json:"path_with_namespace"`
	Visibility string   `json:"visibility"`
	Archived   bool     `json:"archived"`
	Branch     string   `json:"default_branch"`
	Activity   string   `json:"last_activity_at"`
	Shares     *[]share `json:"shared_with_groups"`
	Namespace  struct {
		ID   int64  `json:"id"`
		Kind string `json:"kind"`
	} `json:"namespace"`
	Repository string `json:"repository_access_level"`
	Issues     string `json:"issues_access_level"`
	Merges     string `json:"merge_requests_access_level"`
	Wiki       string `json:"wiki_access_level"`
	Snippets   string `json:"snippets_access_level"`
	Builds     string `json:"builds_access_level"`
	Packages   string `json:"package_registry_access_level"`
}

// Features of a project, each with its own readers.
const (
	code         = "code"
	issues       = "issues"
	merges       = "merge requests"
	wiki         = "wiki"
	snippets     = "snippets"
	packages     = "packages"
	artifacts    = "job artifacts"
	uploads      = "uploads"
	confidential = "confidential"
)

var features = []string{code, issues, merges, wiki, snippets, packages, artifacts, uploads, confidential}

// level says who the project lets use a feature.
func (p *project) level(feature string) string {
	switch feature {
	case code:
		return p.Repository
	case issues:
		return p.Issues
	case merges:
		return p.Merges
	case wiki:
		return p.Wiki
	case snippets:
		return p.Snippets
	case packages:
		return p.Packages
	case artifacts:
		return p.Builds
	case uploads:
		return "enabled"
	}
	// Confidential issues and internal notes go by role alone.
	return "private"
}

// whole checks that nothing that decides who reads is missing.
func (p *project) whole() error {
	if p.ID == 0 || p.Path == "" || p.Visibility != "private" && p.Visibility != "internal" && p.Visibility != "public" || p.Shares == nil || p.Namespace.ID == 0 {
		return fmt.Errorf("%w (project)", errShape)
	}
	for _, f := range features {
		switch p.level(f) {
		case "disabled", "private", "enabled", "public":
		default:
			return fmt.Errorf("%w (%s access level)", errShape, f)
		}
	}
	return nil
}

// tree is the groups and projects that the token sees under the configured
// group.
type tree struct {
	root     group
	groups   map[int64]group
	projects []project
}

func groupPath(path string) string { return "/groups/" + url.PathEscape(path) }

// read lists the group, its subgroups and projects.
func (s *session) read(ctx context.Context, scope connector.Scope) (*tree, error) {
	t := &tree{groups: map[int64]group{}}
	if err := s.get(ctx, groupPath(s.set.group), &t.root); err != nil {
		return nil, err
	}
	if t.root.ID == 0 || t.root.Path == "" || t.root.Shares == nil {
		return nil, fmt.Errorf("%w (group)", errShape)
	}
	t.groups[t.root.ID] = t.root
	var ids []int64
	err := list(ctx, s, "/groups/"+pid(t.root.ID)+"/descendant_groups", nil, func(g group) error {
		if g.ID == 0 {
			return fmt.Errorf("%w (group id)", errShape)
		}
		ids = append(ids, g.ID)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		var g group
		if err := s.get(ctx, "/groups/"+pid(id), &g); err != nil {
			return nil, err
		}
		if g.ID != id || g.Path == "" || g.Parent == 0 || g.Shares == nil {
			return nil, fmt.Errorf("%w (subgroup)", errShape)
		}
		t.groups[id] = g
	}
	var pids []int64
	err = list(ctx, s, "/groups/"+pid(t.root.ID)+"/projects", url.Values{"include_subgroups": {"true"}, "with_shared": {"false"}}, func(p struct {
		ID int64 `json:"id"`
	}) error {
		if p.ID == 0 {
			return fmt.Errorf("%w (project id)", errShape)
		}
		pids = append(pids, p.ID)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(pids)
	for _, id := range pids {
		var p project
		if err := s.get(ctx, "/projects/"+pid(id), &p); err != nil {
			return nil, err
		}
		if err := p.whole(); err != nil {
			return nil, err
		}
		if _, known := t.groups[p.Namespace.ID]; !known {
			return nil, fmt.Errorf("%w (the group of a project)", errShape)
		}
		if scope.MayContain(path(p.Path)) {
			t.projects = append(t.projects, p)
		}
	}
	return t, nil
}

// above lists a group and the groups around it, up to the configured one.
func (t *tree) above(id int64) []group {
	var out []group
	for range 50 {
		g, ok := t.groups[id]
		if !ok {
			break
		}
		out = append(out, g)
		if id == t.root.ID {
			break
		}
		id = g.Parent
	}
	return out
}

func path(full string) string { return "gitlab/" + full }

func (s *session) id(parts ...string) string {
	out := "gitlab://" + s.set.host
	for _, p := range parts {
		out += "/" + url.PathEscape(p)
	}
	return out
}

func (s *session) parseID(v string) ([]string, bool) {
	rest, ok := strings.CutPrefix(v, "gitlab://"+s.set.host+"/")
	if !ok || len(v) > 4096 {
		return nil, false
	}
	parts := strings.Split(rest, "/")
	for i, p := range parts {
		x, err := url.PathUnescape(p)
		if err != nil || x == "" || x == "." || x == ".." {
			return nil, false
		}
		parts[i] = x
	}
	return parts, true
}

func label(name string) string {
	if name = strings.TrimSpace(strings.ReplaceAll(name, "/", "_")); name == "" || name == "." || name == ".." {
		return "_"
	}
	return name
}

func last(full string) string { return full[strings.LastIndexByte(full, '/')+1:] }

func (s *session) groupObject(t *tree, g group) connector.Object {
	o := connector.Object{Ref: connector.Ref{Account: s.set.group, ID: s.id("group", pid(g.ID)), Path: path(g.Path)}, Kind: "group", Name: label(last(g.Path)), State: connector.StatePresent}
	if g.ID != t.root.ID {
		o.Parent = s.id("group", pid(g.Parent))
	}
	return o
}

func (s *session) projectObject(p project) connector.Object {
	attrs := map[string]string{"visibility": p.Visibility, "default_branch": p.Branch}
	if p.Archived {
		attrs["archived"] = "true"
	}
	return connector.Object{Ref: connector.Ref{Account: s.set.group, Namespace: pid(p.ID), ID: s.id("project", pid(p.ID)), Path: path(p.Path)},
		Parent: s.id("group", pid(p.Namespace.ID)), Kind: "repository", Name: label(last(p.Path)), State: connector.StatePresent, Attributes: attrs}
}

// featureObject is the part of a project that has its own readers.
func (s *session) featureObject(p project, feature string) connector.Object {
	return connector.Object{Ref: connector.Ref{Account: s.set.group, Namespace: pid(p.ID), ID: s.id("project", pid(p.ID), feature), Path: path(p.Path) + "/" + feature},
		Parent: s.id("project", pid(p.ID)), Kind: "feature", Name: feature, State: connector.StatePresent, Attributes: map[string]string{"access": p.level(feature)}}
}

// item makes an object inside a feature of a project.
func (s *session) item(p project, feature, kind, name, sub, revision string, parts ...string) connector.Object {
	return connector.Object{Ref: connector.Ref{Account: s.set.group, Namespace: pid(p.ID), ID: s.id(append([]string{"project", pid(p.ID)}, parts...)...),
		Path: path(p.Path) + "/" + feature + "/" + sub, Revision: revision},
		Parent: s.id("project", pid(p.ID), feature), Kind: kind, Name: name, State: connector.StatePresent}
}

func api(p project) string { return "/projects/" + pid(p.ID) }

type entry struct {
	ID   string `json:"id"`
	Path string `json:"path"`
	Type string `json:"type"` // blob, tree or commit
	Mode string `json:"mode"`
}

type commit struct {
	ID   string    `json:"id"`
	Date time.Time `json:"committed_date"`
}

type diff struct {
	Old     string `json:"old_path"`
	New     string `json:"new_path"`
	Diff    string `json:"diff"`
	Deleted bool   `json:"deleted_file"`
	Renamed bool   `json:"renamed_file"`
	TooBig  bool   `json:"too_large"`
	Folded  bool   `json:"collapsed"`
}

type issue struct {
	IID          int64  `json:"iid"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	Updated      string `json:"updated_at"`
	Confidential *bool  `json:"confidential"`
}

type note struct {
	Body     string `json:"body"`
	Internal *bool  `json:"internal"`
	System   bool   `json:"system"`
}

var errEnough = errors.New("enough")

func (s *session) branches(p project) []string {
	out := []string{p.Branch}
	for _, b := range s.set.branches {
		if !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	return out
}

func (s *session) files(ctx context.Context, p project, branch string, send func(connector.Object) error) error {
	count := 0
	return list(ctx, s, api(p)+"/repository/tree", url.Values{"ref": {branch}, "recursive": {"true"}, "pagination": {"keyset"}}, func(e entry) error {
		if e.ID == "" || e.Path == "" || e.Type == "" {
			return fmt.Errorf("%w (tree entry)", errShape)
		}
		if count++; count > maxItems {
			return errors.New("gitlab: a repository has more files than this connector holds")
		}
		if e.Type == "tree" {
			return nil
		}
		sub := e.Path
		if branch != p.Branch {
			sub = ".branches/" + label(branch) + "/" + e.Path
		}
		o := s.item(p, code, "file", label(last(e.Path)), sub, e.ID, "file", branch, e.Path)
		if e.Type == "commit" {
			o.State, o.StateNote = connector.StateUnsupported, "a submodule: its content is in another repository"
		}
		return send(o)
	})
}

func (s *session) diffs(ctx context.Context, p project, sha string, fn func(diff) error) error {
	return list(ctx, s, api(p)+"/repository/commits/"+url.PathEscape(sha)+"/diff", nil, fn)
}

func (s *session) commits(ctx context.Context, p project, branch string, since time.Time) ([]commit, error) {
	var out []commit
	err := list(ctx, s, api(p)+"/repository/commits", url.Values{"ref_name": {branch}, "since": {since.Format("2006-01-02T15:04:05Z")}}, func(c commit) error {
		if c.ID == "" {
			return fmt.Errorf("%w (commit id)", errShape)
		}
		if len(out) >= s.set.history.Commits {
			return errEnough
		}
		out = append(out, c)
		return nil
	})
	return out, err
}

func (s *session) history(ctx context.Context, p project, send func(connector.Object) error) error {
	h := s.set.history
	if h.Days == 0 {
		s.note(codehost.Off)
		return nil
	}
	commits, err := s.commits(ctx, p, p.Branch, h.Since(now()))
	switch {
	case errors.Is(err, errEnough):
		s.note(h.Looked(label(last(p.Path)), commits[len(commits)-1].Date))
	case err != nil:
		return err
	default:
		s.note(h.Looked(label(last(p.Path)), time.Time{}))
	}
	for _, c := range commits {
		err := s.diffs(ctx, p, c.ID, func(d diff) error {
			if d.New == "" {
				return fmt.Errorf("%w (diff path)", errShape)
			}
			if d.Deleted {
				return nil
			}
			o := s.item(p, code, "file", label(last(d.New)), ".history/"+c.ID[:min(len(c.ID), 10)]+"/"+d.New, c.ID, "commit", c.ID, d.New)
			o.Modified, o.Attributes = c.Date.UTC(), map[string]string{"commit": c.ID, "path": d.New}
			added := codehost.Added(d.Diff)
			switch {
			case d.TooBig || d.Folded || d.Diff == "":
				o.State, o.StateNote = connector.StateUnsupported, "GitLab gives no text of this change: it is binary, too large or only a rename"
			case added == "":
				return nil
			default:
				o.Size = int64(len(added))
			}
			return send(o)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// threads lists issues or merge requests. kind is "issues" or "merge_requests".
func (s *session) threads(ctx context.Context, p project, kind string, since time.Time, send func(connector.Object) error) error {
	q := url.Values{"scope": {"all"}}
	if !since.IsZero() {
		q.Set("updated_after", since.UTC().Format("2006-01-02T15:04:05Z"))
	}
	return list(ctx, s, api(p)+"/"+kind, q, func(i issue) error {
		if i.IID == 0 || kind == "issues" && i.Confidential == nil {
			return fmt.Errorf("%w (%s)", errShape, kind)
		}
		n, feature, short := pid(i.IID), issues, "issue"
		if kind == "merge_requests" {
			feature, short = merges, "merge-request"
		}
		// What only those with the Planner role or higher may read sits apart.
		secret := i.Confidential != nil && *i.Confidential
		if secret {
			feature = confidential
		}
		o := s.item(p, feature, "document", short+"-"+n+".txt", short+"-"+n, i.Updated, short, n)
		o.MediaType = "text/plain"
		if err := send(o); err != nil {
			return err
		}
		internal := false
		err := list(ctx, s, api(p)+"/"+kind+"/"+n+"/notes", nil, func(x note) error {
			if x.Internal == nil {
				return fmt.Errorf("%w (note internal)", errShape)
			}
			internal = internal || *x.Internal && !x.System
			return nil
		})
		if err != nil {
			return err
		}
		if !internal {
			return nil
		}
		x := s.item(p, confidential, "document", short+"-"+n+"-internal-notes.txt", short+"-"+n+"-internal-notes", i.Updated, short+"-internal", n)
		x.MediaType = "text/plain"
		return send(x)
	})
}

type snippet struct {
	ID      int64  `json:"id"`
	Title   string `json:"title"`
	File    string `json:"file_name"`
	Updated string `json:"updated_at"`
}

type page struct {
	Slug    string `json:"slug"`
	Title   string `json:"title"`
	Content string `json:"content"`
}

func listedOnly(o connector.Object, size int64, note string) connector.Object {
	o.Size, o.State, o.StateNote = size, connector.StateUnsupported, note
	return o
}

func (s *session) others(ctx context.Context, p project, send func(connector.Object) error) map[string]error {
	out := map[string]error{}
	out[snippets] = list(ctx, s, api(p)+"/snippets", nil, func(x snippet) error {
		if x.ID == 0 {
			return fmt.Errorf("%w (snippet id)", errShape)
		}
		o := s.item(p, snippets, "file", label(x.File), pid(x.ID)+" "+label(x.File), x.Updated, "snippet", pid(x.ID))
		return send(o)
	})
	out[wiki] = list(ctx, s, api(p)+"/wikis", url.Values{"with_content": {"1"}}, func(x page) error {
		if x.Slug == "" {
			return fmt.Errorf("%w (wiki slug)", errShape)
		}
		o := s.item(p, wiki, "document", label(x.Slug)+".txt", x.Slug, "sha:"+strconv.Itoa(len(x.Content))+":"+digest(x.Content), "wiki", x.Slug)
		o.MediaType, o.Size = "text/plain", int64(len(x.Content))
		return send(o)
	})
	const named = "listed by name and size; the content is not read"
	out[uploads] = list(ctx, s, api(p)+"/uploads", nil, func(x struct {
		ID   int64  `json:"id"`
		Name string `json:"filename"`
		Size int64  `json:"size"`
	}) error {
		return send(listedOnly(s.item(p, uploads, "file", label(x.Name), pid(x.ID)+" "+label(x.Name), "", "upload", pid(x.ID)), x.Size, named))
	})
	out[packages] = list(ctx, s, api(p)+"/packages", nil, func(k struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}) error {
		return list(ctx, s, api(p)+"/packages/"+pid(k.ID)+"/package_files", nil, func(x struct {
			ID   int64  `json:"id"`
			Name string `json:"file_name"`
			Size int64  `json:"size"`
		}) error {
			return send(listedOnly(s.item(p, packages, "file", label(x.Name), label(k.Name)+"/"+label(k.Version)+"/"+label(x.Name), "", "package-file", pid(x.ID)), x.Size, named))
		})
	})
	out[artifacts] = list(ctx, s, api(p)+"/jobs", nil, func(j struct {
		ID   int64 `json:"id"`
		File *struct {
			Name string `json:"filename"`
			Size int64  `json:"size"`
		} `json:"artifacts_file"`
	}) error {
		if j.File == nil || j.File.Name == "" {
			return nil
		}
		return send(listedOnly(s.item(p, artifacts, "file", label(j.File.Name), "job-"+pid(j.ID)+"/"+label(j.File.Name), "", "artifact", pid(j.ID)), j.File.Size, named))
	})
	return out
}

// section says on an object of its own that a part could not be listed.
func (s *session) section(p project, feature string, send func(connector.Object) error, err error) error {
	var note string
	switch {
	case err == nil:
		return nil
	case errors.Is(err, connector.ErrDenied):
		note = "the token may not read it"
	case errors.Is(err, connector.ErrNotFound):
		note = "not found: it is switched off, empty, or hidden from the token"
	default:
		return err
	}
	o := s.item(p, feature, "file", feature, "("+feature+")", "", "part", feature)
	o.State, o.StateNote = connector.StateDenied, note
	return send(o)
}

func (s *session) content(ctx context.Context, p project, since time.Time, send func(connector.Object) error) error {
	for _, f := range features {
		if err := send(s.featureObject(p, f)); err != nil {
			return err
		}
	}
	if p.Repository != "disabled" && p.Branch != "" {
		for _, branch := range s.branches(p) {
			err := s.files(ctx, p, branch, send)
			if errors.Is(err, connector.ErrNotFound) && branch != p.Branch {
				continue
			}
			if err := s.section(p, code, send, err); err != nil {
				return err
			}
		}
		if err := s.section(p, code, send, s.history(ctx, p, send)); err != nil {
			return err
		}
	}
	if p.Issues != "disabled" {
		if err := s.section(p, issues, send, s.threads(ctx, p, "issues", since, send)); err != nil {
			return err
		}
	}
	if p.Merges != "disabled" {
		if err := s.section(p, merges, send, s.threads(ctx, p, "merge_requests", since, send)); err != nil {
			return err
		}
	}
	errs := s.others(ctx, p, send)
	for _, f := range []string{snippets, wiki, uploads, packages, artifacts} {
		if p.level(f) == "disabled" {
			continue
		}
		if err := s.section(p, f, send, errs[f]); err != nil {
			return err
		}
	}
	return nil
}

// Discover lists groups, projects and what is in them. The checkpoint is the ID
// of the last project that is done.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	after := int64(0)
	if cursor != "" {
		n, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil {
			return errors.New("gitlab: unreadable discovery cursor; start a full listing")
		}
		after = n
	}
	t, err := s.read(ctx, scope)
	if err != nil {
		return err
	}
	send := func(o connector.Object) error {
		if ok, _ := scope.Match(o.Ref.Path); ok || (o.Kind == "group" || o.Kind == "repository" || o.Kind == "feature") && scope.MayContain(o.Ref.Path) {
			return emit(o)
		}
		return nil
	}
	if after == 0 {
		// Parents first.
		ids := make([]int64, 0, len(t.groups))
		for id := range t.groups {
			ids = append(ids, id)
		}
		slices.SortFunc(ids, func(a, b int64) int { return strings.Compare(t.groups[a].Path, t.groups[b].Path) })
		for _, id := range ids {
			if err := send(s.groupObject(t, t.groups[id])); err != nil {
				return err
			}
		}
	}
	for _, p := range t.projects {
		if p.ID <= after {
			continue
		}
		if err := send(s.projectObject(p)); err != nil {
			return err
		}
		if err := s.content(ctx, p, time.Time{}, send); err != nil {
			return err
		}
		if err := checkpoint(pid(p.ID)); err != nil {
			return err
		}
	}
	return nil
}

// Estimate counts projects.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	t, err := s.read(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	n := int64(len(t.projects))
	return connector.Estimate{Objects: n, Requests: 1 + n*20}, nil
}
