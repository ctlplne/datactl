package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/codehost"
)

type repo struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	FullName   string `json:"full_name"`
	Visibility string `json:"visibility"` // public, internal or private
	Fork       bool   `json:"fork"`
	Archived   bool   `json:"archived"`
	Branch     string `json:"default_branch"`
	Pushed     string `json:"pushed_at"`
	Updated    string `json:"updated_at"`
	HasWiki    bool   `json:"has_wiki"`
}

// repositories lists the repositories of the organisation that the credential
// is let see, in the order of their IDs.
func (s *session) repositories(ctx context.Context, scope connector.Scope) ([]repo, error) {
	var out []repo
	add := func(r repo) error {
		owner, name, ok := strings.Cut(r.FullName, "/")
		if !ok || name == "" {
			return fmt.Errorf("%w (full_name)", errShape)
		}
		if !strings.EqualFold(owner, s.set.org) {
			return nil
		}
		// Without the visibility nobody can say who reads it.
		if r.ID == 0 || r.Name == "" || r.Branch == "" || r.Visibility != "public" && r.Visibility != "private" && r.Visibility != "internal" {
			return fmt.Errorf("%w (repository)", errShape)
		}
		if scope.MayContain(s.repoPath(r)) {
			out = append(out, r)
		}
		return nil
	}
	var err error
	if s.cred.app != "" {
		err = list(ctx, s, "/installation/repositories", nil, "repositories", add)
	} else {
		err = list(ctx, s, "/orgs/"+url.PathEscape(s.set.org)+"/repos", url.Values{"type": {"all"}}, "", add)
	}
	slices.SortFunc(out, func(a, b repo) int { return int(a.ID - b.ID) })
	return out, err
}

func label(name string) string {
	if name = strings.TrimSpace(name); name == "" || name == "." || name == ".." {
		return "_"
	}
	return name
}

func (s *session) repoPath(r repo) string { return "github/" + label(s.set.org) + "/" + label(r.Name) }

// id builds an object ID from parts.
func (s *session) id(parts ...string) string {
	out := "github://" + s.set.host
	for _, p := range parts {
		out += "/" + url.PathEscape(p)
	}
	return out
}

func (s *session) parseID(v string) ([]string, bool) {
	rest, ok := strings.CutPrefix(v, "github://"+s.set.host+"/")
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

func rid(r repo) string { return strconv.FormatInt(r.ID, 10) }

// api is the path of a repository's endpoints. full comes from GitHub.
func api(full string) string {
	owner, name, _ := strings.Cut(full, "/")
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name)
}

func (s *session) orgObject() connector.Object {
	return connector.Object{Ref: connector.Ref{Account: s.set.org, ID: s.id("org", s.set.org), Path: "github/" + label(s.set.org)},
		Kind: "organisation", Name: label(s.set.org), State: connector.StatePresent}
}

func (s *session) repoObject(r repo) connector.Object {
	attrs := map[string]string{"visibility": r.Visibility, "default_branch": r.Branch}
	if r.Fork {
		attrs["fork"] = "true"
	}
	if r.Archived {
		attrs["archived"] = "true"
	}
	return connector.Object{Ref: connector.Ref{Account: s.set.org, Namespace: r.FullName, ID: s.id("repo", rid(r)), Path: s.repoPath(r)},
		Parent: s.id("org", s.set.org), Kind: "repository", Name: label(r.Name), State: connector.StatePresent, Attributes: attrs}
}

// within makes an object inside a repository.
func (s *session) within(r repo, parent, kind, name, path, revision string, parts ...string) connector.Object {
	return connector.Object{Ref: connector.Ref{Account: s.set.org, Namespace: r.FullName, ID: s.id(parts...), Path: s.repoPath(r) + path, Revision: revision},
		Parent: parent, Kind: kind, Name: name, State: connector.StatePresent}
}

type entry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"` // blob, tree or commit
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

type tree struct {
	Truncated *bool    `json:"truncated"`
	Tree      *[]entry `json:"tree"`
}

var errEmpty = errors.New("github: the repository has no commits")

// files walks the tree of a branch. A tree too large for one answer is read
// directory by directory.
func (s *session) files(ctx context.Context, full, ref, prefix string, depth, count *int, fn func(entry) error) error {
	read := func(sha string, recursive bool) (tree, error) {
		var t tree
		q := url.Values{}
		if recursive {
			q.Set("recursive", "1")
		}
		b, _, status, err := s.fetch(ctx, http.MethodGet, s.address(api(full)+"/git/trees/"+url.PathEscape(sha), q), nil)
		if status == http.StatusConflict {
			return t, errEmpty
		}
		if err != nil {
			return t, err
		}
		if json.Unmarshal(b, &t) != nil || t.Tree == nil || t.Truncated == nil {
			return t, fmt.Errorf("%w (tree)", errShape)
		}
		return t, nil
	}
	t, err := read(ref, true)
	if err != nil {
		return err
	}
	whole := !*t.Truncated
	if !whole {
		if t, err = read(ref, false); err != nil {
			return err
		}
		if *t.Truncated {
			return fmt.Errorf("github: a directory has more entries than GitHub lists: %w", connector.ErrIncomplete)
		}
	}
	for _, e := range *t.Tree {
		if e.Path == "" || e.SHA == "" || e.Type == "" {
			return fmt.Errorf("%w (tree entry)", errShape)
		}
		if *count++; *count > maxItems {
			return errors.New("github: a repository has more files than this connector holds")
		}
		e.Path = prefix + e.Path
		if !whole && e.Type == "tree" {
			if *depth++; *depth > 50_000 {
				return errors.New("github: a repository has more directories than this connector walks")
			}
			if err := s.files(ctx, full, e.SHA, e.Path+"/", depth, count, fn); err != nil {
				return err
			}
			continue
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

// branches are the default branch and those that the operator names.
func (s *session) branches(r repo) []string {
	out := []string{r.Branch}
	for _, b := range s.set.branches {
		if !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	return out
}

func branchPath(r repo, branch string) string {
	if branch == r.Branch {
		return ""
	}
	return "/.branches/" + label(strings.ReplaceAll(branch, "/", "_"))
}

func (s *session) fileObject(r repo, branch string, e entry) connector.Object {
	name := e.Path[strings.LastIndexByte(e.Path, '/')+1:]
	o := s.within(r, s.id("repo", rid(r)), "file", label(name), branchPath(r, branch)+"/"+e.Path, e.SHA, "repo", rid(r), "file", branch, e.Path)
	o.Size = e.Size
	switch {
	case e.Type == "commit" || e.Mode == "160000":
		o.State, o.StateNote = connector.StateUnsupported, "a submodule: its content is in another repository"
	case e.Size > s.set.maxFile:
		o.State, o.StateNote = connector.StateUnsupported, "too large: larger than max_file_bytes"
	}
	return o
}

type commit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Committer struct {
			Date time.Time `json:"date"`
		} `json:"committer"`
	} `json:"commit"`
}

type change struct {
	Filename string  `json:"filename"`
	Status   string  `json:"status"`
	Patch    *string `json:"patch"`
	Previous string  `json:"previous_filename"`
}

// changesOf reads the files that a commit changed, all pages of them.
func (s *session) changesOf(ctx context.Context, full, sha string) ([]change, error) {
	var out []change
	address := s.address(api(full)+"/commits/"+url.PathEscape(sha), url.Values{"per_page": {"100"}})
	for range 40 { // GitHub lists at most 3000 files of a commit
		b, next, _, err := s.fetch(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}
		var a struct {
			Files *[]change `json:"files"`
		}
		if json.Unmarshal(b, &a) != nil || a.Files == nil {
			return nil, fmt.Errorf("%w (commit files)", errShape)
		}
		out = append(out, *a.Files...)
		if next == "" || next == "elsewhere" {
			if len(out) >= 3000 {
				s.note("a commit changed 3000 files or more; GitHub lists no more than that")
			}
			return out, nil
		}
		address = next
	}
	return out, nil
}

var errEnough = errors.New("enough")

// history lists the recent commits of a branch, newest first, within the
// settings' bounds, and says how far back it looked.
func (s *session) history(ctx context.Context, r repo, branch string) ([]commit, error) {
	h := codehost.History{Days: s.set.historyDays, Commits: s.set.historyCommits}
	if h.Days == 0 {
		s.note(codehost.Off)
		return nil, nil
	}
	var out []commit
	err := list(ctx, s, api(r.FullName)+"/commits", url.Values{"sha": {branch}, "since": {h.Since(now()).Format("2006-01-02T15:04:05Z")}}, "", func(c commit) error {
		if c.SHA == "" {
			return fmt.Errorf("%w (commit sha)", errShape)
		}
		if len(out) >= h.Commits {
			return errEnough
		}
		out = append(out, c)
		return nil
	})
	if errors.Is(err, errEnough) {
		s.note(h.Looked(label(r.Name), out[len(out)-1].Commit.Committer.Date))
		return out, nil
	}
	s.note(h.Looked(label(r.Name), time.Time{}))
	return out, err
}

type issue struct {
	Number  int64     `json:"number"`
	Title   string    `json:"title"`
	Body    string    `json:"body"`
	Updated string    `json:"updated_at"`
	Pull    *struct{} `json:"pull_request"`
}

type release struct {
	ID      int64   `json:"id"`
	Tag     string  `json:"tag_name"`
	Name    string  `json:"name"`
	Body    string  `json:"body"`
	Updated string  `json:"updated_at"`
	Assets  []asset `json:"assets"`
}

type asset struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Type    string `json:"content_type"`
	Digest  string `json:"digest"`
	Updated string `json:"updated_at"`
}

func (s *session) issueObject(r repo, i issue) connector.Object {
	n := strconv.FormatInt(i.Number, 10)
	o := s.within(r, s.id("repo", rid(r)), "document", "issue-"+n+".txt", "/.issues/"+n, i.Updated, "repo", rid(r), "issue", n)
	o.MediaType = "text/plain"
	if i.Pull != nil {
		o.Attributes = map[string]string{"type": "pull request"}
	}
	return o
}

// issues lists issues and pull requests changed since a time, all when zero.
func (s *session) issues(ctx context.Context, r repo, since time.Time, send func(connector.Object) error) error {
	q := url.Values{"state": {"all"}}
	if !since.IsZero() {
		q.Set("since", since.UTC().Format("2006-01-02T15:04:05Z"))
	}
	return list(ctx, s, api(r.FullName)+"/issues", q, "", func(i issue) error {
		if i.Number == 0 {
			return fmt.Errorf("%w (issue number)", errShape)
		}
		return send(s.issueObject(r, i))
	})
}

func (s *session) releases(ctx context.Context, r repo, send func(connector.Object) error) error {
	return list(ctx, s, api(r.FullName)+"/releases", nil, "", func(x release) error {
		if x.ID == 0 {
			return fmt.Errorf("%w (release id)", errShape)
		}
		n := strconv.FormatInt(x.ID, 10)
		tag := label(strings.ReplaceAll(x.Tag, "/", "_"))
		o := s.within(r, s.id("repo", rid(r)), "document", "release-"+tag+".txt", "/.releases/"+tag, x.Updated+"|"+strconv.Itoa(len(x.Body)), "repo", rid(r), "release", n)
		o.MediaType = "text/plain"
		if err := send(o); err != nil {
			return err
		}
		for _, a := range x.Assets {
			if a.ID == 0 || a.Name == "" {
				return fmt.Errorf("%w (release asset)", errShape)
			}
			revision := a.Digest
			if revision == "" {
				revision = a.Updated
			}
			f := s.within(r, o.Ref.ID, "file", label(a.Name), "/.releases/"+tag+"/"+label(a.Name), revision, "repo", rid(r), "asset", strconv.FormatInt(a.ID, 10))
			f.Size, f.MediaType = a.Size, a.Type
			if a.Size > s.set.maxFile {
				f.State, f.StateNote = connector.StateUnsupported, "too large: larger than max_file_bytes"
			}
			if err := send(f); err != nil {
				return err
			}
		}
		return nil
	})
}

// section runs one part of a repository's listing. A part that is refused makes
// the listing say so on an object of its own, never nothing.
func (s *session) section(r repo, name string, send func(connector.Object) error, err error) error {
	if errors.Is(err, errEmpty) {
		return nil
	}
	var note string
	switch {
	case errors.Is(err, connector.ErrDenied):
		note = "the account may not read it"
	case errors.Is(err, connector.ErrNotFound):
		note = "not found: it is switched off, gone, or hidden from the account"
	case errors.Is(err, connector.ErrIncomplete):
		note = "too large for GitHub to list completely"
	default:
		return err
	}
	o := s.within(r, s.id("repo", rid(r)), "file", name, "/."+name, "", "repo", rid(r), "part", name)
	o.State, o.StateNote = connector.StateDenied, note
	return send(o)
}

// repository lists everything inside one repository.
func (s *session) repository(ctx context.Context, r repo, send func(connector.Object) error) error {
	for _, branch := range s.branches(r) {
		depth, count := 0, 0
		err := s.files(ctx, r.FullName, branch, "", &depth, &count, func(e entry) error {
			if e.Type == "tree" {
				return nil
			}
			return send(s.fileObject(r, branch, e))
		})
		// A further branch that this repository does not have is nothing.
		if errors.Is(err, connector.ErrNotFound) && branch != r.Branch {
			continue
		}
		if err := s.section(r, "files", send, err); err != nil {
			return err
		}
	}
	commits, err := s.history(ctx, r, r.Branch)
	if err := s.section(r, "history", send, err); err != nil {
		return err
	}
	for _, c := range commits {
		changes, err := s.changesOf(ctx, r.FullName, c.SHA)
		if err != nil {
			if err := s.section(r, "history", send, err); err != nil {
				return err
			}
			break
		}
		short := c.SHA[:min(len(c.SHA), 10)]
		for _, f := range changes {
			if f.Filename == "" || f.Status == "" {
				return fmt.Errorf("%w (commit file)", errShape)
			}
			if f.Status == "removed" {
				continue // it added nothing
			}
			name := f.Filename[strings.LastIndexByte(f.Filename, '/')+1:]
			o := s.within(r, s.id("repo", rid(r)), "file", label(name), "/.history/"+short+"/"+f.Filename, c.SHA, "repo", rid(r), "commit", c.SHA, f.Filename)
			o.Modified, o.Attributes = c.Commit.Committer.Date.UTC(), map[string]string{"commit": c.SHA, "path": f.Filename}
			switch {
			case f.Patch == nil:
				o.State, o.StateNote = connector.StateUnsupported, "GitHub gives no text of this change: it is binary or too large"
			case codehost.Added(*f.Patch) == "":
				continue
			default:
				o.Size = int64(len(codehost.Added(*f.Patch)))
			}
			if err := send(o); err != nil {
				return err
			}
		}
	}
	if s.set.issues {
		if err := s.section(r, "issues", send, s.issues(ctx, r, time.Time{}, send)); err != nil {
			return err
		}
	}
	if s.set.releases {
		if err := s.section(r, "releases", send, s.releases(ctx, r, send)); err != nil {
			return err
		}
	}
	if r.HasWiki {
		o := s.within(r, s.id("repo", rid(r)), "file", "wiki", "/.wiki", "", "repo", rid(r), "part", "wiki")
		o.State, o.StateNote = connector.StateUnsupported, "a wiki has no REST API and is not read"
		return send(o)
	}
	return nil
}

// Discover lists the organisation, its repositories and what is in them. The
// checkpoint is the ID of the last repository that is done.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	after := int64(0)
	if cursor != "" {
		n, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil {
			return errors.New("github: unreadable discovery cursor; start a full listing")
		}
		after = n
	}
	repos, err := s.repositories(ctx, scope)
	if err != nil {
		return err
	}
	send := func(o connector.Object) error {
		if ok, _ := scope.Match(o.Ref.Path); ok || (o.Kind == "organisation" || o.Kind == "repository") && scope.MayContain(o.Ref.Path) {
			return emit(o)
		}
		return nil
	}
	if after == 0 {
		if err := send(s.orgObject()); err != nil {
			return err
		}
	}
	for _, r := range repos {
		if r.ID <= after {
			continue
		}
		if err := send(s.repoObject(r)); err != nil {
			return err
		}
		if err := s.repository(ctx, r, send); err != nil {
			return err
		}
		if err := checkpoint(rid(r)); err != nil {
			return err
		}
	}
	return nil
}

// Estimate counts repositories.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	repos, err := s.repositories(ctx, scope)
	n := int64(len(repos))
	return connector.Estimate{Objects: n, Requests: 1 + n*int64(4+s.set.historyCommits)}, err
}
