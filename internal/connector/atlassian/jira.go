package atlassian

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

type project struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
}

type named struct {
	ID string `json:"accountId"`
}

type issue struct {
	ID     string                     `json:"id"`
	Key    string                     `json:"key"`
	Fields map[string]json.RawMessage `json:"fields"`
}

func (i *issue) field(name string, into any) bool {
	v, ok := i.Fields[name]
	return ok && string(v) != "null" && json.Unmarshal(v, into) == nil
}

func (i *issue) level() string {
	var l struct {
		ID string `json:"id"`
	}
	i.field("security", &l)
	return l.ID
}

func (i *issue) updated() time.Time {
	var v string
	i.field("updated", &v)
	t, _ := time.Parse("2006-01-02T15:04:05.999-0700", v)
	return t.UTC()
}

type issueFile struct {
	ID       string `json:"id"`
	Name     string `json:"filename"`
	MimeType string `json:"mimeType"`
	Size     int64  `json:"size"`
}

type jira struct{ base }

func (s *jira) projects(ctx context.Context, scope connector.Scope) ([]project, error) {
	var out []project
	err := numbered(ctx, s.cl, "/rest/api/3/project/search", url.Values{"orderBy": {"key"}}, "startAt", "maxResults", "values", func(p project) error {
		if p.ID == "" || p.Key == "" {
			return errShape
		}
		if scope.MayContain("jira/" + label(p.Key)) {
			out = append(out, p)
		}
		return nil
	})
	slices.SortFunc(out, func(a, b project) int { return strings.Compare(a.Key, b.Key) })
	return out, err
}

// search walks the issues that a query finds.
func (s *jira) search(ctx context.Context, jql, fields string, fn func(issue) error) error {
	q := url.Values{"jql": {jql}, "fields": {fields}, "maxResults": {"100"}}
	seen := map[string]bool{}
	for range maxPages {
		var a struct {
			Issues *[]issue `json:"issues"`
			Next   string   `json:"nextPageToken"`
			Last   bool     `json:"isLast"`
		}
		if err := s.cl.get(ctx, "/rest/api/3/search/jql", q, &a); err != nil {
			return err
		}
		if a.Issues == nil {
			return errShape
		}
		for _, i := range *a.Issues {
			if i.ID == "" || i.Key == "" {
				return errShape
			}
			if err := fn(i); err != nil {
				return err
			}
		}
		if a.Next == "" {
			// Only isLast says that nothing follows. A page without a token
			// that does not say so would otherwise cut the listing short.
			if !a.Last {
				return fmt.Errorf("%w (nextPageToken)", errShape)
			}
			return nil
		}
		if seen[a.Next] {
			return errors.New("atlassian: a search repeated a page")
		}
		seen[a.Next] = true
		q.Set("nextPageToken", a.Next)
	}
	return errors.New("atlassian: a search has too many pages")
}

// quoted makes a project key safe inside a query.
func quoted(key string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(key) + `"`
}

func (s *jira) projectObject(p project) connector.Object {
	return connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("project", p.ID), Path: "jira/" + label(p.Key)},
		Parent: s.id("site"), Kind: "project", Name: label(p.Key), State: connector.StatePresent, Attributes: map[string]string{"name": p.Name}}
}

// issueObjects describes an issue, the parts of its comments that only some may
// read, and its attachments.
func (s *jira) issueObjects(ctx context.Context, p project, i issue) ([]connector.Object, error) {
	path := "jira/" + label(p.Key) + "/" + label(i.Key)
	at := i.updated()
	o := connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("issue", i.ID), Path: path, Revision: at.Format(time.RFC3339Nano)},
		Parent: s.id("project", p.ID), Kind: "document", Name: label(i.Key) + ".txt", MediaType: "text/plain", Modified: at, State: connector.StatePresent,
		Protection: map[string]string{}}
	if l := i.level(); l != "" {
		o.Protection["security_level"] = l
	}
	out := []connector.Object{o}
	audiences, err := s.audiences(ctx, i)
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		s.note("the comments of some issues could not be listed; restricted ones among them were not inspected")
	} else if err != nil {
		return nil, err
	}
	for _, a := range audiences {
		name := label(i.Key) + " comments for the " + label(a.Type) + " " + label(a.Value)
		out = append(out, connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("restricted", i.ID, a.key()), Path: path + "/" + name, Revision: o.Ref.Revision},
			Parent: o.Ref.ID, Kind: "document", Name: name + ".txt", MediaType: "text/plain", Modified: at, State: connector.StatePresent,
			Protection: map[string]string{"comment_visibility": a.key()}})
	}
	var files []issueFile
	if !s.set.attachments || !i.field("attachment", &files) {
		return out, nil
	}
	for _, a := range files {
		if a.ID == "" {
			continue
		}
		x := connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("attachment", a.ID), Path: path + "/" + label(a.Name), Revision: a.ID},
			Parent: o.Ref.ID, Kind: "file", Name: label(a.Name), Size: a.Size, MediaType: a.MimeType, State: connector.StatePresent}
		if a.Size > s.set.maxFile {
			x.State, x.StateNote = connector.StateUnsupported, "too large: larger than max_file_bytes"
		}
		out = append(out, x)
	}
	return out, nil
}

const listFields = "updated,security,attachment,comment"

// visibility restricts a comment to a group or a project role.
type visibility struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
	Value      string `json:"value"`
}

func (v visibility) key() string {
	if v.Identifier != "" {
		return v.Type + ":" + v.Identifier
	}
	return v.Type + ":" + v.Value
}

type comment struct {
	Body       any         `json:"body"`
	Visibility *visibility `json:"visibility"`
}

// comments reads every comment of an issue with its restriction.
func (s *jira) comments(ctx context.Context, issueID string, fn func(comment) error) error {
	return numbered(ctx, s.cl, "/rest/api/3/issue/"+url.PathEscape(issueID)+"/comment", nil, "startAt", "maxResults", "comments", fn)
}

// audiences lists the restrictions that comments of a listed issue have. The
// listing carries the first of them; the rest are asked for.
func (s *jira) audiences(ctx context.Context, i issue) ([]visibility, error) {
	var page struct {
		Comments *[]comment `json:"comments"`
		Total    *int       `json:"total"`
	}
	if !i.field("comment", &page) || page.Comments == nil || page.Total == nil {
		return nil, fmt.Errorf("%w (fields.comment)", errShape)
	}
	seen := map[string]visibility{}
	add := func(c comment) error {
		if c.Visibility != nil {
			seen[c.Visibility.key()] = *c.Visibility
		}
		return nil
	}
	if *page.Total > len(*page.Comments) {
		if err := s.comments(ctx, i.ID, add); err != nil {
			return nil, err
		}
	} else {
		for _, c := range *page.Comments {
			_ = add(c)
		}
	}
	out := make([]visibility, 0, len(seen))
	for _, k := range slices.Sorted(maps.Keys(seen)) {
		out = append(out, seen[k])
	}
	return out, nil
}

// secured checks the security levels of listed issues against the search for
// issues that have one. A level that is missing from an answer would otherwise
// open the issue to everybody who browses the project.
func (s *jira) secured(ctx context.Context, p project, narrow string, list []issue) error {
	levels := map[string]string{}
	for _, i := range list {
		levels[i.ID] = i.level()
	}
	return s.search(ctx, "project = "+quoted(p.Key)+" AND level is not EMPTY"+narrow+" ORDER BY created", "security", func(i issue) error {
		level := i.level()
		if at, listed := levels[i.ID]; level == "" || listed && at != level {
			return fmt.Errorf("%w (fields.security)", errShape)
		}
		return nil
	})
}

// Discover lists the site, its projects, issues and attachments. The
// checkpoint is the key of the last project that is done.
func (s *jira) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	projects, err := s.projects(ctx, scope)
	if err != nil {
		return err
	}
	send := func(o connector.Object) error {
		if !inScope(scope, o) {
			return nil
		}
		return emit(o)
	}
	if cursor == "" {
		if err := send(connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("site"), Path: "jira"}, Kind: "site", Name: "jira", State: connector.StatePresent}); err != nil {
			return err
		}
		if s.set.site == "" {
			if err := emit(s.unprobed()); err != nil {
				return err
			}
		}
	}
	for _, p := range projects {
		if cursor != "" && p.Key <= cursor {
			continue
		}
		var list []issue
		err := s.search(ctx, "project = "+quoted(p.Key)+" ORDER BY created", listFields, func(i issue) error {
			if len(list) >= maxItems {
				return errors.New("atlassian: a project has more issues than this connector holds")
			}
			list = append(list, i)
			return nil
		})
		o := s.projectObject(p)
		if errors.Is(err, connector.ErrDenied) {
			o.State, o.StateNote, list, err = connector.StateDenied, "the account may not search the project", nil, nil
		}
		if err != nil {
			return err
		}
		if err := send(o); err != nil {
			return err
		}
		if o.State == connector.StatePresent {
			if err := s.secured(ctx, p, "", list); err != nil {
				return err
			}
		}
		for _, i := range list {
			objects, err := s.issueObjects(ctx, p, i)
			if err != nil {
				return err
			}
			for _, x := range objects {
				if err := send(x); err != nil {
					return err
				}
			}
		}
		if err := checkpoint(p.Key); err != nil {
			return err
		}
	}
	return nil
}

// Estimate counts projects.
func (s *jira) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	projects, err := s.projects(ctx, scope)
	n := int64(len(projects))
	return connector.Estimate{Objects: n, Requests: 1 + 2*n}, err
}

// OpenObject streams the text of an issue (every field, custom ones included,
// and its comments) or an attachment.
func (s *jira) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	limit := s.set.maxFile
	if plan.MaxBytes > 0 {
		limit = min(limit, plan.MaxBytes)
	}
	parts, ok := s.parseID(ref.ID)
	switch {
	case ok && len(parts) == 2 && parts[0] == "attachment":
		body, err := s.cl.content(ctx, "/rest/api/3/attachment/content/"+url.PathEscape(parts[1]), url.Values{"redirect": {"false"}}, limit)
		return body, connector.ObjectVersion{Revision: ref.Revision, MediaType: "application/octet-stream"}, err
	case ok && len(parts) == 2 && parts[0] == "issue":
	case ok && len(parts) == 3 && parts[0] == "restricted":
		var out strings.Builder
		err := s.comments(ctx, parts[1], func(c comment) error {
			if c.Visibility != nil && c.Visibility.key() == parts[2] && int64(out.Len()) < limit {
				text(c.Body, 0, &out, limit)
			}
			return nil
		})
		if err != nil {
			return nil, zero, err
		}
		v := cut(out.String(), limit)
		return io.NopCloser(strings.NewReader(v)), connector.ObjectVersion{Revision: ref.Revision, Size: int64(len(v)), MediaType: "text/plain"}, nil
	default:
		return nil, zero, errors.New("atlassian: not a reference to an issue or attachment of this site")
	}
	var i struct {
		Fields map[string]any `json:"fields"`
	}
	if err := s.cl.get(ctx, "/rest/api/3/issue/"+url.PathEscape(parts[1]), url.Values{"fields": {"*all"}}, &i); err != nil {
		return nil, zero, err
	}
	if i.Fields == nil {
		return nil, zero, errShape
	}
	names := map[string]string{}
	var list []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := s.cl.get(ctx, "/rest/api/3/field", nil, &list); err == nil {
		for _, f := range list {
			names[f.ID] = f.Name
		}
	}
	// People, links and bookkeeping are metadata, not what the issue says.
	for _, skip := range []string{"assignee", "reporter", "creator", "watches", "votes", "project", "issuetype", "status", "priority", "attachment", "comment", "security", "issuelinks", "subtasks", "parent"} {
		delete(i.Fields, skip)
	}
	var out strings.Builder
	keys := make([]string, 0, len(i.Fields))
	for k := range i.Fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		var value strings.Builder
		text(i.Fields[k], 0, &value, limit)
		if value.Len() > 0 && int64(out.Len()) < limit {
			name := names[k]
			if name == "" {
				name = k
			}
			out.WriteString(name + ": " + value.String())
		}
	}
	// Restricted comments are objects of their own, with fewer readers.
	err := s.comments(ctx, parts[1], func(c comment) error {
		if c.Visibility == nil && int64(out.Len()) < limit {
			text(c.Body, 0, &out, limit)
		}
		return nil
	})
	if err != nil {
		return nil, zero, err
	}
	v := cut(out.String(), limit)
	return io.NopCloser(strings.NewReader(v)), connector.ObjectVersion{Revision: ref.Revision, Size: int64(len(v)), MediaType: "text/plain"}, nil
}

func cut(v string, limit int64) string {
	if int64(len(v)) > limit {
		return strings.ToValidUTF8(v[:limit], "")
	}
	return v
}

// ReadDelta reads the issues that search says were updated since. Deleted and
// moved-away issues are not found and wait for a full scan.
func (s *jira) ReadDelta(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	next := deltaPrefix + strconv.FormatInt(now().Unix(), 10)
	if cursor == "" {
		return next, nil
	}
	from, err := since(cursor, s.set.overlap)
	if err != nil {
		return "", err
	}
	projects, err := s.projects(ctx, scope)
	if err != nil {
		return "", err
	}
	for _, p := range projects {
		var list []issue
		err := s.search(ctx, "project = "+quoted(p.Key)+` AND updated >= "`+from+`" ORDER BY updated`, listFields, func(i issue) error {
			list = append(list, i)
			objects, err := s.issueObjects(ctx, p, i)
			if err != nil {
				return err
			}
			for _, o := range objects {
				if inScope(scope, o) {
					if err := emit(connector.Change{Kind: "upsert", Object: o}); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err == nil {
			err = s.secured(ctx, p, ` AND updated >= "`+from+`"`, list)
		}
		if err != nil && !errors.Is(err, connector.ErrDenied) {
			return "", err
		}
	}
	return next, nil
}
