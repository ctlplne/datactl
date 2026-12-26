package atlassian

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

type space struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
	// Status is current, archived or trashed.
	Status string `json:"status"`
}

type revision struct {
	Number  int       `json:"number"`
	Created time.Time `json:"createdAt"`
}

type page struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	SpaceID    string   `json:"spaceId"`
	ParentID   string   `json:"parentId"`
	ParentType string   `json:"parentType"`
	Version    revision `json:"version"`
	Body       struct {
		Storage struct {
			Value *string `json:"value"`
		} `json:"storage"`
	} `json:"body"`
	blog bool
}

type attachment struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	MediaType string   `json:"mediaType"`
	Size      int64    `json:"fileSize"`
	Version   revision `json:"version"`
}

// restriction is the allow list of one page for one operation.
type restriction struct {
	Users  []member
	Groups []restrictedGroup
}

type restrictedGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (r *restriction) entries() int { return len(r.Users) + len(r.Groups) }

type confluence struct{ base }

// restrictionOf reads the whole allow list. A part that is missing from the
// answer is an error: an empty list would mean that nothing is restricted.
func (s *confluence) restrictionOf(ctx context.Context, pageID string) (*restriction, error) {
	out := &restriction{}
	start := 0
	for range maxPages {
		var a struct {
			Restrictions *struct {
				User *struct {
					Results *[]member `json:"results"`
					Limit   int       `json:"limit"`
				} `json:"user"`
				Group *struct {
					Results *[]restrictedGroup `json:"results"`
					Limit   int                `json:"limit"`
				} `json:"group"`
			} `json:"restrictions"`
		}
		q := url.Values{"expand": {"restrictions.user", "restrictions.group"}, "start": {strconv.Itoa(start)}, "limit": {"100"}}
		if err := s.cl.get(ctx, "/wiki/rest/api/content/"+url.PathEscape(pageID)+"/restriction/byOperation/read", q, &a); err != nil {
			return out, err
		}
		x := a.Restrictions
		if x == nil || x.User == nil || x.Group == nil || x.User.Results == nil || x.Group.Results == nil {
			return out, fmt.Errorf("%w (restrictions)", errShape)
		}
		for _, m := range *x.User.Results {
			if m.ID == "" {
				return out, fmt.Errorf("%w (accountId)", errShape)
			}
			out.Users = append(out.Users, m)
		}
		for _, g := range *x.Group.Results {
			if g.ID == "" {
				return out, fmt.Errorf("%w (group id)", errShape)
			}
			out.Groups = append(out.Groups, g)
		}
		// Each list is paged by the same start; a full page of either has more.
		full := func(n, limit int) bool { return limit > 0 && n >= limit }
		if !full(len(*x.User.Results), x.User.Limit) && !full(len(*x.Group.Results), x.Group.Limit) {
			return out, nil
		}
		start += max(len(*x.User.Results), len(*x.Group.Results))
	}
	return out, errors.New("atlassian: a restriction has too many entries")
}

// roots are the pages of a space that have no parent. They tell a page at the
// top apart from an answer that left the parent out.
func (s *confluence) roots(ctx context.Context, spaceID string) (map[string]bool, error) {
	out := map[string]bool{}
	err := cursored(ctx, s.cl, "/wiki/api/v2/spaces/"+url.PathEscape(spaceID)+"/pages", url.Values{"depth": {"root"}, "limit": {"250"}}, func(p page) error {
		out[p.ID] = true
		return nil
	})
	return out, err
}

// placed checks that the place of a page in the tree is known, since
// restrictions pass down it.
func placed(p page, roots map[string]bool) error {
	switch {
	case p.blog:
		return nil
	case p.ParentID == "" && !roots[p.ID]:
		return fmt.Errorf("%w (parentId)", errShape)
	case p.ParentID != "" && p.ParentType == "":
		return fmt.Errorf("%w (parentType)", errShape)
	}
	return nil
}

func (s *confluence) spaces(ctx context.Context, scope connector.Scope) ([]space, error) {
	var out []space
	err := cursored(ctx, s.cl, "/wiki/api/v2/spaces", url.Values{"limit": {"250"}}, func(x space) error {
		if x.ID == "" || x.Key == "" {
			return errShape
		}
		if scope.MayContain("confluence/" + label(x.Key)) {
			out = append(out, x)
		}
		return nil
	})
	slices.SortFunc(out, func(a, b space) int { return strings.Compare(a.Key, b.Key) })
	return out, err
}

// pages lists the pages and blog posts of a space.
func (s *confluence) pages(ctx context.Context, sp space) ([]page, error) {
	var out []page
	add := func(blog bool) func(page) error {
		return func(p page) error {
			if p.ID == "" || p.Title == "" {
				return errShape
			}
			if len(out) >= maxItems {
				return errors.New("atlassian: a space has more pages than this connector holds")
			}
			p.blog = blog
			out = append(out, p)
			return nil
		}
	}
	err := cursored(ctx, s.cl, "/wiki/api/v2/spaces/"+url.PathEscape(sp.ID)+"/pages", url.Values{"limit": {"250"}}, add(false))
	var roots map[string]bool
	if err == nil {
		roots, err = s.roots(ctx, sp.ID)
	}
	for _, p := range out {
		if err == nil {
			err = placed(p, roots)
		}
	}
	if err == nil {
		err = cursored(ctx, s.cl, "/wiki/api/v2/blogposts", url.Values{"space-id": {sp.ID}, "limit": {"250"}}, add(true))
	}
	return out, err
}

func (s *confluence) spaceObject(sp space) connector.Object {
	return connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("space", sp.ID), Path: "confluence/" + label(sp.Key)},
		Parent: s.id("site"), Kind: "space", Name: label(sp.Key), State: connector.StatePresent, Attributes: map[string]string{"name": sp.Name}}
}

// pageObject describes a page and reads whether it has a view restriction of
// its own, since that decides who the space's readers it is closed to.
func (s *confluence) pageObject(ctx context.Context, sp space, p page) (connector.Object, error) {
	path := "confluence/" + label(sp.Key) + "/" + p.ID + " " + label(p.Title)
	o := connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("page", p.ID), Path: path, Revision: "v" + strconv.Itoa(p.Version.Number)},
		Parent: s.id("space", sp.ID), Kind: "document", Name: label(p.Title) + ".txt", MediaType: "text/plain", Modified: p.Version.Created,
		State: connector.StatePresent, Attributes: map[string]string{}, Protection: map[string]string{}}
	if p.ParentType == "page" && p.ParentID != "" {
		o.Parent = s.id("page", p.ParentID)
	} else if p.ParentType != "" && p.ParentType != "space" {
		o.Attributes["parent_type"] = p.ParentType
	}
	if p.blog {
		o.Attributes["type"] = "blog post"
	}
	r, err := s.restrictionOf(ctx, p.ID)
	switch {
	case errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound):
		o.State, o.StateNote = connector.StateDenied, "the restrictions of the page could not be read"
	case err != nil:
		return o, err
	case r.entries() > 0:
		o.Protection["view_restriction"] = "restricted"
	}
	return o, nil
}

func (s *confluence) attachments(ctx context.Context, p page, parent connector.Object) ([]connector.Object, error) {
	if !s.set.attachments || p.blog {
		return nil, nil
	}
	var out []connector.Object
	err := cursored(ctx, s.cl, "/wiki/api/v2/pages/"+url.PathEscape(p.ID)+"/attachments", url.Values{"limit": {"250"}}, func(a attachment) error {
		if a.ID == "" || a.Title == "" {
			return errShape
		}
		o := connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("attachment", p.ID, a.ID), Path: parent.Ref.Path + "/" + label(a.Title),
			Revision: "v" + strconv.Itoa(a.Version.Number)}, Parent: parent.Ref.ID, Kind: "file", Name: label(a.Title), Size: a.Size, MediaType: a.MediaType,
			Modified: a.Version.Created, State: connector.StatePresent}
		if a.Size > s.set.maxFile {
			o.State, o.StateNote = connector.StateUnsupported, "too large: larger than max_file_bytes"
		}
		out = append(out, o)
		return nil
	})
	return out, err
}

// Discover lists the site, its spaces, pages with their attachments and blog
// posts. A page that the account may not view is not listed by Confluence at
// all.
func (s *confluence) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	spaces, err := s.spaces(ctx, scope)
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
		if err := send(connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("site"), Path: "confluence"}, Kind: "site", Name: "confluence", State: connector.StatePresent}); err != nil {
			return err
		}
		if s.set.site == "" {
			// Listed whatever the scope: the gap needs a place.
			if err := emit(s.unprobed()); err != nil {
				return err
			}
		}
	}
	for _, sp := range spaces {
		// The checkpoint is the key of the last space that is done.
		if cursor != "" && sp.Key <= cursor {
			continue
		}
		o := s.spaceObject(sp)
		pages, err := s.pages(ctx, sp)
		if errors.Is(err, connector.ErrDenied) {
			o.State, o.StateNote, pages, err = connector.StateDenied, "the account may not read the space", nil, nil
		}
		if err != nil {
			return err
		}
		if err := send(o); err != nil {
			return err
		}
		for _, p := range pages {
			po, err := s.pageObject(ctx, sp, p)
			if err != nil {
				return err
			}
			if err := send(po); err != nil {
				return err
			}
			files, err := s.attachments(ctx, p, po)
			if errors.Is(err, connector.ErrDenied) {
				files, err = nil, nil
			}
			if err != nil {
				return err
			}
			for _, a := range files {
				if err := send(a); err != nil {
					return err
				}
			}
		}
		if err := checkpoint(sp.Key); err != nil {
			return err
		}
	}
	return nil
}

// Estimate counts spaces; Confluence has no cheap count of pages.
func (s *confluence) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	spaces, err := s.spaces(ctx, scope)
	n := int64(len(spaces))
	return connector.Estimate{Objects: n, Requests: 1 + 3*n}, err
}

// OpenObject streams the text of a page with its comments, or an attachment.
func (s *confluence) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	limit := s.set.maxFile
	if plan.MaxBytes > 0 {
		limit = min(limit, plan.MaxBytes)
	}
	parts, ok := s.parseID(ref.ID)
	switch {
	case ok && parts[0] == "attachment" && len(parts) == 3:
		body, err := s.cl.content(ctx, "/wiki/rest/api/content/"+url.PathEscape(parts[1])+"/child/attachment/"+url.PathEscape(parts[2])+"/download", nil, limit)
		return body, connector.ObjectVersion{Revision: ref.Revision, MediaType: "application/octet-stream"}, err
	case ok && parts[0] == "page" && len(parts) == 2:
	default:
		return nil, zero, errors.New("atlassian: not a reference to a page or attachment of this site")
	}
	var p page
	q := url.Values{"body-format": {"storage"}}
	blog := false
	err := s.cl.get(ctx, "/wiki/api/v2/pages/"+url.PathEscape(parts[1]), q, &p)
	if errors.Is(err, connector.ErrNotFound) {
		blog = true
		err = s.cl.get(ctx, "/wiki/api/v2/blogposts/"+url.PathEscape(parts[1]), q, &p)
	}
	if err != nil {
		return nil, zero, err
	}
	if p.Body.Storage.Value == nil {
		return nil, zero, fmt.Errorf("%w (body.storage.value)", errShape)
	}
	var out strings.Builder
	out.WriteString(p.Title + "\n" + plain(*p.Body.Storage.Value) + "\n")
	kind := "pages"
	if blog {
		kind = "blogposts"
	}
	for _, comments := range []string{"footer-comments", "inline-comments"} {
		err := cursored(ctx, s.cl, "/wiki/api/v2/"+kind+"/"+url.PathEscape(parts[1])+"/"+comments, url.Values{"body-format": {"storage"}, "limit": {"250"}}, func(c page) error {
			if v := c.Body.Storage.Value; v != nil && int64(out.Len()) < limit {
				out.WriteString(plain(*v) + "\n")
			}
			return nil
		})
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
			s.note("some comments could not be read and were not inspected")
		} else if err != nil {
			return nil, zero, err
		}
	}
	v := out.String()
	if int64(len(v)) > limit {
		v = strings.ToValidUTF8(v[:limit], "")
	}
	return io.NopCloser(strings.NewReader(v)), connector.ObjectVersion{Revision: ref.Revision, Size: int64(len(v)), MediaType: "text/plain"}, nil
}

type spacePermission struct {
	ID        string `json:"id"`
	Principal struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"principal"`
	Operation struct {
		Key    string `json:"key"`
		Target string `json:"targetType"`
	} `json:"operation"`
}

func (s *confluence) spacePermissions(ctx context.Context, spaceID string) ([]spacePermission, error) {
	var out []spacePermission
	err := cursored(ctx, s.cl, "/wiki/api/v2/spaces/"+url.PathEscape(spaceID)+"/permissions", url.Values{"limit": {"250"}}, func(p spacePermission) error {
		if p.ID == "" || p.Principal.Type == "" || p.Operation.Key == "" || p.Operation.Target == "" {
			return fmt.Errorf("%w (space permission)", errShape)
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

var restrictedView = []string{"restricted-view"}

// principalOf emits whom a space permission names.
func (s *confluence) principalOf(ctx context.Context, f *facts, sp string, names map[string]string, kind, id string) (string, error) {
	switch kind {
	case "user":
		return f.person(id)
	case "group":
		name := names[id]
		if name == "" {
			name = id
		}
		return s.group(ctx, f, id, name)
	case "anonymous":
		// Not a type that the description names; taken if a site sends it.
		f.seen["anonymous-listed|"+sp] = true
		return f.anyone()
	}
	return f.unknown("atl:other:"+kind+":"+id, "A "+label(kind)+" that datactl cannot list")
}

func (s *confluence) groupNames(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	err := numbered(ctx, s.cl, "/wiki/rest/api/group", nil, "start", "limit", "results", func(g struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}) error {
		out[g.ID] = g.Name
		return nil
	})
	if errors.Is(err, connector.ErrDenied) {
		s.note("group names could not be listed; groups are shown by their IDs")
		err = nil
	}
	return out, err
}

func (s *confluence) spaceAccess(ctx context.Context, f *facts, names map[string]string, sp space) error {
	object := s.id("space", sp.ID)
	list, err := s.spacePermissions(ctx, sp.ID)
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		return f.gap(object, "", "the permissions of the space could not be read")
	}
	if err != nil {
		return err
	}
	for _, p := range list {
		// Only what says who reads, writes or administers content is kept.
		var actions []string
		switch op, target := p.Operation.Key, p.Operation.Target; {
		case op == "read" && target == "space":
			actions = []string{"list", "read"}
		case op == "create" || op == "delete" || op == "update":
			actions = []string{"write"}
		case op == "administer" && target == "space":
			actions = []string{"admin"}
		default:
			continue
		}
		who, err := s.principalOf(ctx, f, sp.ID, names, p.Principal.Type, p.Principal.ID)
		if err != nil {
			return err
		}
		ref := changeRef{Version: 1, Op: "space", Space: sp.Key, SpaceID: sp.ID, Permission: p.ID}.String()
		if err := f.grant(object, who, "space permission "+p.Operation.Key+" "+p.Operation.Target, actions, true, ref); err != nil {
			return err
		}
	}
	return nil
}

// publicSpace asks whether the space, or one page of it, is shown without
// signing in. Restrictions of pages still narrow what that opens.
func (s *confluence) publicSpace(ctx context.Context, f *facts, sp space, page string) error {
	asks := []ask{{path: "/wiki/api/v2/spaces/" + url.PathEscape(sp.ID), id: sp.ID}}
	if page != "" {
		asks = append(asks, ask{path: "/wiki/api/v2/pages/" + url.PathEscape(page), id: page})
	}
	ok, err := s.siteProved(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return f.gap(s.id("space", sp.ID), "", otherSite)
	}
	got, err := s.cl.public(ctx, s.set.site, asks...)
	switch {
	case err != nil:
		return err
	case got == unsure:
		return f.gap(s.id("space", sp.ID), "", unsureReason)
	case got == refused:
		return nil
	}
	if !f.seen["anonymous-listed|"+sp.ID] {
		s.note("the space " + label(sp.Key) + " is read without signing in, although its listed permissions name nobody anonymous")
	}
	return f.open(s.id("space", sp.ID))
}

// pageAccess emits who is on the allow list of a page and says whether it has
// one.
func (s *confluence) pageAccess(ctx context.Context, f *facts, pageID string) (bool, error) {
	object := s.id("page", pageID)
	r, err := s.restrictionOf(ctx, pageID)
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		return false, f.gap(object, "", "the restrictions of the page could not be read")
	}
	if err != nil {
		return false, err
	}
	// Removing the last entry would open the page to the whole space, so it is
	// never offered.
	ref := func(user, group string) string {
		if r.entries() < 2 {
			return ""
		}
		return changeRef{Version: 1, Op: "restriction", Page: pageID, User: user, Group: group}.String()
	}
	for _, m := range r.Users {
		if err := f.principal(m.principal()); err != nil {
			return false, err
		}
		if err := f.grant(object, userID(m.ID), viewRestriction, restrictedView, false, ref(m.ID, "")); err != nil {
			return false, err
		}
	}
	for _, g := range r.Groups {
		who, err := s.group(ctx, f, g.ID, g.Name)
		if err != nil {
			return false, err
		}
		if err := f.grant(object, who, viewRestriction, restrictedView, false, ref("", g.ID)); err != nil {
			return false, err
		}
	}
	return r.entries() > 0, nil
}

const viewRestriction = "view restriction"

// ReadAccess emits who holds permissions on each space and who is on the allow
// list of each restricted page.
func (s *confluence) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	f := &facts{emit: emit, account: s.set.cloud, seen: map[string]bool{}}
	spaces, err := s.spaces(ctx, scope)
	if err != nil {
		return err
	}
	names, err := s.groupNames(ctx)
	if err != nil {
		return err
	}
	if s.set.site == "" {
		if err := f.gap(s.unprobed().Ref.ID, "", noSite); err != nil {
			return err
		}
	}
	for _, sp := range spaces {
		if err := s.spaceAccess(ctx, f, names, sp); err != nil {
			return err
		}
		pages, err := s.pages(ctx, sp)
		if errors.Is(err, connector.ErrDenied) {
			if err := f.gap(s.id("space", sp.ID), "", "the pages of the space could not be listed"); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		open := "" // a page without a restriction of its own, to ask for
		for _, p := range pages {
			restricted, err := s.pageAccess(ctx, f, p.ID)
			if err != nil {
				return err
			}
			if !restricted && !p.blog && open == "" {
				open = p.ID
			}
			// What a folder or another container above a page restricts is not
			// read, so who reads the page is not known for sure.
			if p.ParentType != "" && p.ParentType != "page" {
				if err := f.gap(s.id("page", p.ID), "", "the page is inside a "+label(p.ParentType)+", whose restrictions are not read"); err != nil {
					return err
				}
			}
		}
		if sp.Status != "archived" && s.set.site != "" {
			if err := s.publicSpace(ctx, f, sp, open); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadObjectAccess reads again the permissions of the spaces and pages that a
// scan of changes named.
func (s *confluence) ReadObjectAccess(ctx context.Context, refs []connector.Ref, emit func(connector.AccessFact) error) error {
	f := &facts{emit: emit, account: s.set.cloud, seen: map[string]bool{}}
	for _, r := range refs {
		parts, ok := s.parseID(r.ID)
		if !ok || len(parts) != 2 || parts[0] != "page" {
			continue
		}
		if _, err := s.pageAccess(ctx, f, parts[1]); err != nil {
			return err
		}
	}
	return nil
}

const deltaPrefix = "atl:1:"

// since reads a delta cursor: the time of the last read.
func since(cursor string, overlap time.Duration) (string, error) {
	v, ok := strings.CutPrefix(cursor, deltaPrefix)
	n, err := strconv.ParseInt(v, 10, 64)
	if !ok || err != nil || n <= 0 {
		return "", fmt.Errorf("atlassian: unreadable delta cursor: %w", connector.ErrCursorExpired)
	}
	return time.Unix(n, 0).Add(-overlap).UTC().Format("2006-01-02 15:04"), nil
}

// ReadDelta reads the pages and blog posts that search says were modified
// since. Deletions, moves without a new version and changes of restrictions or
// permissions are not found by search and wait for a full scan.
func (s *confluence) ReadDelta(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	next := deltaPrefix + strconv.FormatInt(now().Unix(), 10)
	if cursor == "" {
		return next, nil
	}
	from, err := since(cursor, s.set.overlap)
	if err != nil {
		return "", err
	}
	spaces, err := s.spaces(ctx, scope)
	if err != nil {
		return "", err
	}
	byID := map[string]space{}
	for _, sp := range spaces {
		byID[sp.ID] = sp
	}
	roots := map[string]map[string]bool{}
	q := url.Values{"cql": {`type in (page,blogpost) and lastmodified >= "` + from + `" order by lastmodified`}, "limit": {"100"}}
	err = cursored(ctx, s.cl, "/wiki/rest/api/search", q, func(hit struct {
		Content struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"content"`
	}) error {
		id := hit.Content.ID
		if id == "" {
			return errShape
		}
		var p page
		kind := "pages"
		p.blog = hit.Content.Type == "blogpost"
		if p.blog {
			kind = "blogposts"
		}
		err := s.cl.get(ctx, "/wiki/api/v2/"+kind+"/"+url.PathEscape(id), nil, &p)
		if errors.Is(err, connector.ErrNotFound) {
			return emit(connector.Change{Kind: "missing", Object: connector.Object{Ref: connector.Ref{Account: s.set.cloud, ID: s.id("page", id)}}})
		}
		if err != nil {
			return err
		}
		sp, ok := byID[p.SpaceID]
		if !ok {
			return nil
		}
		if roots[sp.ID] == nil {
			if roots[sp.ID], err = s.roots(ctx, sp.ID); err != nil {
				return err
			}
		}
		if err := placed(p, roots[sp.ID]); err != nil {
			return err
		}
		o, err := s.pageObject(ctx, sp, p)
		if err != nil {
			return err
		}
		if !inScope(scope, o) {
			return nil
		}
		if err := emit(connector.Change{Kind: "upsert", Object: o}); err != nil {
			return err
		}
		files, err := s.attachments(ctx, p, o)
		if err != nil && !errors.Is(err, connector.ErrDenied) {
			return err
		}
		for _, a := range files {
			if err := emit(connector.Change{Kind: "upsert", Object: a}); err != nil {
				return err
			}
		}
		return nil
	})
	return next, err
}
