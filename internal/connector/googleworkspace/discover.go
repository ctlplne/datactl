package googleworkspace

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const cursorPrefix = "gws1:"

// A unit is one thing that is listed on its own: a shared drive, the My Drive
// of a person or a mailbox. Units are visited in key order.
type unit struct {
	key     string // d:<driveId>, m:<email> or u:<email>
	drive   sharedDrive
	email   string // the person acted for
	note    string // why the unit cannot be listed
	members []permission
}

func (u unit) kind() byte { return u.key[0] }

type cursor struct {
	Unit  string `json:"u,omitempty"`
	Token string `json:"t,omitempty"`
	Begun bool   `json:"b,omitempty"`
	Done  bool   `json:"d,omitempty"`
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func parseCursor(v string) (cursor, error) {
	var c cursor
	if v == "" {
		return c, nil
	}
	body, ok := strings.CutPrefix(v, cursorPrefix)
	b, err := base64.RawURLEncoding.DecodeString(body)
	if !ok || err != nil || len(b) > 8192 || json.Unmarshal(b, &c) != nil {
		return cursor{}, errors.New("googleworkspace: unreadable discovery cursor; start a full listing")
	}
	return c, nil
}

// Object IDs. They rest on the identifiers that Google keeps for the life of
// an item, so renames and moves do not change them.
func (s *session) id(parts ...string) string {
	return "gws://" + s.set.customer + "/" + strings.Join(parts, "/")
}
func (s *session) driveID(id string) string      { return s.id("drive", id) }
func (s *session) fileID(id string) string       { return s.id("file", id) }
func (s *session) myDriveID(email string) string { return s.id("mydrive", email) }
func (s *session) mailboxID(email string) string { return s.id("mail", email) }

// unitName is the first segments of the scope path of a unit.
func (u unit) path() string {
	switch u.kind() {
	case 'd':
		return "shared/" + u.drive.Name
	case 'm':
		return "mail/" + u.email
	}
	return "users/" + u.email
}

// label names a unit in errors, which carry no addresses.
func (u unit) label() string {
	switch u.kind() {
	case 'd':
		return "a shared drive"
	case 'm':
		return "a mailbox"
	}
	return "a My Drive"
}

// units lists what there is to read, in key order. Nothing is acted for that
// the scope does not allow.
func (s *session) units(ctx context.Context, scope connector.Scope) ([]unit, error) {
	var out []unit
	people, err := s.scopeUsersList(ctx)
	if err != nil {
		return nil, err
	}
	if s.set.sharedDrives {
		drives, err := s.sharedDriveList(ctx)
		if err != nil {
			return nil, err
		}
		for _, d := range drives {
			u := unit{key: "d:" + d.ID, drive: d}
			if !scope.MayContain(u.path()) {
				continue
			}
			members, err := s.drivePermissions(ctx, d.ID, s.set.admin, true)
			switch {
			case errors.Is(err, connector.ErrDenied):
				u.note = "the administrator cannot read the members of the drive"
			case err != nil:
				return nil, err
			default:
				u.members = members
				if u.email, err = s.reader(ctx, members); err != nil {
					return nil, err
				}
				if u.email == "" {
					u.note = "no person in scope is a member, and datactl does not act for anybody else"
				}
			}
			out = append(out, u)
		}
	}
	blocked := map[string]string{}
	if dir, err := s.directoryUsers(ctx); err == nil {
		blocked = s.unreadable(dir)
	}
	everyone := append(slices.Clone(people), slices.Collect(maps.Keys(blocked))...)
	slices.Sort(everyone)
	for _, kind := range []struct {
		on     bool
		prefix string
	}{{s.set.mail != MailOff, "m:"}, {s.set.myDrive, "u:"}} {
		for _, e := range everyone {
			if u := (unit{key: kind.prefix + e, email: e, note: blocked[e]}); kind.on && scope.MayContain(u.path()) {
				out = append(out, u)
			}
		}
	}
	return out, nil
}

func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	us, err := s.units(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	return connector.Estimate{Requests: int64(len(us))}, nil
}

// Discover emits each shared drive, each My Drive and each mailbox with what
// is in it. A file appears once: in its shared drive, or in the My Drive of
// its owner. A unit that cannot be read is reported with its state, so that
// absence is never read as emptiness.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	start, err := parseCursor(cur)
	if err != nil {
		return err
	}
	us, err := s.units(ctx, scope)
	if err != nil {
		return err
	}
	for _, u := range us {
		var c cursor
		switch {
		case start.Unit != "" && u.key < start.Unit, start.Unit == u.key && start.Done:
			continue
		case start.Unit == u.key:
			c = start
		default:
			c = cursor{Unit: u.key}
		}
		if err := s.discoverUnit(ctx, scope, u, c, emit, checkpoint); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) root(u unit) connector.Object {
	o := connector.Object{State: connector.StatePresent, Attributes: map[string]string{}}
	switch u.kind() {
	case 'd':
		o.Ref = connector.Ref{Namespace: u.drive.ID, ID: s.driveID(u.drive.ID), Path: u.path(), Account: u.email}
		o.Kind, o.Name, o.Created = "drive", u.drive.Name, parseTime(u.drive.Created)
	case 'm':
		o.Ref = connector.Ref{Namespace: u.email, ID: s.mailboxID(u.email), Path: u.path(), Account: u.email}
		o.Kind, o.Name, o.Owner = "mailbox", u.email, u.email
	default:
		o.Ref = connector.Ref{Namespace: u.email, ID: s.myDriveID(u.email), Path: u.path(), Account: u.email}
		o.Kind, o.Name, o.Owner = "drive", "My Drive of "+u.email, u.email
	}
	return o
}

// stateFor turns a failure that concerns one unit into its state. The third
// result is false for failures that stop the run.
func stateFor(err error) (connector.ObjectState, string, bool) {
	switch {
	case errors.Is(err, ErrDelegation):
		return connector.StateDenied, "domain-wide delegation does not grant the needed scope for this person", true
	case errors.Is(err, connector.ErrDenied):
		return connector.StateDenied, "access was refused; it may have been revoked", true
	case errors.Is(err, connector.ErrNotFound):
		return connector.StateDenied, "the service no longer shows it to this account", true
	case errors.Is(err, ErrThrottled):
		return connector.StateThrottled, "Google kept refusing for load; retry later", true
	}
	return "", "", false
}

func (s *session) discoverUnit(ctx context.Context, scope connector.Scope, u unit, c cursor, emit func(connector.Object) error, checkpoint func(string) error) error {
	root := s.root(u)
	done := func() error { return checkpoint(cursor{Unit: u.key, Done: true}.String()) }
	if u.note != "" {
		root.State, root.StateNote = connector.StateDenied, u.note
		if !c.Begun {
			if err := emit(root); err != nil {
				return err
			}
		}
		return done()
	}
	tok := c.Token
	begun := c.Begun
	// Folders are listed whole and reported parents first, before the files, so
	// that every item finds the folder it is in. A resumed listing reports them
	// again, which is harmless.
	var folders []file
	var have map[string]bool
	var first []connector.Object
	var listErr error
	if u.kind() != 'm' {
		if folders, have, listErr = s.folders(ctx, u); listErr == nil {
			for _, f := range folders {
				if ok, _ := scope.Match(u.path() + "/" + f.Name); ok {
					first = append(first, s.object(u, f, have))
				}
			}
		}
	}
	for n := 0; n < 1_000_000; n++ {
		var objs []connector.Object
		var next string
		var err error
		switch {
		case listErr != nil:
			err = listErr
		case u.kind() == 'm':
			objs, next, err = s.mailPage(ctx, scope, u, tok, !begun)
		default:
			objs, next, err = s.filePage(ctx, scope, u, tok, have)
		}
		if err != nil {
			state, note, ok := stateFor(err)
			if !ok {
				return err
			}
			root.State, root.StateNote = state, note
			if !begun {
				if e := emit(root); e != nil {
					return e
				}
			}
			if state == connector.StateThrottled {
				return err
			}
			if begun {
				return err // part of the unit was listed; say so instead of closing it
			}
			return done()
		}
		if !begun {
			if err := emit(root); err != nil {
				return err
			}
			begun = true
		}
		for _, o := range append(first, objs...) {
			if err := emit(o); err != nil {
				return err
			}
		}
		first = nil
		if next == "" {
			return done()
		}
		if next == tok {
			return errors.New("googleworkspace: the service repeated its page token")
		}
		tok = next
		if err := checkpoint(cursor{Unit: u.key, Token: tok, Begun: true}.String()); err != nil {
			return err
		}
	}
	return errors.New("googleworkspace: too many pages")
}

// ownedBy is the search term for what a person owns.
func ownedBy(email string) string { return "'" + strings.ReplaceAll(email, "'", "\\'") + "' in owners" }

// listQuery is the files.list request of a unit; extra narrows it.
func (s *session) listQuery(u unit, fields, extra string) url.Values {
	q := url.Values{"pageSize": {strconv.Itoa(s.set.pageSize)}, "fields": {"nextPageToken,incompleteSearch,files(" + fields + ")"}, "supportsAllDrives": {"true"}}
	var terms []string
	if u.kind() == 'd' {
		q.Set("corpora", "drive")
		q.Set("driveId", u.drive.ID)
		q.Set("includeItemsFromAllDrives", "true")
	} else {
		q.Set("corpora", "user")
		terms = append(terms, ownedBy(u.email))
	}
	if extra != "" {
		terms = append(terms, extra)
	}
	if len(terms) > 0 {
		q.Set("q", strings.Join(terms, " and "))
	}
	return q
}

type filesPage struct {
	Files      []file `json:"files"`
	Next       string `json:"nextPageToken"`
	Incomplete bool   `json:"incompleteSearch"`
}

func (s *session) listFiles(ctx context.Context, u unit, q url.Values) (filesPage, error) {
	var page filesPage
	err := s.getJSON(ctx, "ListFiles", call{base: apiBases.drive, path: "/drive/v3/files", query: q, subject: u.email, scope: s.driveScope(), why: forPerson}, &page)
	if err == nil && page.Incomplete {
		err = fmt.Errorf("googleworkspace ListFiles: %w", connector.ErrIncomplete)
	}
	return page, err
}

func (s *session) fileFieldList() string {
	if s.set.labels {
		return fileFields + ",labelInfo"
	}
	return fileFields
}

// maxFolders bounds the folders of one unit held in memory.
const maxFolders = 500_000

// folders lists every folder of a unit, parents before their children.
func (s *session) folders(ctx context.Context, u unit) ([]file, map[string]bool, error) {
	var all []file
	q := s.listQuery(u, s.fileFieldList(), "mimeType = '"+mimeFolder+"'")
	err := pages(ctx, "ListFiles", q, func(q url.Values) (string, error) {
		page, err := s.listFiles(ctx, u, q)
		if err == nil && len(all)+len(page.Files) > maxFolders {
			err = fmt.Errorf("googleworkspace: more than %d folders in one unit: %w", maxFolders, connector.ErrIncomplete)
		}
		all = append(all, page.Files...)
		return page.Next, err
	})
	if err != nil {
		return nil, nil, err
	}
	have := map[string]bool{}
	for _, f := range all {
		have[f.ID] = true
	}
	return parentsFirst(all), have, nil
}

// parentsFirst orders folders so that each follows its parent.
func parentsFirst(in []file) []file {
	byID := map[string]file{}
	for _, f := range in {
		byID[f.ID] = f
	}
	slices.SortFunc(in, func(a, b file) int { return strings.Compare(a.ID, b.ID) })
	out, done := make([]file, 0, len(in)), map[string]bool{}
	var visit func(f file, depth int)
	visit = func(f file, depth int) {
		if done[f.ID] {
			return
		}
		done[f.ID] = true
		if len(f.Parents) > 0 && depth < 200 {
			if p, ok := byID[f.Parents[0]]; ok {
				visit(p, depth+1)
			}
		}
		out = append(out, f)
	}
	for _, f := range in {
		visit(f, 0)
	}
	return out
}

func (s *session) filePage(ctx context.Context, scope connector.Scope, u unit, tok string, folders map[string]bool) ([]connector.Object, string, error) {
	q := s.listQuery(u, s.fileFieldList(), "mimeType != '"+mimeFolder+"'")
	if tok != "" {
		q.Set("pageToken", tok)
	}
	if ids := s.labelIDs(ctx, u); ids != "" {
		q.Set("includeLabels", ids)
	}
	page, err := s.listFiles(ctx, u, q)
	if err != nil {
		return nil, "", err
	}
	var out []connector.Object
	for _, f := range page.Files {
		if ok, _ := scope.Match(u.path() + "/" + f.Name); !ok {
			continue
		}
		out = append(out, s.object(u, f, folders))
	}
	return out, page.Next, nil
}

func (s *session) object(u unit, f file, folders map[string]bool) connector.Object {
	// The parent is a folder of this unit, or else the drive itself: the root
	// folder of a My Drive is not a listed item, and neither is a folder of
	// somebody else. What is in a unit that is closed thereby stays under it.
	parent := s.myDriveID(u.email)
	if u.kind() == 'd' {
		parent = s.driveID(u.drive.ID)
	}
	if len(f.Parents) > 0 && folders[f.Parents[0]] {
		parent = s.fileID(f.Parents[0])
	}
	ns := u.email
	if u.kind() == 'd' {
		ns = u.drive.ID
	}
	o := connector.Object{
		Ref:    connector.Ref{Account: u.email, Namespace: ns, ID: s.fileID(f.ID), Path: u.path() + "/" + f.Name},
		Parent: parent, Kind: "file", Name: f.Name, Size: size(f.Size), MediaType: f.MimeType,
		Created: parseTime(f.Created), Modified: parseTime(f.Modified), State: connector.StatePresent,
		Attributes: map[string]string{"drive_id": f.ID}, Protection: map[string]string{},
	}
	if len(f.Owners) > 0 {
		o.Owner = strings.ToLower(f.Owners[0].Email)
	}
	switch {
	case f.HeadRevision != "":
		o.Ref.Revision = "rev:" + f.HeadRevision
	case f.Version != "":
		o.Ref.Revision = "version:" + f.Version
	}
	if f.MD5 != "" {
		o.Digest = "md5:" + f.MD5
	}
	if f.Trashed {
		o.Attributes["trashed"] = "true"
	}
	if f.Labels != nil && len(f.Labels.Labels) > 0 {
		ids := make([]string, len(f.Labels.Labels))
		for i, l := range f.Labels.Labels {
			ids[i] = l.ID
		}
		o.Attributes["drive_labels"] = strings.Join(ids, ",")
	}
	blocked := f.Capabilities != nil && f.Capabilities.CanDownload != nil && !*f.Capabilities.CanDownload
	switch {
	case f.MimeType == mimeFolder:
		o.Kind, o.Size = "folder", 0
	case f.MimeType == mimeShortcut:
		// A shortcut is a pointer. Its target is listed where it lives, so it
		// has no size and is never read.
		o.Kind, o.Size = "link", 0
		if f.Shortcut != nil {
			o.Attributes["shortcut_target"] = s.fileID(f.Shortcut.TargetID)
		}
	case blocked:
		o.State, o.StateNote = connector.StateUnsupported, "download is disabled for this file"
		o.Protection["download"] = "disabled"
	case strings.HasPrefix(f.MimeType, mimeNative) && exportAs[f.MimeType] == "":
		o.State, o.StateNote = connector.StateUnsupported, "this Google format has no export"
	case strings.HasPrefix(f.MimeType, mimeNative):
		o.Attributes["export_as"] = exportAs[f.MimeType]
	}
	return o
}

func parseTime(v string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
