package microsoft365

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	cursorPrefix = "m365:1:"
	itemSelect   = "id,name,size,eTag,cTag,file,folder,root,deleted,package,malware,parentReference,publication,createdDateTime,lastModifiedDateTime,webUrl,createdBy"
	maxDepth     = 64
)

// The phases of a listing, in order.
const (
	phaseSites = iota + 1
	phaseDrives
	phaseTeams
	phaseMail
)

// position is the resume point: everything before (Phase, Owner, Sub) is done,
// and Next is the address of the next page inside it. Owners are visited in ID
// order.
type position struct {
	Phase int    `json:"p"`
	Owner string `json:"o,omitempty"`
	Sub   string `json:"s,omitempty"`
	Next  string `json:"n,omitempty"`
}

func parseCursor(c string) (position, error) {
	var p position
	if c == "" {
		return p, nil
	}
	bad := errors.New("microsoft365: unreadable discovery cursor; start a full listing")
	body, ok := strings.CutPrefix(c, cursorPrefix)
	if !ok || len(body) > 64<<10 {
		return p, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, &p) != nil {
		return position{}, bad
	}
	return p, nil
}

func (p position) String() string {
	b, _ := json.Marshal(p)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// before reports a unit that an earlier attempt finished.
func (p position) before(phase int, owner, sub string) bool {
	if phase != p.Phase {
		return phase < p.Phase
	}
	if owner != p.Owner {
		return owner < p.Owner
	}
	return sub < p.Sub
}

type walk struct {
	s          *session
	ctx        context.Context
	scope      connector.Scope
	from       position
	emit       func(connector.Object) error
	checkpoint func(string) error
}

// send emits an object that is in scope, and a container that could hold one.
func (w *walk) send(o connector.Object) error {
	if ok, _ := w.scope.Match(o.Ref.Path); !ok {
		switch o.Kind {
		case "site", "onedrive", "drive", "folder", "team", "channel", "mailbox":
			if !w.scope.MayContain(o.Ref.Path) {
				return nil
			}
		default:
			return nil
		}
	}
	o.Ref.Account = w.s.set.tenant
	if o.State == "" {
		o.State = connector.StatePresent
	}
	return w.emit(o)
}

// resume returns the address inside a unit where an earlier attempt stopped.
func (w *walk) resume(phase int, owner, sub string) string {
	if w.from.Phase != phase || w.from.Owner != owner || w.from.Sub != sub || w.from.Next == "" {
		return ""
	}
	next, err := w.s.link(w.from.Next)
	if err != nil {
		return ""
	}
	return next
}

// Discover lists sites with their libraries and lists, OneDrives, teams and
// mailboxes. A container that refuses is emitted with its state: nothing is
// left out without a trace.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	from, err := parseCursor(cursor)
	if err != nil {
		return err
	}
	w := &walk{s: s, ctx: ctx, scope: scope, from: from, emit: emit, checkpoint: checkpoint}
	if s.set.sharepoint {
		if err := w.sites(); err != nil {
			return err
		}
	}
	if s.set.onedrive {
		if err := w.oneDrives(); err != nil {
			return err
		}
	}
	if s.set.teams {
		if err := w.teams(); err != nil {
			return err
		}
	}
	if s.set.mail {
		return w.mail()
	}
	return nil
}

// refused turns a refusal of one container into its state. Anything else stops
// the listing, so that nothing is taken for gone.
func refused(err error) (connector.ObjectState, string, error) {
	switch {
	case errors.Is(err, connector.ErrDenied):
		return connector.StateDenied, "the application is not allowed to read it", nil
	case errors.Is(err, connector.ErrNotFound):
		return connector.StateDenied, "not found: it is gone, or the application may not see it", nil
	case errors.Is(err, ErrThrottled):
		return connector.StateThrottled, "Graph kept refusing for load; retry later", nil
	}
	return "", "", err
}

type siteEntry struct {
	site
	// key names the site in the inventory: the ID, or what the settings call a
	// site that they name by address, which stays the same when Graph refuses
	// to say which ID is behind it.
	key   string
	state connector.ObjectState
	note  string
}

// siteList returns the sites in ID order: those of the sites setting, or all
// sites of the tenant with getAllSites, which lists what search hides.
func (s *session) siteList(ctx context.Context) ([]siteEntry, error) {
	var out []siteEntry
	if len(s.set.sites) > 0 {
		for _, ref := range s.set.sites {
			var x site
			address := s.url(nil, "sites", ref)
			if host, p, ok := strings.Cut(ref, ":/"); ok {
				segments := []string{"sites", host + ":"}
				segments = append(segments, strings.Split(strings.Trim(p, "/"), "/")...)
				address = s.url(nil, segments...)
			}
			if err := s.get(ctx, "get site", address, &x); err != nil {
				state, note, err := refused(err)
				if err != nil {
					return nil, err
				}
				// Named as when it could be read, so that paths and scopes hold.
				out = append(out, siteEntry{site: site{ID: ref, Name: ref[strings.LastIndexByte(ref, '/')+1:]}, key: siteKey(ref, ref), state: state, note: note})
				continue
			}
			out = append(out, siteEntry{site: x, key: siteKey(ref, x.ID)})
		}
	} else {
		found, err := all[site](ctx, s, "getAllSites", s.url(nil, "sites", "getAllSites"))
		if err != nil {
			return nil, err
		}
		for _, x := range found {
			if x.Personal {
				continue // OneDrive sites are read through their owners
			}
			out = append(out, siteEntry{site: x, key: x.ID})
		}
	}
	slices.SortFunc(out, func(a, b siteEntry) int { return strings.Compare(a.ID, b.ID) })
	return slices.CompactFunc(out, func(a, b siteEntry) bool { return a.ID == b.ID }), nil
}

// siteKey is the identity of a configured site in the inventory.
func siteKey(configured, id string) string {
	if strings.Contains(configured, ":/") {
		return strings.ToLower(strings.TrimSuffix(configured, "/"))
	}
	return id
}

func (s *session) sitePath(x site) string {
	name := x.Name
	if name == "" {
		name = x.DisplayName
	}
	if name == "" {
		name = x.ID
	}
	return "sites/" + label(name)
}

func (w *walk) sites() error {
	list, err := w.s.siteList(w.ctx)
	if err != nil {
		return err
	}
	for _, x := range list {
		if w.from.before(phaseSites, x.ID, "") && w.from.Owner != x.ID {
			continue
		}
		if err := w.site(x); err != nil {
			return err
		}
		if err := w.checkpoint(position{Phase: phaseSites, Owner: x.ID, Sub: "\U0010FFFF"}.String()); err != nil {
			return err
		}
	}
	return nil
}

func (w *walk) site(x siteEntry) error {
	s := w.s
	p := s.sitePath(x.site)
	if !w.scope.MayContain(p) {
		return nil
	}
	obj := connector.Object{Ref: connector.Ref{Namespace: x.ID, ID: s.id("site", x.key), Path: p}, Kind: "site", Name: label(x.DisplayName), State: x.state, StateNote: x.note,
		Attributes: map[string]string{"web_url": x.WebURL}}
	if x.DisplayName == "" {
		obj.Name = path.Base(p)
	}
	var drives []drive
	if x.state == "" {
		var err error
		if drives, err = all[drive](w.ctx, s, "list drives", s.url(nil, "sites", x.ID, "drives")); err != nil {
			if obj.State, obj.StateNote, err = refused(err); err != nil {
				return err
			}
		}
	}
	var lists []list
	if s.set.lists && x.state == "" {
		var err error
		if lists, err = all[list](w.ctx, s, "list lists", s.url(url.Values{"$select": {"id,name,displayName,webUrl,list"}}, "sites", x.ID, "lists")); err != nil {
			state, _, err := refused(err)
			if err != nil {
				return err
			}
			obj.Attributes["lists"] = "unknown: " + string(state)
		}
	}
	if err := w.send(obj); err != nil {
		return err
	}
	slices.SortFunc(drives, func(a, b drive) int { return strings.Compare(a.ID, b.ID) })
	for _, d := range drives {
		if w.from.before(phaseSites, x.ID, "d/"+d.ID) {
			continue
		}
		if err := w.drive(phaseSites, x.ID, x.ID, d, p+"/"+label(d.Name), s.id("site", x.key)); err != nil {
			return err
		}
	}
	slices.SortFunc(lists, func(a, b list) int { return strings.Compare(a.ID, b.ID) })
	for _, l := range lists {
		if l.List.Hidden || l.List.Template == "documentLibrary" || w.from.before(phaseSites, x.ID, "l/"+l.ID) {
			continue
		}
		if err := w.list(x.ID, l, p, s.id("site", x.key)); err != nil {
			return err
		}
	}
	return nil
}

func (w *walk) list(siteID string, l list, sitePath, parent string) error {
	s := w.s
	o := connector.Object{Ref: connector.Ref{Namespace: siteID, ID: s.id("list", siteID, l.ID), Path: sitePath + "/lists/" + label(l.DisplayName)},
		Parent: parent, Kind: "table", Name: label(l.DisplayName), Attributes: map[string]string{"web_url": l.WebURL}}
	columns, err := all[column](w.ctx, s, "list columns", s.url(nil, "sites", siteID, "lists", l.ID, "columns"))
	if err != nil {
		if o.State, o.StateNote, err = refused(err); err != nil {
			return err
		}
	}
	for _, c := range columns {
		if !c.Hidden && len(o.Columns) < 512 {
			o.Columns = append(o.Columns, connector.Column{Name: c.Name, Type: "text", Nullable: true})
		}
	}
	return w.send(o)
}

// drive lists one drive with the delta query, which the documentation gives as
// the only listing that cannot miss items while people write.
func (w *walk) drive(phase int, owner, siteID string, d drive, p, parent string) error {
	s := w.s
	root := connector.Object{Ref: connector.Ref{Namespace: d.ID, ID: s.id("drive", siteID, d.ID), Path: p}, Parent: parent, Kind: "drive", Name: label(d.Name),
		Attributes: map[string]string{"web_url": d.WebURL, "drive_type": d.Type}}
	if !w.scope.MayContain(p) {
		return nil
	}
	sub := "d/" + d.ID
	address := w.resume(phase, owner, sub)
	if address == "" {
		address = s.url(url.Values{"$select": {itemSelect}}, "drives", d.ID, "root", "delta")
	}
	tree := newTree(s, d.ID, siteID, p)
	sentRoot, count, restarted := false, 0, false
	for pages := 0; ; pages++ {
		if pages > maxPages {
			return errors.New("microsoft365 delta: too many pages")
		}
		var pg page[driveItem]
		if err := s.call(w.ctx, "delta", request{method: http.MethodGet, url: address}, &pg); err != nil {
			// The documented answer to a token that is too old is a fresh
			// enumeration.
			if errors.Is(err, connector.ErrCursorExpired) && !restarted {
				restarted, sentRoot, count = true, false, 0
				address = s.url(url.Values{"$select": {itemSelect}}, "drives", d.ID, "root", "delta")
				tree = newTree(s, d.ID, siteID, p)
				continue
			}
			state, note, err := refused(err)
			if err != nil {
				return err
			}
			root.State, root.StateNote = state, note
			return w.send(root)
		}
		if !sentRoot {
			sentRoot = true
			if err := w.send(root); err != nil {
				return err
			}
		}
		items, err := tree.order(w.ctx, pg.Value)
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.item.Deleted != nil || it.item.Root != nil {
				continue
			}
			if count++; count > s.set.maxItems {
				return fmt.Errorf("microsoft365: a drive holds more than max_items_per_drive (%d) items", s.set.maxItems)
			}
			o, err := w.object(&it.item, d.ID, siteID, it.path, p)
			if err != nil {
				return err
			}
			if err := w.send(o); err != nil {
				return err
			}
		}
		if pg.Next == "" {
			return nil
		}
		if address, err = s.link(pg.Next); err != nil {
			return err
		}
		if err := w.checkpoint(position{Phase: phase, Owner: owner, Sub: sub, Next: address}.String()); err != nil {
			return err
		}
	}
}

// object describes one file or folder.
func (w *walk) object(it *driveItem, driveID, siteID, p, root string) (connector.Object, error) {
	s := w.s
	o := connector.Object{Ref: connector.Ref{Namespace: driveID, ID: s.id("item", siteID, driveID, it.ID), Path: p, Revision: it.revision("")},
		Kind: "folder", Name: it.Name, Size: it.Size, Created: it.Created, Modified: it.Modified,
		Parent: s.id("drive", siteID, driveID), Attributes: map[string]string{"web_url": it.WebURL}, Protection: map[string]string{}}
	if pr := it.Parent; pr != nil && pr.ID != "" && path.Dir(p) != root {
		o.Parent = s.id("item", siteID, driveID, pr.ID)
	}
	if it.CreatedBy != nil && it.CreatedBy.User != nil {
		o.Owner = it.CreatedBy.User.ID
	}
	if it.Folder != nil {
		return o, nil
	}
	o.Kind = "file"
	switch {
	case it.File == nil:
		o.State, o.StateNote = connector.StateUnsupported, "not a file, for example a OneNote notebook"
		return o, nil
	case it.Malware != nil:
		o.State, o.StateNote = connector.StateUnsupported, "Microsoft 365 found malware in it; it is not downloaded"
		return o, nil
	}
	o.MediaType = it.File.MimeType
	if h := it.File.Hashes.QuickXor; h != "" {
		o.Digest = "quickxor:" + h
	}
	if it.Publication != nil && it.Publication.Level == "checkout" {
		o.Protection["checkout"] = "checked out"
		o.StateNote = "checked out; others may see the last published version"
	}
	if it.Size > s.set.maxFile {
		o.State, o.StateNote = connector.StateUnsupported, "too large: larger than max_file_bytes"
		return o, nil
	}
	return o, s.labels(w.ctx, &o, driveID, it.ID)
}

func (w *walk) oneDrives() error {
	s := w.s
	people, err := s.people(w.ctx)
	if err != nil {
		return err
	}
	for _, u := range people {
		if w.from.before(phaseDrives, u.ID, "") && w.from.Owner != u.ID {
			continue
		}
		p := "onedrive/" + label(u.UPN)
		if !w.scope.MayContain(p) {
			continue
		}
		// The OneDrive of a person is an object of its own, above its drives,
		// so that it keeps its identity when the drives cannot be listed.
		home := connector.Object{Ref: connector.Ref{Namespace: "user-" + u.ID, ID: s.id("onedrive", u.ID), Path: p}, Kind: "onedrive", Name: label(u.UPN), Owner: u.ID}
		drives, err := all[drive](w.ctx, s, "list drives", s.url(nil, "users", u.ID, "drives"))
		if errors.Is(err, connector.ErrNotFound) {
			continue // no OneDrive was ever set up for this account
		}
		if err != nil {
			if home.State, home.StateNote, err = refused(err); err != nil {
				return err
			}
		}
		if err := w.send(home); err != nil {
			return err
		}
		slices.SortFunc(drives, func(a, b drive) int { return strings.Compare(a.ID, b.ID) })
		for _, d := range drives {
			if w.from.before(phaseDrives, u.ID, "d/"+d.ID) {
				continue
			}
			if err := w.drive(phaseDrives, u.ID, "user-"+u.ID, d, p+"/"+label(d.Name), home.Ref.ID); err != nil {
				return err
			}
		}
		if err := w.checkpoint(position{Phase: phaseDrives, Owner: u.ID, Sub: "\U0010FFFF"}.String()); err != nil {
			return err
		}
	}
	return nil
}

// people lists the accounts whose OneDrive and mailbox are read, in ID order.
func (s *session) people(ctx context.Context) ([]user, error) {
	list, err := all[user](ctx, s, "list users", s.url(url.Values{"$select": {userSelect}, "$top": {"999"}}, "users"))
	if err != nil {
		return nil, err
	}
	if len(s.set.users) > 0 {
		list = slices.DeleteFunc(list, func(u user) bool {
			return !slices.ContainsFunc(s.set.users, func(w string) bool { return strings.EqualFold(w, u.ID) || strings.EqualFold(w, u.UPN) })
		})
	} else {
		list = slices.DeleteFunc(list, func(u user) bool { return u.Type == "Guest" })
	}
	slices.SortFunc(list, func(a, b user) int { return strings.Compare(a.ID, b.ID) })
	return list, nil
}

func (s *session) teamList(ctx context.Context) ([]team, error) {
	list, err := all[team](ctx, s, "list teams", s.url(nil, "teams"))
	slices.SortFunc(list, func(a, b team) int { return strings.Compare(a.ID, b.ID) })
	return list, err
}

func (w *walk) teams() error {
	s := w.s
	teams, err := s.teamList(w.ctx)
	if err != nil {
		return err
	}
	for _, t := range teams {
		if w.from.before(phaseTeams, t.ID, "") && w.from.Owner != t.ID {
			continue
		}
		p := "teams/" + label(t.Name)
		if !w.scope.MayContain(p) {
			continue
		}
		o := connector.Object{Ref: connector.Ref{Namespace: t.ID, ID: s.id("team", t.ID), Path: p}, Kind: "team", Name: label(t.Name)}
		channels, err := all[channel](w.ctx, s, "list channels", s.url(nil, "teams", t.ID, "allChannels"))
		if err != nil {
			if o.State, o.StateNote, err = refused(err); err != nil {
				return err
			}
		}
		if err := w.send(o); err != nil {
			return err
		}
		slices.SortFunc(channels, func(a, b channel) int { return strings.Compare(a.ID, b.ID) })
		for _, c := range channels {
			if w.from.before(phaseTeams, t.ID, "c/"+c.ID) {
				continue
			}
			if err := w.channel(t, c, p); err != nil {
				return err
			}
		}
		if err := w.checkpoint(position{Phase: phaseTeams, Owner: t.ID, Sub: "\U0010FFFF"}.String()); err != nil {
			return err
		}
	}
	return nil
}

func (w *walk) channel(t team, c channel, teamPath string) error {
	s := w.s
	p := teamPath + "/" + label(c.Name)
	o := connector.Object{Ref: connector.Ref{Namespace: t.ID, ID: s.id("channel", t.ID, c.ID), Path: p}, Parent: s.id("team", t.ID), Kind: "channel", Name: label(c.Name),
		Attributes: map[string]string{"web_url": c.WebURL, "membership": c.Type}}
	var folder driveItem
	if err := s.get(w.ctx, "channel files folder", s.url(nil, "teams", t.ID, "channels", c.ID, "filesFolder"), &folder); err != nil {
		state, _, err := refused(err)
		if err != nil {
			return err
		}
		o.Attributes["files"] = "unknown: " + string(state)
	} else if folder.Parent != nil {
		// The files themselves are listed with the drive of their site.
		o.Attributes["files_drive"], o.Attributes["files_item"] = folder.Parent.DriveID, folder.ID
	}
	if !s.set.messages {
		return w.send(o)
	}
	sub := "c/" + c.ID
	address := w.resume(phaseTeams, t.ID, sub)
	if address == "" {
		address = s.url(url.Values{"$top": {"50"}, "$expand": {"replies"}}, "teams", t.ID, "channels", c.ID, "messages")
	}
	sent := false
	for pages := 0; pages <= maxPages; pages++ {
		var pg page[chatMessage]
		if err := s.call(w.ctx, "channel messages", request{method: http.MethodGet, url: address}, &pg); err != nil {
			if o.State, o.StateNote, err = refused(err); err != nil {
				return err
			}
			return w.send(o)
		}
		if !sent {
			sent = true
			if err := w.send(o); err != nil {
				return err
			}
		}
		for _, m := range pg.Value {
			if err := w.message(t.ID, c.ID, "", m, p); err != nil {
				return err
			}
			for _, r := range m.Replies {
				if err := w.message(t.ID, c.ID, m.ID, r, p); err != nil {
					return err
				}
			}
			if m.RepliesNext != "" {
				next, err := s.link(m.RepliesNext)
				if err != nil {
					return err
				}
				if _, err := each(w.ctx, s, "replies", next, nil, func(r chatMessage) error { return w.message(t.ID, c.ID, m.ID, r, p) }); err != nil {
					return err
				}
			}
		}
		if pg.Next == "" {
			return nil
		}
		var err error
		if address, err = s.link(pg.Next); err != nil {
			return err
		}
		if err := w.checkpoint(position{Phase: phaseTeams, Owner: t.ID, Sub: sub, Next: address}.String()); err != nil {
			return err
		}
	}
	return errors.New("microsoft365 channel messages: too many pages")
}

// message describes a post or a reply. Reactions are not read.
func (w *walk) message(teamID, channelID, replyTo string, m chatMessage, channelPath string) error {
	if m.Deleted != nil || m.Type != "" && m.Type != "message" {
		return nil
	}
	s := w.s
	parts := []string{"chat", channelID, m.ID}
	if replyTo != "" {
		parts = []string{"chat", channelID, replyTo, m.ID}
	}
	name := m.Created.UTC().Format("20060102T150405Z") + "-" + label(m.ID) + ".html"
	return w.send(connector.Object{Ref: connector.Ref{Namespace: teamID, ID: s.id(parts...), Path: channelPath + "/messages/" + name, Revision: m.ETag},
		Parent: s.id("channel", teamID, channelID), Kind: "message", Name: name, Size: int64(len(m.Body.Content)), MediaType: "text/html", Created: m.Created, Modified: m.Modified})
}

var immutableIDs = http.Header{"Prefer": {`IdType="ImmutableId"`}}

func (w *walk) mail() error {
	s := w.s
	people, err := s.people(w.ctx)
	if err != nil {
		return err
	}
	for _, u := range people {
		if w.from.before(phaseMail, u.ID, "") && w.from.Owner != u.ID {
			continue
		}
		p := "mail/" + label(u.UPN)
		if !w.scope.MayContain(p) {
			continue
		}
		o := connector.Object{Ref: connector.Ref{Namespace: u.ID, ID: s.id("mailbox", u.ID), Path: p}, Kind: "mailbox", Name: label(u.UPN), Owner: u.ID}
		folders, err := s.folders(w.ctx, u.ID)
		if errors.Is(err, connector.ErrNotFound) {
			continue // no mailbox
		}
		if err != nil {
			if o.State, o.StateNote, err = refused(err); err != nil {
				return err
			}
		}
		if err := w.send(o); err != nil {
			return err
		}
		for _, f := range folders {
			if w.from.before(phaseMail, u.ID, "f/"+f.ID) {
				continue
			}
			if err := w.folder(u.ID, f, p); err != nil {
				return err
			}
		}
		if err := w.checkpoint(position{Phase: phaseMail, Owner: u.ID, Sub: "\U0010FFFF"}.String()); err != nil {
			return err
		}
	}
	return nil
}

type folderEntry struct {
	mailFolder
	parent, path string
}

// folders walks the folder tree of a mailbox, hidden folders included, and
// returns it in ID order.
func (s *session) folders(ctx context.Context, userID string) ([]folderEntry, error) {
	q := url.Values{"includeHiddenFolders": {"true"}, "$top": {"100"}}
	var out []folderEntry
	var visit func(address, parent, prefix string, depth int) error
	visit = func(address, parent, prefix string, depth int) error {
		list, err := all[mailFolder](ctx, s, "list mail folders", address)
		if err != nil {
			return err
		}
		for _, f := range list {
			if len(out) >= 10_000 || depth > maxDepth {
				return errors.New("microsoft365: a mailbox has more than 10000 folders, or they are nested too deeply")
			}
			p := prefix + label(f.Name)
			out = append(out, folderEntry{f, parent, p})
			if f.Children > 0 {
				if err := visit(s.url(q, "users", userID, "mailFolders", f.ID, "childFolders"), f.ID, p+"/", depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	err := visit(s.url(q, "users", userID, "mailFolders"), "", "", 0)
	slices.SortFunc(out, func(a, b folderEntry) int { return strings.Compare(a.ID, b.ID) })
	return out, err
}

func (w *walk) folder(userID string, f folderEntry, mailboxPath string) error {
	s := w.s
	p := mailboxPath + "/" + f.path
	if !w.scope.MayContain(p) {
		return nil
	}
	o := connector.Object{Ref: connector.Ref{Namespace: userID, ID: s.id("folder", userID, f.ID), Path: p}, Parent: s.id("mailbox", userID), Kind: "folder", Name: label(f.Name)}
	if f.parent != "" {
		o.Parent = s.id("folder", userID, f.parent)
	}
	sub := "f/" + f.ID
	address := w.resume(phaseMail, userID, sub)
	if address == "" {
		address = s.url(url.Values{"$select": {"id,changeKey,receivedDateTime,lastModifiedDateTime"}, "$top": {"100"}}, "users", userID, "mailFolders", f.ID, "messages")
	}
	sent := false
	for pages := 0; pages <= maxPages; pages++ {
		var pg page[mailMessage]
		if err := s.call(w.ctx, "list messages", request{method: http.MethodGet, url: address, header: immutableIDs}, &pg); err != nil {
			if o.State, o.StateNote, err = refused(err); err != nil {
				return err
			}
			return w.send(o)
		}
		if !sent {
			sent = true
			if err := w.send(o); err != nil {
				return err
			}
		}
		for _, m := range pg.Value {
			// The subject is content; the object is named by its date.
			name := m.Received.UTC().Format("20060102T150405Z") + ".eml"
			if err := w.send(connector.Object{Ref: connector.Ref{Namespace: userID, ID: s.id("mail", userID, m.ID), Path: p + "/" + name, Revision: m.ChangeKey},
				Parent: o.Ref.ID, Kind: "message", Name: name, MediaType: "message/rfc822", Created: m.Received, Modified: m.Modified}); err != nil {
				return err
			}
		}
		if pg.Next == "" {
			return nil
		}
		var err error
		if address, err = s.link(pg.Next); err != nil {
			return err
		}
		if err := w.checkpoint(position{Phase: phaseMail, Owner: userID, Sub: sub, Next: address}.String()); err != nil {
			return err
		}
	}
	return errors.New("microsoft365 list messages: too many pages")
}

// Estimate counts the containers. Graph has no cheap count of items.
func (s *session) Estimate(ctx context.Context, _ connector.Scope) (connector.Estimate, error) {
	var e connector.Estimate
	if s.set.sharepoint {
		list, err := s.siteList(ctx)
		if err != nil {
			return e, err
		}
		e.Requests = int64(1 + 3*len(list))
	}
	return e, nil
}
