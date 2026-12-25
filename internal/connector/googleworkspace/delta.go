package googleworkspace

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const deltaPrefix = "gwsd1:"

// noPosition marks a unit of which no position could be taken, because it
// could not be read.
const noPosition = "-"

func encodeDelta(tokens map[string]string) string {
	b, _ := json.Marshal(tokens)
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	return deltaPrefix + base64.RawURLEncoding.EncodeToString(z.Bytes())
}

func decodeDelta(v string) (map[string]string, error) {
	bad := fmt.Errorf("googleworkspace: unreadable change cursor: %w", connector.ErrCursorExpired)
	body, ok := strings.CutPrefix(v, deltaPrefix)
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if !ok || err != nil {
		return nil, bad
	}
	r, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, bad
	}
	b, err := io.ReadAll(io.LimitReader(r, maxJSON))
	if err != nil {
		return nil, bad
	}
	var out map[string]string
	if json.Unmarshal(b, &out) != nil {
		return nil, bad
	}
	return out, nil
}

// ReadDelta reads what changed since a cursor: one Drive change feed per
// shared drive, one per person for their My Drive, and Gmail history per
// mailbox. With an empty cursor it reports nothing and returns the current
// position of each. A person or drive that the cursor does not know needs a
// full listing and ends in ErrCursorExpired, as does a position that Google no
// longer keeps and a change of a shared drive itself.
func (s *session) ReadDelta(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Change) error) (string, error) {
	var old map[string]string
	if cur != "" {
		var err error
		if old, err = decodeDelta(cur); err != nil {
			return "", err
		}
	}
	us, err := s.units(ctx, scope)
	if err != nil {
		return "", err
	}
	next := map[string]string{}
	denied := func(u unit, state connector.ObjectState, note string) error {
		if cur == "" {
			return nil
		}
		o := s.root(u)
		o.State, o.StateNote = state, note
		return emit(connector.Change{Kind: "upsert", Object: o})
	}
	for _, u := range us {
		tok, known := old[u.key]
		if u.note != "" {
			next[u.key] = noPosition
			if known {
				next[u.key] = tok
			}
			if err := denied(u, connector.StateDenied, u.note); err != nil {
				return "", err
			}
			continue
		}
		if cur != "" && !known {
			return "", fmt.Errorf("googleworkspace: %s is new in the scope and needs a full listing: %w", u.label(), connector.ErrCursorExpired)
		}
		var after string
		switch {
		case cur == "" || tok == noPosition:
			after, err = s.startToken(ctx, u)
			if err == nil && cur != "" {
				return "", fmt.Errorf("googleworkspace: %s can be read again and needs a full listing: %w", u.label(), connector.ErrCursorExpired)
			}
		case u.kind() == 'm':
			after, err = s.mailChanges(ctx, u, tok, emit)
		default:
			after, err = s.driveChanges(ctx, scope, u, tok, emit)
		}
		if err != nil {
			state, note, ok := stateFor(err)
			if !ok || state == connector.StateThrottled {
				return "", err
			}
			// One person's lost access does not stop the others; the position is
			// kept and nothing is called deleted.
			if err := denied(u, state, note); err != nil {
				return "", err
			}
			after = tok
			if cur == "" {
				after = noPosition
			}
		}
		next[u.key] = after
	}
	// A person who left the scope is excluded, not deleted. A shared drive
	// that left is for the next full listing to judge.
	var gone []string
	for k := range old {
		if k[0] != 'd' && !slices.ContainsFunc(us, func(u unit) bool { return u.key == k }) {
			gone = append(gone, k)
		}
	}
	slices.Sort(gone)
	for _, k := range gone {
		if err := denied(unit{key: k, email: k[2:]}, connector.StateExcluded, "no longer in scope or no longer listed; nothing was read"); err != nil {
			return "", err
		}
	}
	return encodeDelta(next), nil
}

func (s *session) startToken(ctx context.Context, u unit) (string, error) {
	if u.kind() == 'm' {
		var p struct {
			HistoryID string `json:"historyId"`
		}
		err := s.getJSON(ctx, "GetProfile", s.mail(u.email, "/profile", nil), &p)
		return p.HistoryID, err
	}
	q := url.Values{"supportsAllDrives": {"true"}}
	if u.kind() == 'd' {
		q.Set("driveId", u.drive.ID)
	}
	var t struct {
		Token string `json:"startPageToken"`
	}
	err := s.getJSON(ctx, "GetStartPageToken", call{base: apiBases.drive, path: "/drive/v3/changes/startPageToken", query: q, subject: u.email, scope: s.driveScope(), why: forPerson}, &t)
	return t.Token, err
}

// expired recognises a position that the service no longer accepts.
func expired(err error) bool {
	var h httpError
	return errors.As(err, &h) && (h.status == 404 || h.status == 410 || h.status == 400)
}

// driveChanges reads one change feed. What the feed calls removed, without the
// file, is deleted or out of this account's sight; Google does not say which.
// It is reported as missing, and the next full listing decides.
func (s *session) driveChanges(ctx context.Context, scope connector.Scope, u unit, tok string, emit func(connector.Change) error) (string, error) {
	var changed []file
	var next string
	for n := 0; ; n++ {
		if n >= 100000 {
			return "", errors.New("googleworkspace ListChanges: too many pages")
		}
		q := url.Values{"pageToken": {tok}, "pageSize": {strconv.Itoa(s.set.pageSize)}, "includeRemoved": {"true"}, "includeCorpusRemovals": {"true"}, "supportsAllDrives": {"true"},
			"fields": {"nextPageToken,newStartPageToken,changes(fileId,removed,changeType,file(" + s.fileFieldList() + "))"}}
		if u.kind() == 'd' {
			q.Set("driveId", u.drive.ID)
			q.Set("includeItemsFromAllDrives", "true")
		} else {
			q.Set("restrictToMyDrive", "true")
		}
		var page struct {
			Next  string `json:"nextPageToken"`
			Start string `json:"newStartPageToken"`
			Items []struct {
				Type   string `json:"changeType"`
				FileID string `json:"fileId"`
				File   *file  `json:"file"`
			} `json:"changes"`
		}
		if err := s.getJSON(ctx, "ListChanges", call{base: apiBases.drive, path: "/drive/v3/changes", query: q, subject: u.email, scope: s.driveScope(), why: forPerson}, &page); err != nil {
			if expired(err) {
				return "", fmt.Errorf("googleworkspace: the change position is no longer valid: %w", connector.ErrCursorExpired)
			}
			return "", err
		}
		for _, c := range page.Items {
			switch {
			case c.Type == "drive" && u.kind() == 'd':
				// Who is a member decides who reads everything in the drive.
				return "", fmt.Errorf("googleworkspace: a shared drive itself changed, its members or settings: %w", connector.ErrCursorExpired)
			case c.Type == "drive":
			case c.File == nil:
				if c.FileID != "" {
					if err := emit(connector.Change{Kind: "missing", Object: connector.Object{Ref: connector.Ref{ID: s.fileID(c.FileID)}}}); err != nil {
						return "", err
					}
				}
			case u.kind() == 'u' && (len(c.File.Owners) == 0 || !strings.EqualFold(c.File.Owners[0].Email, u.email)):
				// listed where its owner is
			case u.kind() == 'd' && c.File.DriveID != u.drive.ID:
				// moved out of the drive; where it went reports it
			default:
				changed = append(changed, *c.File)
			}
		}
		if page.Next != "" && page.Next != tok {
			tok = page.Next
			continue
		}
		if page.Start == "" {
			return "", errors.New("googleworkspace ListChanges: the answer has neither a next page nor a new start token")
		}
		next = page.Start
		break
	}
	if len(changed) == 0 {
		return next, nil
	}
	_, folders, err := s.folders(ctx, u)
	if err != nil {
		return "", err
	}
	isFolder := func(f file) int {
		if f.MimeType == mimeFolder {
			return 0
		}
		return 1
	}
	// Parents first, so that what is new finds its folder.
	var dirs []file
	for _, f := range changed {
		if f.MimeType == mimeFolder {
			dirs = append(dirs, f)
		}
	}
	ordered := parentsFirst(dirs)
	for _, f := range changed {
		if isFolder(f) == 1 {
			ordered = append(ordered, f)
		}
	}
	for _, f := range ordered {
		o := s.object(u, f, folders)
		if ok, _ := scope.Match(u.path() + "/" + f.Name); !ok {
			continue
		}
		if err := emit(connector.Change{Kind: "upsert", Object: o}); err != nil {
			return "", err
		}
	}
	return next, nil
}

func (s *session) mailChanges(ctx context.Context, u unit, start string, emit func(connector.Change) error) (string, error) {
	latest := start
	deleted := map[string]bool{}
	var order []string
	seen := map[string]bool{}
	note := func(id string) {
		if !seen[id] {
			seen[id] = true
			order = append(order, id)
		}
	}
	q := url.Values{"startHistoryId": {start}, "maxResults": {"500"}}
	err := pages(ctx, "ListHistory", q, func(q url.Values) (string, error) {
		type ref struct {
			Message struct {
				ID string `json:"id"`
			} `json:"message"`
		}
		var page struct {
			History []struct {
				Added         []ref `json:"messagesAdded"`
				Deleted       []ref `json:"messagesDeleted"`
				LabelsAdded   []ref `json:"labelsAdded"`
				LabelsRemoved []ref `json:"labelsRemoved"`
			} `json:"history"`
			HistoryID string `json:"historyId"`
			Next      string `json:"nextPageToken"`
		}
		if err := s.getJSON(ctx, "ListHistory", s.mail(u.email, "/history", q), &page); err != nil {
			return "", err
		}
		for _, h := range page.History {
			for _, r := range slices.Concat(h.Added, h.LabelsAdded, h.LabelsRemoved) {
				note(r.Message.ID)
			}
			for _, r := range h.Deleted {
				note(r.Message.ID)
				deleted[r.Message.ID] = true
			}
		}
		if page.HistoryID != "" {
			latest = page.HistoryID
		}
		return page.Next, nil
	})
	if err != nil {
		if expired(err) {
			return "", fmt.Errorf("googleworkspace: the mail history no longer reaches back far enough: %w", connector.ErrCursorExpired)
		}
		return "", err
	}
	for _, id := range order {
		gone := connector.Change{Kind: "delete", Object: connector.Object{Ref: connector.Ref{Account: u.email, Namespace: u.email, ID: s.id("mail", u.email, id)}, Kind: "message", State: connector.StateDeleted}}
		if deleted[id] {
			if err := emit(gone); err != nil {
				return "", err
			}
			continue
		}
		o, err := s.message(ctx, u.email, id)
		switch {
		case errors.Is(err, connector.ErrNotFound):
			err = emit(gone)
		case err == nil:
			err = emit(connector.Change{Kind: "upsert", Object: o})
		}
		if err != nil {
			return "", err
		}
	}
	return latest, nil
}
