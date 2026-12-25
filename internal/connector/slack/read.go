package slack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/version"
)

// OpenObject streams the messages of one day with their replies, or one file.
// Reactions are not read.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	account, err := s.account(ctx)
	if err != nil {
		return nil, zero, err
	}
	parts, ok := parseID(account, ref.ID)
	switch {
	case ok && parts[0] == "day" && len(parts) == 3:
		return s.openDay(ctx, parts[1], parts[2], ref, plan)
	case ok && parts[0] == "file" && len(parts) == 2:
		return s.openFile(ctx, parts[1], plan)
	}
	return nil, zero, errors.New("slack: not a reference to messages or a file of this workspace")
}

func (s *session) openDay(ctx context.Context, channelID, name string, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	start, err := time.Parse(time.DateOnly, name)
	if err != nil {
		return nil, zero, errors.New("slack: not a day")
	}
	limit := s.set.maxFile
	if plan.MaxBytes > 0 {
		limit = min(limit, plan.MaxBytes)
	}
	var messages []message
	var size int64
	full := errors.New("enough")
	err = s.history(ctx, channelID, start, start.AddDate(0, 0, 1), func(m message) error {
		messages = append(messages, m)
		if size += int64(len(m.Text)); size >= limit {
			return full
		}
		return nil
	})
	if err != nil && !errors.Is(err, full) {
		return nil, zero, err
	}
	var b strings.Builder
	line := func(m message) {
		if m.Text != "" && int64(b.Len()) < limit {
			b.WriteString(m.User + ": " + m.Text + "\n")
		}
	}
	// A reply that was also sent to the channel names its parent.
	broadcast := map[string]bool{}
	for _, m := range messages {
		if m.Thread != "" && m.Thread != m.TS {
			broadcast[m.Thread] = true
		}
	}
	// History is newest first.
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		// Such a reply is read with its thread when the parent is of this day.
		if m.Thread != "" && m.Thread != m.TS && slices.ContainsFunc(messages, func(p message) bool { return p.TS == m.Thread }) {
			continue
		}
		line(m)
		if !m.threaded() && !broadcast[m.TS] || int64(b.Len()) >= limit {
			continue
		}
		params := url.Values{"channel": {channelID}, "ts": {m.TS}, "limit": {"200"}}
		err := paged(ctx, s, s.pages("conversations.replies", tier3, params), "messages", func(r message) error {
			if r.TS != m.TS { // the parent is in the answer too
				line(r)
			}
			return nil
		})
		if errors.Is(err, connector.ErrNotFound) || errors.Is(err, connector.ErrDenied) {
			s.unknownThread(channelID, m.TS)
		} else if err != nil {
			return nil, zero, err
		}
	}
	text := b.String()
	if int64(len(text)) > limit {
		text = strings.ToValidUTF8(text[:limit], "")
	}
	return io.NopCloser(strings.NewReader(text)), connector.ObjectVersion{Revision: ref.Revision, Size: int64(len(text)), MediaType: "text/plain"}, nil
}

func (s *session) info(ctx context.Context, fileID string) (file, error) {
	var a struct {
		File file `json:"file"`
	}
	err := s.get(ctx, "files.info", tier4, url.Values{"file": {fileID}}, &a)
	if err == nil && a.File.ID != fileID {
		err = errors.New("slack files.info: the answer is about another file")
	}
	return a.File, err
}

// fileHost checks that a download address is on Slack's file host. The token
// goes nowhere else: Slack's documentation asks for exactly this.
func fileHost(address string) error {
	want, err := url.Parse(hosts.files)
	if err != nil {
		return err
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != want.Scheme || u.Host != want.Host || u.User != nil {
		return errors.New("slack: the file is not on Slack's file host, so it is not fetched")
	}
	return nil
}

func (s *session) openFile(ctx context.Context, fileID string, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	f, err := s.info(ctx, fileID)
	if err != nil {
		return nil, zero, err
	}
	if f.External || f.Mode == "external" || f.Size > s.set.maxFile {
		return nil, zero, errors.New("slack: the file is kept outside Slack or is too large")
	}
	if err := fileHost(f.Download); err != nil {
		return nil, zero, err
	}
	limit := s.set.maxFile
	if plan.MaxBytes > 0 {
		limit = min(limit, plan.MaxBytes)
	}
	tok, err := s.token(ctx, s.tokenKey)
	if err != nil {
		return nil, zero, err
	}
	// The address carries no secret of its own but names the file; errors are
	// scrubbed of queries by the client.
	resp, err := s.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // the caller closes it
		req, err := http.NewRequest(http.MethodGet, f.Download, nil)
		if err != nil {
			return nil, errors.New("slack: the download address could not be used")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("User-Agent", "datactl/"+version.Get().Version)
		return req, nil
	})
	if err != nil {
		return nil, zero, fmt.Errorf("slack download: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		cloudhttp.Drain(resp)
		return nil, zero, fmt.Errorf("slack download: %w (http %d)", connector.ErrDenied, resp.StatusCode)
	case http.StatusNotFound:
		cloudhttp.Drain(resp)
		return nil, zero, fmt.Errorf("slack download: %w", connector.ErrNotFound)
	default:
		cloudhttp.Drain(resp)
		return nil, zero, fmt.Errorf("slack download: unexpected answer (http %d)", resp.StatusCode)
	}
	return struct {
			io.Reader
			io.Closer
		}{io.LimitReader(resp.Body, limit), resp.Body},
		connector.ObjectVersion{Revision: fmt.Sprintf("f:%d:%d", f.Created, f.Size), Size: f.Size, MediaType: f.Mimetype}, nil
}
