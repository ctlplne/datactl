package microsoft365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

// OpenObject streams a file, a mail message with its attachments as MIME, or a
// channel message, in the version that was listed.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	parts, ok := s.parseID(ref.ID)
	var zero connector.ObjectVersion
	switch {
	case ok && parts[0] == "item" && len(parts) == 4:
		return s.openFile(ctx, parts[2], parts[3], ref, plan)
	case ok && parts[0] == "mail" && len(parts) == 3:
		return s.openMail(ctx, parts[1], parts[2], ref, plan)
	case ok && parts[0] == "chat" && (len(parts) == 3 || len(parts) == 4):
		return s.openChat(ctx, ref, parts[1:], plan)
	}
	return nil, zero, errors.New("microsoft365: not a reference to a file or message of this tenant")
}

func (s *session) openFile(ctx context.Context, driveID, itemID string, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	// The answer carries the download address together with the version that
	// it serves.
	var it driveItem
	if err := s.get(ctx, "get item", s.url(nil, "drives", driveID, "items", itemID), &it); err != nil {
		return nil, zero, err
	}
	if it.revision(ref.Revision) != ref.Revision && ref.Revision != "" {
		return nil, zero, fmt.Errorf("microsoft365 get item: %w", ErrChanged)
	}
	if it.File == nil || it.Malware != nil {
		return nil, zero, errors.New("microsoft365: the item is not a file that is read")
	}
	if it.Size > s.set.maxFile {
		return nil, zero, fmt.Errorf("microsoft365: the file is larger than max_file_bytes (%d)", s.set.maxFile)
	}
	limit := s.set.maxFile
	if plan.MaxBytes > 0 {
		limit = min(limit, plan.MaxBytes)
	}
	version := connector.ObjectVersion{Revision: it.revision(ref.Revision), Size: it.Size, MediaType: it.File.MimeType}
	if it.Size == 0 {
		return io.NopCloser(strings.NewReader("")), version, nil
	}
	resp, err := s.download(ctx, it.Download, limit, it.Size) //nolint:bodyclose // the caller closes it through the returned reader
	if err != nil {
		return nil, zero, err
	}
	return &pinned{Reader: s.paced(ctx, io.LimitReader(resp.Body, limit)), body: resp.Body, check: func() error {
		var now driveItem
		if err := s.get(ctx, "get item", s.url(url.Values{"$select": {"id,eTag,cTag,file"}}, "drives", driveID, "items", itemID), &now); err != nil {
			return err
		}
		if now.revision(version.Revision) != version.Revision {
			return fmt.Errorf("microsoft365 download: %w", ErrChanged)
		}
		return nil
	}}, version, nil
}

// download follows the preauthenticated address of a file. It is on a
// SharePoint host of the tenant, which is the only other host that is allowed,
// and it gets no token. The address is a secret and appears in no error.
func (s *session) download(ctx context.Context, address string, limit, size int64) (*http.Response, error) {
	u, err := url.Parse(address)
	allowed := false
	for _, d := range s.set.downloads {
		allowed = allowed || err == nil && u.Scheme == d.Scheme && u.Host == d.Host && u.User == nil
	}
	if !allowed {
		return nil, errors.New("microsoft365: Graph gave no download address on a SharePoint host of the tenant")
	}
	resp, err := s.hc.Do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			return nil, errors.New("microsoft365: the download address could not be used")
		}
		if limit < size {
			req.Header.Set("Range", "bytes=0-"+strconv.FormatInt(limit-1, 10))
		}
		req.Header.Set("User-Agent", userAgent())
		return req, nil
	})
	if err != nil {
		return nil, fmt.Errorf("microsoft365 download: %w", err)
	}
	// The server may ignore the range and send the whole file.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		b, _ := cloudhttp.ReadLimited(resp, 64<<10)
		return nil, parseError(resp.StatusCode, b).wrap("download")
	}
	return resp, nil
}

// pinned checks at the end of a stream that the content did not move on while
// it was read.
type pinned struct {
	io.Reader
	body    io.Closer
	check   func() error
	checked bool
}

func (p *pinned) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if errors.Is(err, io.EOF) && !p.checked {
		p.checked = true
		if cerr := p.check(); cerr != nil {
			return n, cerr
		}
	}
	return n, err
}

func (p *pinned) Close() error { return p.body.Close() }

// paced holds a stream to the byte budget of the source.
func (s *session) paced(ctx context.Context, r io.Reader) io.Reader {
	if s.cfg.Budget.BytesPerSecond <= 0 {
		return r
	}
	return &pacedReader{ctx: ctx, r: r, rate: s.cfg.Budget.BytesPerSecond, start: time.Now()}
}

type pacedReader struct {
	ctx   context.Context
	r     io.Reader
	rate  int64
	n     int64
	start time.Time
}

func (p *pacedReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b[:min(len(b), int(max(1, min(p.rate, 1<<20))))])
	p.n += int64(n)
	if wait := time.Duration(float64(p.n)/float64(p.rate)*float64(time.Second)) - time.Since(p.start); wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-p.ctx.Done():
			return n, p.ctx.Err()
		case <-t.C:
		}
	}
	return n, err
}

func (s *session) openMail(ctx context.Context, userID, messageID string, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	var m mailMessage
	if err := s.call(ctx, "get message", request{method: http.MethodGet, header: immutableIDs, url: s.url(url.Values{"$select": {"id,changeKey"}}, "users", userID, "messages", messageID)}, &m); err != nil {
		return nil, zero, err
	}
	if ref.Revision != "" && m.ChangeKey != ref.Revision {
		return nil, zero, fmt.Errorf("microsoft365 get message: %w", ErrChanged)
	}
	// $value is the whole message in MIME form, attachments included.
	resp, err := s.send(ctx, request{method: http.MethodGet, header: immutableIDs, url: s.url(nil, "users", userID, "messages", messageID, "$value")}, true) //nolint:bodyclose // the caller closes it
	if err != nil {
		return nil, zero, fmt.Errorf("microsoft365 get message content: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := cloudhttp.ReadLimited(resp, 64<<10)
		return nil, zero, parseError(resp.StatusCode, b).wrap("get message content")
	}
	limit := s.set.maxFile
	if plan.MaxBytes > 0 {
		limit = min(limit, plan.MaxBytes)
	}
	return struct {
			io.Reader
			io.Closer
		}{s.paced(ctx, io.LimitReader(resp.Body, limit)), resp.Body},
		connector.ObjectVersion{Revision: m.ChangeKey, Size: max(resp.ContentLength, 0), MediaType: "message/rfc822"}, nil
}

// openChat reads one message again. Its reactions are never decoded.
func (s *session) openChat(ctx context.Context, ref connector.Ref, ids []string, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	segments := []string{"teams", ref.Namespace, "channels", ids[0], "messages", ids[1]}
	if len(ids) == 3 {
		segments = append(segments, "replies", ids[2])
	}
	var m chatMessage
	if err := s.get(ctx, "get channel message", s.url(nil, segments...), &m); err != nil {
		return nil, zero, err
	}
	if m.Deleted != nil {
		return nil, zero, fmt.Errorf("microsoft365 get channel message: %w", connector.ErrNotFound)
	}
	if ref.Revision != "" && m.ETag != ref.Revision {
		return nil, zero, fmt.Errorf("microsoft365 get channel message: %w", ErrChanged)
	}
	body := m.Body.Content
	if m.Subject != "" {
		body = m.Subject + "\n" + body
	}
	var r io.Reader = strings.NewReader(body)
	if plan.MaxBytes > 0 {
		r = io.LimitReader(r, plan.MaxBytes)
	}
	return io.NopCloser(r), connector.ObjectVersion{Revision: m.ETag, Size: int64(len(body)), MediaType: "text/html"}, nil
}

// ReadTable emits the items of a list as rows. Columns are matched by name in
// the fields of an item.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	stats := connector.ReadStats{Method: "list items"}
	parts, ok := s.parseID(ref.ID)
	if !ok || len(parts) != 3 || parts[0] != "list" {
		return stats, errors.New("microsoft365: not a reference to a list of this tenant")
	}
	columns := plan.Columns
	stop := errors.New("enough")
	_, err := each(ctx, s, "list items", s.url(url.Values{"$expand": {"fields"}, "$top": {"200"}}, "sites", parts[1], "lists", parts[2], "items"), nil, func(it listItem) error {
		if plan.MaxRows > 0 && stats.Rows >= plan.MaxRows || plan.MaxBytes > 0 && stats.Bytes >= plan.MaxBytes {
			return stop
		}
		stats.Rows++
		row := connector.Row{Number: stats.Rows, Values: make([]*string, len(columns))}
		for i, c := range columns {
			v, ok := it.Fields[c]
			if !ok || v == nil {
				continue
			}
			text := fieldText(v)
			stats.Bytes += int64(len(text))
			row.Values[i] = &text
		}
		return emit(row)
	})
	if errors.Is(err, stop) {
		stats.Method, stats.Note = "first rows of the list", "the list was not read to the end"
		return stats, nil
	}
	stats.Complete = err == nil
	return stats, err
}

// fieldText turns the JSON value of a list field into text.
func fieldText(v any) string {
	switch x := v.(type) {
	case string:
		return clip(x, 256<<10)
	case map[string]any, []any:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return clip(string(b), 256<<10)
	}
	return fmt.Sprint(v)
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}
