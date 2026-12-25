package googleworkspace

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

const defaultMaxBytes = 100 << 20

// OpenObject streams at most plan.MaxBytes of a file, of the export of a
// Google document, or of a whole message with its attachments. The reference
// names the person to act for, who has to be in scope. A file that changed
// since it was listed is reported as changed.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	if ref.Account == "" || ref.ID == "" {
		return nil, zero, errors.New("googleworkspace: reference needs an account and an ID")
	}
	if _, err := s.scopeUsersList(ctx); err != nil {
		return nil, zero, err
	}
	limit := plan.MaxBytes
	if limit <= 0 {
		limit = defaultMaxBytes
	}
	id := ref.ID[strings.LastIndexByte(ref.ID, '/')+1:]
	if strings.HasPrefix(ref.Revision, "message:") {
		return s.openMessage(ctx, ref.Account, id, limit)
	}
	if !s.set.content {
		return nil, zero, fmt.Errorf("googleworkspace: drive_content is off: %w", connector.ErrDenied)
	}
	before, err := s.fileMeta(ctx, ref.Account, id)
	if err != nil {
		return nil, zero, err
	}
	if !same(ref.Revision, before) {
		return nil, zero, fmt.Errorf("googleworkspace: %w", ErrChanged)
	}
	ver := connector.ObjectVersion{Revision: ref.Revision, MediaType: before.MimeType, Size: size(before.Size)}
	c := call{method: http.MethodGet, base: apiBases.drive, subject: ref.Account, scope: scopeDriveRead, why: forPerson, header: http.Header{}}
	switch {
	case before.MimeType == mimeShortcut || before.MimeType == mimeFolder:
		return nil, zero, fmt.Errorf("googleworkspace: %w", ErrNoContent)
	case before.Capabilities != nil && before.Capabilities.CanDownload != nil && !*before.Capabilities.CanDownload:
		return nil, zero, fmt.Errorf("googleworkspace: %w: %w", ErrDownloadBlocked, connector.ErrDenied)
	case strings.HasPrefix(before.MimeType, mimeNative):
		as := exportAs[before.MimeType]
		if as == "" {
			return nil, zero, fmt.Errorf("googleworkspace: %w", ErrNoContent)
		}
		c.path, c.query = "/drive/v3/files/"+url.PathEscape(id)+"/export", url.Values{"mimeType": {as}}
		ver.MediaType, ver.Size = as, -1
	default:
		c.path, c.query = "/drive/v3/files/"+url.PathEscape(id), url.Values{"alt": {"media"}, "supportsAllDrives": {"true"}}
		c.header.Set("Range", "bytes=0-"+strconv.FormatInt(limit-1, 10))
		if before.MD5 != "" {
			ver.Digest = "md5:" + before.MD5
		}
	}
	resp, err := s.do(ctx, c) //nolint:bodyclose // closed by the returned reader, readError or ReadAll
	if err != nil {
		return nil, zero, fmt.Errorf("googleworkspace GetContent: %w", err)
	}
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		cloudhttp.Drain(resp)
		return io.NopCloser(strings.NewReader("")), ver, nil
	}
	if resp.StatusCode/100 != 2 {
		return nil, zero, readError(resp).wrap("GetContent")
	}
	// The bytes are taken whole (they are bounded) and the file is looked at
	// again, so that what is returned belongs to the listed revision.
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, zero, fmt.Errorf("googleworkspace GetContent: %w", cloudhttp.Scrub(err))
	}
	if want := resp.ContentLength; want >= 0 && int64(len(data)) < min(want, limit) {
		return nil, zero, fmt.Errorf("googleworkspace GetContent: %w", io.ErrUnexpectedEOF)
	}
	after, err := s.fileMeta(ctx, ref.Account, id)
	if err != nil {
		return nil, zero, err
	}
	if !same(ref.Revision, after) {
		return nil, zero, fmt.Errorf("googleworkspace: %w", ErrChanged)
	}
	return io.NopCloser(bytes.NewReader(data)), ver, nil
}

func same(revision string, f file) bool {
	switch {
	case revision == "":
		return true
	case strings.HasPrefix(revision, "rev:"):
		return f.HeadRevision == strings.TrimPrefix(revision, "rev:")
	}
	return f.Version == strings.TrimPrefix(revision, "version:")
}

func (s *session) fileMeta(ctx context.Context, subject, id string) (file, error) {
	var f file
	err := s.getJSON(ctx, "GetFile", call{base: apiBases.drive, path: "/drive/v3/files/" + url.PathEscape(id),
		query: url.Values{"supportsAllDrives": {"true"}, "fields": {fileFields}}, subject: subject, scope: scopeDriveRead, why: forPerson}, &f)
	return f, err
}

func (s *session) openMessage(ctx context.Context, email, id string, limit int64) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	if s.set.mail != MailContent {
		return nil, zero, fmt.Errorf("googleworkspace: mail is %q, so message bodies are not read: %w", s.set.mail, connector.ErrDenied)
	}
	var m message
	if err := s.getJSON(ctx, "GetMessage", s.mail(email, "/messages/"+url.PathEscape(id), url.Values{"format": {"raw"}}), &m); err != nil {
		return nil, zero, err
	}
	data, err := base64.URLEncoding.DecodeString(m.Raw)
	if err != nil {
		if data, err = base64.RawURLEncoding.DecodeString(m.Raw); err != nil {
			return nil, zero, errors.New("googleworkspace GetMessage: the message could not be decoded")
		}
	}
	ver := connector.ObjectVersion{Revision: "message:" + id, MediaType: "message/rfc822", Size: int64(len(data))}
	if int64(len(data)) > limit {
		data = data[:limit]
	}
	return io.NopCloser(bytes.NewReader(data)), ver, nil
}
