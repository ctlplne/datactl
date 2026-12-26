package gitlab

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/connector/codehost"
	"github.com/ctlplne/datactl/internal/crypto"
)

func digest(v string) string { return crypto.Digest([]byte(v)) }

// OpenObject streams a file, the lines a commit added to a file, an issue or
// merge request with its notes, its internal notes apart, a snippet or a wiki
// page.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	limit := s.set.maxFile
	if plan.MaxBytes > 0 {
		limit = min(limit, plan.MaxBytes)
	}
	text := func(v string) (io.ReadCloser, connector.ObjectVersion, error) {
		if int64(len(v)) > limit {
			v = strings.ToValidUTF8(v[:limit], "")
		}
		return io.NopCloser(strings.NewReader(v)), connector.ObjectVersion{Revision: ref.Revision, Size: int64(len(v))}, nil
	}
	refused := errors.New("gitlab: not a reference that this connector reads")
	parts, ok := s.parseID(ref.ID)
	if !ok || len(parts) < 4 || parts[0] != "project" || strings.Trim(parts[1], "0123456789") != "" {
		return nil, zero, refused
	}
	base, kind := "/projects/"+parts[1], parts[2]
	switch {
	case kind == "file" && len(parts) == 5:
		var blob struct {
			Content  *string `json:"content"`
			Encoding string  `json:"encoding"`
			Size     int64   `json:"size"`
		}
		if err := s.get(ctx, base+"/repository/blobs/"+url.PathEscape(ref.Revision), &blob); err != nil {
			return nil, zero, err
		}
		if blob.Content == nil || blob.Encoding != "base64" {
			return nil, zero, fmt.Errorf("%w (blob)", errShape)
		}
		b, err := base64.StdEncoding.DecodeString(*blob.Content)
		if err != nil {
			return nil, zero, errors.New("gitlab: a blob could not be decoded")
		}
		if codehost.LFSPointer(b) {
			return nil, zero, ErrLFS
		}
		return text(string(b))
	case kind == "commit" && len(parts) == 5:
		var found *string
		err := list(ctx, s, base+"/repository/commits/"+url.PathEscape(parts[3])+"/diff", nil, func(d diff) error {
			if d.New == parts[4] {
				v := codehost.Added(d.Diff)
				found = &v
			}
			return nil
		})
		if err == nil && found == nil {
			err = connector.ErrNotFound
		}
		if err != nil {
			return nil, zero, err
		}
		return text(*found)
	case len(parts) == 4 && (kind == "issue" || kind == "merge-request" || kind == "issue-internal" || kind == "merge-request-internal"):
		if strings.Trim(parts[3], "0123456789") != "" {
			break
		}
		of, internal := "/issues/", strings.HasSuffix(kind, "-internal")
		if strings.HasPrefix(kind, "merge-request") {
			of = "/merge_requests/"
		}
		var i issue
		if err := s.get(ctx, base+of+parts[3], &i); err != nil {
			return nil, zero, err
		}
		if i.IID == 0 {
			return nil, zero, fmt.Errorf("%w (iid)", errShape)
		}
		var b strings.Builder
		if !internal {
			b.WriteString(i.Title + "\n" + i.Description + "\n")
		}
		err := list(ctx, s, base+of+parts[3]+"/notes", nil, func(x note) error {
			if x.Internal == nil {
				return fmt.Errorf("%w (note internal)", errShape)
			}
			// A confidential issue's notes all belong to it.
			secret := i.Confidential != nil && *i.Confidential
			if !x.System && (secret && !internal || !secret && *x.Internal == internal) && int64(b.Len()) < limit {
				b.WriteString(x.Body + "\n")
			}
			return nil
		})
		if err != nil {
			return nil, zero, err
		}
		return text(b.String())
	case kind == "snippet" && len(parts) == 4 && strings.Trim(parts[3], "0123456789") == "":
		resp, err := s.send(ctx, http.MethodGet, s.address(base+"/snippets/"+parts[3]+"/raw", nil), nil) //nolint:bodyclose // closed by ReadLimited
		if err != nil {
			return nil, zero, err
		}
		b, err := cloudhttp.ReadLimited(resp, max(limit, 1)+maxBlob)
		if err != nil {
			return nil, zero, fmt.Errorf("gitlab: %w", err)
		}
		return text(string(b))
	case kind == "wiki" && len(parts) == 4:
		var x page
		if err := s.get(ctx, base+"/wikis/"+url.PathEscape(parts[3]), &x); err != nil {
			return nil, zero, err
		}
		if x.Slug == "" {
			return nil, zero, fmt.Errorf("%w (wiki slug)", errShape)
		}
		return text(x.Title + "\n" + x.Content)
	}
	return nil, zero, refused
}
