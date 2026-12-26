package github

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/codehost"
)

// OpenObject streams a file of a branch, the lines that a commit added to a
// file, an issue with its comments, the text of a release or one of its assets.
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
		return io.NopCloser(strings.NewReader(v)), connector.ObjectVersion{Revision: ref.Revision, Size: int64(len(v)), MediaType: "text/plain"}, nil
	}
	parts, ok := s.parseID(ref.ID)
	// The repository's name comes with the reference; its ID names it.
	owner, _, _ := strings.Cut(ref.Namespace, "/")
	if !ok || len(parts) < 4 || parts[0] != "repo" || !strings.EqualFold(owner, s.set.org) {
		return nil, zero, errors.New("github: not a reference to something in a repository of this organisation")
	}
	repo := api(ref.Namespace)
	switch kind := parts[2]; {
	case kind == "file" && len(parts) == 5:
		// The revision is the blob: the content that was listed, whatever the
		// branch holds by now.
		var blob struct {
			Content  *string `json:"content"`
			Encoding string  `json:"encoding"`
		}
		if err := s.get(ctx, repo+"/git/blobs/"+url.PathEscape(ref.Revision), &blob); err != nil {
			return nil, zero, err
		}
		if blob.Content == nil || blob.Encoding != "base64" {
			return nil, zero, fmt.Errorf("%w (blob)", errShape)
		}
		b, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(*blob.Content, "\n", ""))
		if err != nil {
			return nil, zero, errors.New("github: a blob could not be decoded")
		}
		if codehost.LFSPointer(b) {
			return nil, zero, ErrLFS
		}
		if int64(len(b)) > limit {
			b = b[:limit]
		}
		return io.NopCloser(strings.NewReader(string(b))), connector.ObjectVersion{Revision: ref.Revision, Size: int64(len(b))}, nil
	case kind == "commit" && len(parts) == 5:
		changes, err := s.changesOf(ctx, ref.Namespace, parts[3])
		if err != nil {
			return nil, zero, err
		}
		for _, f := range changes {
			if f.Filename == parts[4] && f.Patch != nil {
				return text(codehost.Added(*f.Patch))
			}
		}
		return nil, zero, connector.ErrNotFound
	case kind == "issue" && len(parts) == 4:
		var i issue
		if err := s.get(ctx, repo+"/issues/"+url.PathEscape(parts[3]), &i); err != nil {
			return nil, zero, err
		}
		if i.Number == 0 {
			return nil, zero, fmt.Errorf("%w (issue)", errShape)
		}
		var b strings.Builder
		b.WriteString(i.Title + "\n" + i.Body + "\n")
		paths := []string{repo + "/issues/" + url.PathEscape(parts[3]) + "/comments"}
		if i.Pull != nil {
			paths = append(paths, repo+"/pulls/"+url.PathEscape(parts[3])+"/comments")
		}
		for _, p := range paths {
			err := list(ctx, s, p, nil, "", func(c struct {
				Body string `json:"body"`
			}) error {
				if int64(b.Len()) < limit {
					b.WriteString(c.Body + "\n")
				}
				return nil
			})
			if errors.Is(err, connector.ErrDenied) {
				s.note("some review comments could not be read and were not inspected")
			} else if err != nil {
				return nil, zero, err
			}
		}
		return text(b.String())
	case kind == "release" && len(parts) == 4:
		var x release
		if err := s.get(ctx, repo+"/releases/"+url.PathEscape(parts[3]), &x); err != nil {
			return nil, zero, err
		}
		return text(x.Name + "\n" + x.Body + "\n")
	case kind == "asset" && len(parts) == 4:
		if _, err := strconv.ParseInt(parts[3], 10, 64); err != nil {
			break
		}
		body, err := s.download(ctx, repo+"/releases/assets/"+parts[3], limit)
		return body, connector.ObjectVersion{Revision: ref.Revision}, err
	}
	return nil, zero, errors.New("github: not a reference that this connector reads")
}
