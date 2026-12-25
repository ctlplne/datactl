package azureblob

import (
	"context"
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

// OpenObject streams at most plan.MaxBytes from the start of the blob. The
// request is pinned to the listed revision: by version ID or snapshot when
// the listing named one, otherwise by If-Match on the ETag, so a blob that was
// replaced is reported as changed instead of being read as the listed one.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	if ref.Namespace == "" || ref.Path == "" {
		return nil, zero, errors.New("azureblob: reference needs a container and a blob name")
	}
	q := url.Values{}
	hdr := http.Header{}
	wantETag := ""
	switch {
	case strings.HasPrefix(ref.Revision, "version:"):
		q.Set("versionid", strings.TrimPrefix(ref.Revision, "version:"))
	case strings.HasPrefix(ref.Revision, "snapshot:"):
		q.Set("snapshot", strings.TrimPrefix(ref.Revision, "snapshot:"))
	case strings.HasPrefix(ref.Revision, "etag:"):
		wantETag = strings.TrimPrefix(ref.Revision, "etag:")
		hdr.Set("If-Match", `"`+wantETag+`"`)
	}
	if plan.MaxBytes > 0 {
		hdr.Set("Range", "bytes=0-"+strconv.FormatInt(plan.MaxBytes-1, 10))
	}
	resp, err := s.do(ctx, call{method: http.MethodGet, base: s.set.blob, path: blobPath(ref.Namespace, ref.Path), query: q, header: hdr}) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
	if err != nil {
		return nil, zero, fmt.Errorf("azureblob GetBlob: %w", err)
	}
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		// A range on an empty blob is refused; the blob is empty.
		cloudhttp.Drain(resp)
		return io.NopCloser(strings.NewReader("")), connector.ObjectVersion{Revision: ref.Revision}, nil
	}
	if resp.StatusCode/100 != 2 {
		e := readError(resp)
		if e.status == http.StatusPreconditionFailed && wantETag != "" {
			// A failed If-Match means the blob changed, or that it is gone: the
			// service differs in what it answers for a missing blob. Ask without
			// the condition to tell them apart.
			if gone, err := s.missing(ctx, ref); err == nil && gone {
				return nil, zero, apiError{status: http.StatusNotFound, code: "BlobNotFound"}.wrap("GetBlob")
			}
		}
		return nil, zero, e.wrap("GetBlob")
	}
	etag := strings.Trim(resp.Header.Get("ETag"), `"`)
	if wantETag != "" && etag != "" && etag != wantETag {
		cloudhttp.Drain(resp)
		return nil, zero, fmt.Errorf("azureblob GetBlob: %w", ErrChanged)
	}
	size := resp.ContentLength
	if cr := resp.Header.Get("Content-Range"); cr != "" {
		if i := strings.LastIndexByte(cr, '/'); i >= 0 {
			if n, err := strconv.ParseInt(cr[i+1:], 10, 64); err == nil {
				size = n
			}
		}
	}
	rev := ref.Revision
	if rev == "" || strings.HasPrefix(rev, "etag:") {
		rev = "etag:" + etag
	}
	md5 := resp.Header.Get("x-ms-blob-content-md5")
	if md5 == "" {
		md5 = resp.Header.Get("Content-MD5")
	}
	ver := connector.ObjectVersion{Revision: rev, Digest: md5Digest(md5), Size: size, MediaType: resp.Header.Get("Content-Type")}
	var body io.Reader = &complete{r: resp.Body, want: resp.ContentLength}
	if plan.MaxBytes > 0 {
		body = io.LimitReader(body, plan.MaxBytes) // a store that ignores Range must not exceed the plan
	}
	if s.bps > 0 {
		body = &paced{r: body, bps: s.bps, start: time.Now(), ctx: ctx}
	}
	return &readCloser{Reader: body, Closer: resp.Body}, ver, nil
}

// missing reports whether the blob no longer exists, with an unconditional
// properties request. Any other answer means it is still there.
func (s *session) missing(ctx context.Context, ref connector.Ref) (bool, error) {
	resp, err := s.do(ctx, call{method: http.MethodHead, base: s.set.blob, path: blobPath(ref.Namespace, ref.Path)}) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
	if err != nil {
		return false, err
	}
	e := readErrorIf(resp)
	return e.notFound(), nil
}

// complete turns a transfer that ends before the announced length into an
// error, so that a cut connection is never mistaken for a short blob.
type complete struct {
	r    io.Reader
	want int64
	got  int64
}

func (c *complete) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.got += int64(n)
	if err == io.EOF && c.want >= 0 && c.got < c.want {
		return n, io.ErrUnexpectedEOF
	}
	if err != nil && err != io.EOF {
		return n, cloudhttp.Scrub(err)
	}
	return n, err
}

type readCloser struct {
	io.Reader
	io.Closer
}

// paced limits throughput to the byte budget.
type paced struct {
	r     io.Reader
	bps   int64
	start time.Time
	n     int64
	ctx   context.Context
}

func (p *paced) Read(b []byte) (int, error) {
	if len(b) > 64<<10 {
		b = b[:64<<10]
	}
	n, err := p.r.Read(b)
	p.n += int64(n)
	due := p.start.Add(time.Duration(float64(p.n) / float64(p.bps) * float64(time.Second)))
	if d := time.Until(due); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-p.ctx.Done():
			return n, p.ctx.Err()
		case <-t.C:
		}
	}
	return n, err
}
