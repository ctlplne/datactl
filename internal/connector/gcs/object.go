package gcs

import (
	"context"
	"encoding/base64"
	"encoding/hex"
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

// OpenObject streams at most plan.MaxBytes from the start of the object. The
// request is pinned to the listed generation: a live object is read with
// ifGenerationMatch, so an overwritten object is reported as changed instead
// of being read as the listed one; a noncurrent or soft-deleted generation is
// named with generation.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	if ref.Namespace == "" || ref.Path == "" {
		return nil, zero, errors.New("gcs: reference needs a bucket and an object name")
	}
	q := url.Values{"alt": {"media"}}
	want := ""
	switch {
	case strings.HasPrefix(ref.Revision, "generation:"):
		want = strings.TrimPrefix(ref.Revision, "generation:")
		q.Set("ifGenerationMatch", want)
	case strings.HasPrefix(ref.Revision, "version:"):
		want = strings.TrimPrefix(ref.Revision, "version:")
		q.Set("generation", want)
	}
	hdr := http.Header{"Accept-Encoding": {"gzip"}} // stored bytes, never transcoded
	if plan.MaxBytes > 0 {
		hdr.Set("Range", "bytes=0-"+strconv.FormatInt(plan.MaxBytes-1, 10))
	}
	resp, err := s.do(ctx, call{method: http.MethodGet, base: s.set.api, path: objectPath(ref.Namespace, ref.Path), query: q, header: hdr}) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
	if err != nil {
		return nil, zero, fmt.Errorf("gcs GetObject: %w", err)
	}
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		cloudhttp.Drain(resp)
		return io.NopCloser(strings.NewReader("")), connector.ObjectVersion{Revision: ref.Revision}, nil
	}
	if resp.StatusCode/100 != 2 {
		e := readError(resp)
		if e.notFound() && want != "" && !e.denied() {
			return nil, zero, s.absent(ctx, ref, want, e)
		}
		return nil, zero, e.wrap("GetObject")
	}
	gen := resp.Header.Get("x-goog-generation")
	if want != "" && gen != "" && gen != want {
		cloudhttp.Drain(resp)
		return nil, zero, fmt.Errorf("gcs GetObject: %w", ErrChanged)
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
	if rev == "" && gen != "" {
		rev = "generation:" + gen
	}
	ver := connector.ObjectVersion{Revision: rev, Digest: hashHeader(resp.Header.Get("x-goog-hash")), Size: size, MediaType: resp.Header.Get("Content-Type")}
	var body io.Reader = &complete{r: resp.Body, want: resp.ContentLength}
	if plan.MaxBytes > 0 {
		body = io.LimitReader(body, plan.MaxBytes)
	}
	if s.bps > 0 {
		body = &paced{r: body, bps: s.bps, start: time.Now(), ctx: ctx}
	}
	return &readCloser{Reader: body, Closer: resp.Body}, ver, nil
}

// absent tells what became of a generation that cannot be read: held by the
// soft-delete policy, gone, or not something this identity may learn.
func (s *session) absent(ctx context.Context, ref connector.Ref, generation string, e apiError) error {
	var o objectJSON
	err := s.getJSON(ctx, "GetSoftDeletedObject", call{method: http.MethodGet, base: s.set.api, path: objectPath(ref.Namespace, ref.Path),
		query: url.Values{"softDeleted": {"true"}, "generation": {generation}}}, &o)
	switch {
	case err == nil && o.SoftDeleteTime != "":
		return fmt.Errorf("gcs GetObject: %w: %w", ErrSoftDeleted, connector.ErrNotFound)
	case errors.Is(err, connector.ErrDenied):
		return fmt.Errorf("gcs GetObject: %w (there is no live object; whether a soft-delete policy holds it could not be read)", connector.ErrNotFound)
	case errors.Is(err, ErrThrottled), errors.Is(err, ErrCredential):
		return err
	}
	return e.wrap("GetObject")
}

// hashHeader reads "crc32c=...,md5=..." into a digest.
func hashHeader(h string) string {
	var crc string
	for _, part := range strings.Split(h, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "md5":
			if b, err := base64.StdEncoding.DecodeString(v); err == nil && len(b) == 16 {
				return "md5:" + hex.EncodeToString(b)
			}
		case "crc32c":
			if b, err := base64.StdEncoding.DecodeString(v); err == nil && len(b) == 4 {
				crc = "crc32c:" + hex.EncodeToString(b)
			}
		}
	}
	return crc
}

// complete turns a transfer that ends before the announced length into an
// error, so that a cut connection is never mistaken for a short object.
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
