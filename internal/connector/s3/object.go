package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/ctlplne/datactl/internal/connector"
)

// OpenObject streams at most plan.MaxBytes from the start of the object. The
// request is pinned to the listed revision: by version ID when versions were
// listed, otherwise by If-Match on the ETag, so a replaced object is reported
// as changed instead of being read as if it were the listed one.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	if ref.Namespace == "" || ref.Path == "" {
		return nil, zero, errors.New("s3: reference needs a bucket and a key")
	}
	c, err := s.client(ref.Region)
	if err != nil {
		return nil, zero, err
	}
	in := &awss3.GetObjectInput{Bucket: aws.String(ref.Namespace), Key: aws.String(ref.Path)}
	switch {
	case strings.HasPrefix(ref.Revision, "version:"):
		in.VersionId = aws.String(strings.TrimPrefix(ref.Revision, "version:"))
	case strings.HasPrefix(ref.Revision, "etag:"):
		in.IfMatch = aws.String(`"` + strings.TrimPrefix(ref.Revision, "etag:") + `"`)
	}
	if plan.MaxBytes > 0 {
		in.Range = aws.String("bytes=0-" + strconv.FormatInt(plan.MaxBytes-1, 10))
	}
	r, err := c.GetObject(ctx, in)
	if err != nil {
		e := classify(err)
		if e.code == "InvalidRange" {
			// A range on an empty object is refused; the object is empty.
			return io.NopCloser(strings.NewReader("")), connector.ObjectVersion{Revision: ref.Revision}, nil
		}
		if e.code == "PreconditionFailed" || e.status == 412 {
			return nil, zero, fmt.Errorf("s3 GetObject: %w", ErrChanged)
		}
		return nil, zero, wrap("GetObject", err)
	}
	size := aws.ToInt64(r.ContentLength)
	if cr := aws.ToString(r.ContentRange); cr != "" {
		if i := strings.LastIndexByte(cr, '/'); i >= 0 {
			if n, err := strconv.ParseInt(cr[i+1:], 10, 64); err == nil {
				size = n
			}
		}
	}
	rev := "etag:" + strings.Trim(aws.ToString(r.ETag), `"`)
	if v := aws.ToString(r.VersionId); v != "" && v != "null" {
		rev = "version:" + v
	}
	enc := string(r.ServerSideEncryption)
	if r.SSECustomerAlgorithm != nil {
		enc = "sse-c"
	}
	ver := connector.ObjectVersion{Revision: rev, Digest: etagDigest(aws.ToString(r.ETag), enc), Size: size, MediaType: aws.ToString(r.ContentType)}
	var body io.Reader = r.Body
	if plan.MaxBytes > 0 {
		body = io.LimitReader(body, plan.MaxBytes) // a store that ignores Range must not exceed the plan
	}
	if s.bps > 0 {
		body = &paced{r: body, bps: s.bps, start: time.Now(), ctx: ctx}
	}
	return &readCloser{Reader: body, Closer: r.Body}, ver, nil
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
