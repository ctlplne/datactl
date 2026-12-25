package backup

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/ctlplne/datactl/internal/netx"
)

// BucketOptions say how to reach an object store.
type BucketOptions struct {
	Endpoint    string // base address of an S3-compatible store; empty for AWS
	Region      string // "us-east-1" when empty
	VirtualHost bool   // the bucket is part of the host name; always so at AWS
	CA          []byte // authorities to trust besides the public ones
	Credentials aws.CredentialsProvider
	Lock        time.Duration // the store refuses to delete or replace a backup for this long
	LockMode    string        // "governance" or "compliance"
	// Observe learns every connection that is opened or refused.
	Observe netx.Observer

	// Tests change these.
	part  int64
	pause time.Duration
}

const (
	bucketScheme = "s3://"
	defaultPart  = 16 << 20
	uploads      = 3 // parts under way at the same time, each held in memory
)

// Bucket keeps backups in an S3-compatible object store. A backup appears under
// its name when it is complete. Names hold the time and a random part, so no two
// backups share one, and the store is asked not to replace anything. A store
// that knows conditional writes enforces that. Against somebody who has the
// credentials only a lock helps, or versions that the credentials cannot delete.
type Bucket struct {
	name, prefix string
	o            BucketOptions
	c            *awss3.Client
}

// IsBucket reports whether a place is an object store and not a directory.
func IsBucket(place string) bool { return strings.HasPrefix(place, bucketScheme) }

// NewBucket opens s3://bucket or s3://bucket/some/prefix.
func NewBucket(place string, o BucketOptions) (*Bucket, error) {
	name, prefix, _ := strings.Cut(strings.TrimPrefix(place, bucketScheme), "/")
	if !IsBucket(place) || name == "" || strings.ContainsAny(name, "/?#@: ") || strings.ContainsAny(prefix, "?#") {
		return nil, fmt.Errorf("%q is not of the form s3://bucket/prefix", place)
	}
	if prefix = strings.Trim(prefix, "/"); prefix != "" {
		prefix += "/"
	}
	if o.Credentials == nil {
		return nil, errors.New("an object store needs credentials")
	}
	if o.Region == "" {
		o.Region = "us-east-1"
	}
	if o.part == 0 {
		o.part = defaultPart
	}
	if o.pause == 0 {
		o.pause = time.Second
	}
	if o.Lock > 0 && o.LockMode != "governance" && o.LockMode != "compliance" {
		return nil, errors.New("the mode of a lock is governance or compliance")
	}
	rule := netx.Rule{Host: name + ".s3." + o.Region + ".amazonaws.com", Port: 443, Purpose: "backups"}
	opt := awss3.Options{Region: o.Region, Credentials: o.Credentials,
		// Every part is signed with its digest, which the store checks. The other
		// checksums are news to many stores that speak the same protocol.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		Retryer:                    retry.NewStandard(func(r *retry.StandardOptions) { r.MaxAttempts = 5; r.MaxBackoff = 20 * o.pause }),
	}
	if o.Endpoint != "" {
		u, err := url.Parse(o.Endpoint)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
			return nil, errors.New("the endpoint must be an address such as https://store.example.com:9000, without a path or a password")
		}
		port := 443
		if u.Port() != "" {
			if port, err = strconv.Atoi(u.Port()); err != nil {
				return nil, errors.New("the port of the endpoint is not a number")
			}
		} else if u.Scheme == "http" {
			port = 80
		}
		rule.Host, rule.Port = u.Hostname(), port
		if o.VirtualHost {
			rule.Host = name + "." + rule.Host
		}
		opt.BaseEndpoint, opt.UsePathStyle = aws.String(u.Scheme+"://"+u.Host), !o.VirtualHost
	}
	policy := netx.NewPolicy(rule)
	if o.Observe != nil {
		policy.Observe(o.Observe)
	}
	transport := policy.Transport()
	transport.ResponseHeaderTimeout = 2 * time.Minute
	if len(o.CA) > 0 {
		roots, err := netx.RootsWith(o.CA)
		if err != nil {
			return nil, err
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	opt.HTTPClient = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // a store that sends the credentials elsewhere is not the one that was configured
	}}
	return &Bucket{name: name, prefix: prefix, o: o, c: awss3.New(opt)}, nil
}

// Place implements Store.
func (b *Bucket) Place() string {
	place := bucketScheme + b.name + "/" + b.prefix
	if b.o.Endpoint != "" {
		place += " at " + b.o.Endpoint
	}
	return place
}

// explain turns the store's answer into something to act on. The answers name
// codes, buckets and request numbers, never credentials.
func (b *Bucket) explain(doing string, err error) error {
	var api smithy.APIError
	if err == nil || !errors.As(err, &api) {
		if err != nil {
			return fmt.Errorf("%s in %s: %w", doing, b.Place(), err)
		}
		return nil
	}
	hint := ""
	switch api.ErrorCode() {
	case "NoSuchBucket":
		hint = "there is no such bucket; create it first"
	case "AccessDenied", "Forbidden", "403":
		hint = "the credentials may not do this; docs/operators/backup.md lists the permissions"
	case "InvalidAccessKeyId", "SignatureDoesNotMatch", "ExpiredToken", "InvalidToken":
		hint = "the store does not accept the credentials"
	case "PreconditionFailed", "ConditionalRequestConflict", "412":
		hint = "a backup with this name is already there, and backups are never replaced"
	case "InvalidRequest", "InvalidArgument", "ObjectLockConfigurationNotFoundError":
		if b.o.Lock > 0 {
			hint = "the bucket was made without object lock, which a lock needs"
		}
	case "PermanentRedirect", "AuthorizationHeaderMalformed", "IllegalLocationConstraintException":
		hint = "the bucket is in another region"
	}
	if hint == "" {
		return fmt.Errorf("%s in %s: %w", doing, b.Place(), err)
	}
	return fmt.Errorf("%s in %s: %s (%s)", doing, b.Place(), hint, api.ErrorCode())
}

func code(err error, codes ...string) bool {
	var api smithy.APIError
	return errors.As(err, &api) && slices.Contains(codes, api.ErrorCode())
}

// upload is a backup on its way. The store shows it only when it is complete.
type upload struct {
	b    *Bucket
	ctx  context.Context
	key  string
	id   string
	buf  bytes.Buffer
	sem  chan struct{}
	wg   sync.WaitGroup
	next int32
	size int64
	done bool

	mu    sync.Mutex
	parts []types.CompletedPart
	err   error
}

// Create implements Store.
func (b *Bucket) Create(ctx context.Context, name string) (Pending, error) {
	key := b.prefix + name
	if _, err := b.c.HeadObject(ctx, &awss3.HeadObjectInput{Bucket: &b.name, Key: &key}); err == nil {
		return nil, fmt.Errorf("%s is already in %s, and backups are never replaced", name, b.Place())
	} else if !code(err, "NotFound", "NoSuchKey", "404", "Forbidden", "AccessDenied", "403") {
		// Credentials that can only write may not ask; the end of the upload
		// asks the store not to replace anything.
		return nil, b.explain("looking for "+name, err)
	}
	in := &awss3.CreateMultipartUploadInput{Bucket: &b.name, Key: &key, ContentType: aws.String("application/octet-stream")}
	if b.o.Lock > 0 {
		in.ObjectLockMode, in.ObjectLockRetainUntilDate = types.ObjectLockMode(strings.ToUpper(b.o.LockMode)), aws.Time(time.Now().Add(b.o.Lock).UTC())
	}
	out, err := b.c.CreateMultipartUpload(ctx, in)
	if err != nil {
		return nil, b.explain("starting "+name, err)
	}
	return &upload{b: b, ctx: ctx, key: key, id: aws.ToString(out.UploadId), sem: make(chan struct{}, uploads)}, nil
}

// partSize grows, because a store takes at most ten thousand parts.
func (u *upload) partSize() int64 { return u.b.o.part << min(u.next/1000, 8) }

func (u *upload) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if err := u.failed(); err != nil {
			return 0, err
		}
		k := min(int64(len(p)), u.partSize()-int64(u.buf.Len()))
		u.buf.Write(p[:k])
		p = p[k:]
		if int64(u.buf.Len()) >= u.partSize() {
			if err := u.send(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (u *upload) failed() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.err
}

// send uploads the buffer as the next part and does not wait for it, unless
// enough parts are under way.
func (u *upload) send() error {
	select {
	case u.sem <- struct{}{}:
	case <-u.ctx.Done():
		return u.ctx.Err()
	}
	u.next++
	number, data := u.next, bytes.Clone(u.buf.Bytes())
	u.buf.Reset()
	u.size += int64(len(data))
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		defer func() { <-u.sem }()
		in := &awss3.UploadPartInput{Bucket: &u.b.name, Key: &u.key, UploadId: &u.id, PartNumber: aws.Int32(number), Body: bytes.NewReader(data)}
		if u.b.o.Lock > 0 {
			in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256 // a locked bucket asks for one
		}
		out, err := u.b.c.UploadPart(u.ctx, in)
		u.mu.Lock()
		defer u.mu.Unlock()
		if err != nil {
			if u.err == nil {
				u.err = u.b.explain("writing", err)
			}
			return
		}
		u.parts = append(u.parts, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(number), ChecksumSHA256: out.ChecksumSHA256})
	}()
	return nil
}

// Commit makes the backup appear, unless there is one with the same name.
func (u *upload) Commit() error {
	if u.buf.Len() > 0 || u.next == 0 {
		if err := u.send(); err != nil {
			return err
		}
	}
	u.wg.Wait()
	if err := u.failed(); err != nil {
		return err
	}
	slices.SortFunc(u.parts, func(a, b types.CompletedPart) int { return int(*a.PartNumber - *b.PartNumber) })
	in := &awss3.CompleteMultipartUploadInput{Bucket: &u.b.name, Key: &u.key, UploadId: &u.id, IfNoneMatch: aws.String("*"),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: u.parts}}
	_, err := u.b.c.CompleteMultipartUpload(u.ctx, in)
	if code(err, "NotImplemented", "501") {
		// An older store cannot promise it, and Create looked for the name.
		in.IfNoneMatch = nil
		_, err = u.b.c.CompleteMultipartUpload(u.ctx, in)
	}
	if err != nil {
		if there := u.arrived(); there == nil {
			u.done = true // the answer was lost, the backup was not
			return nil
		}
		return u.b.explain("finishing", err)
	}
	if err := u.arrived(); err != nil {
		return err
	}
	u.done = true
	return nil
}

// arrived asks the store what it has. Every part was checked by its digest, so
// the length tells whether all of them are there.
func (u *upload) arrived() error {
	out, err := u.b.c.HeadObject(u.ctx, &awss3.HeadObjectInput{Bucket: &u.b.name, Key: &u.key})
	if code(err, "Forbidden", "AccessDenied", "403") {
		return nil // credentials that can only write; the store confirmed the upload
	}
	if err != nil {
		return u.b.explain("looking at the finished backup", err)
	}
	if got := aws.ToInt64(out.ContentLength); got != u.size {
		return fmt.Errorf("the store has %d bytes of the backup instead of %d", got, u.size)
	}
	return nil
}

// Abort takes back what was uploaded. The caller's context may have ended,
// which is a common reason to abort.
func (u *upload) Abort() {
	if u.done {
		return
	}
	u.done = true
	u.wg.Wait()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(u.ctx), 30*time.Second)
	defer cancel()
	_, _ = u.b.c.AbortMultipartUpload(ctx, &awss3.AbortMultipartUploadInput{Bucket: &u.b.name, Key: &u.key, UploadId: &u.id})
}

// Open implements Store. The reader asks again from where it stopped when the
// connection breaks, and refuses to go on in another file of the same name.
func (b *Bucket) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	key := b.prefix + name
	out, err := b.c.HeadObject(ctx, &awss3.HeadObjectInput{Bucket: &b.name, Key: &key})
	if code(err, "NotFound", "NoSuchKey", "404") {
		return nil, fmt.Errorf("there is no %s in %s", name, b.Place())
	}
	if err != nil {
		return nil, b.explain("opening "+name, err)
	}
	return &download{b: b, ctx: ctx, key: key, version: out.ETag, size: aws.ToInt64(out.ContentLength)}, nil
}

type download struct {
	b       *Bucket
	ctx     context.Context
	key     string
	version *string
	at      int64
	size    int64
	body    io.ReadCloser
	tries   int
}

func (d *download) Read(p []byte) (int, error) {
	for {
		if d.at >= d.size {
			return 0, io.EOF
		}
		var n int
		var err error
		if d.body == nil {
			var out *awss3.GetObjectOutput
			out, err = d.b.c.GetObject(d.ctx, &awss3.GetObjectInput{Bucket: &d.b.name, Key: &d.key, IfMatch: d.version, Range: aws.String(fmt.Sprintf("bytes=%d-", d.at))})
			if code(err, "PreconditionFailed", "412", "NoSuchKey", "NotFound", "AccessDenied", "Forbidden") {
				return 0, d.b.explain("reading", err)
			}
			if err == nil {
				d.body = out.Body
			}
		}
		if err == nil {
			if n, err = d.body.Read(p); n > 0 {
				d.at += int64(n)
				d.tries = 0
				if err != nil {
					d.drop() // the next call goes on or ends
				}
				return n, nil
			}
			if err == nil {
				continue
			}
			d.drop()
		}
		if d.ctx.Err() != nil {
			return 0, d.ctx.Err()
		}
		if d.tries++; d.tries > 5 {
			return 0, d.b.explain("reading", err)
		}
		select {
		case <-d.ctx.Done():
			return 0, d.ctx.Err()
		case <-time.After(d.b.o.pause << (d.tries - 1)):
		}
	}
}

func (d *download) drop() {
	if d.body != nil {
		_ = d.body.Close()
		d.body = nil
	}
}

func (d *download) Close() error {
	d.drop()
	return nil
}

// List implements Store. Other objects are not touched or shown.
func (b *Bucket) List(ctx context.Context) ([]Stored, error) {
	var out []Stored
	pages := awss3.NewListObjectsV2Paginator(b.c, &awss3.ListObjectsV2Input{Bucket: &b.name, Prefix: aws.String(b.prefix + "datactl-")})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, b.explain("listing the backups", err)
		}
		for _, o := range page.Contents {
			if s, ok := parseName(strings.TrimPrefix(aws.ToString(o.Key), b.prefix)); ok {
				s.Bytes = aws.ToInt64(o.Size)
				out = append(out, s)
			}
		}
	}
	newestFirst(out)
	return out, nil
}

// Delete implements Store.
func (b *Bucket) Delete(ctx context.Context, name string) error {
	if _, ok := parseName(name); !ok {
		return fmt.Errorf("%s is not a backup of datactl", name)
	}
	_, err := b.c.DeleteObject(ctx, &awss3.DeleteObjectInput{Bucket: &b.name, Key: aws.String(b.prefix + name)})
	return b.explain("deleting "+name, err)
}
