package s3

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/ctlplne/datactl/internal/connector"
)

// Errors a caller can test for. Each one also wraps a connector error where a
// connector error already describes the case.
var (
	// ErrArchived means the object is in an archive class and needs a restore.
	ErrArchived = errors.New("s3: object is archived and needs a restore")
	// ErrKeyUnavailable means the object is encrypted with a key this credential cannot use.
	ErrKeyUnavailable = errors.New("s3: encryption key is not usable by this credential")
	// ErrThrottled means the store kept refusing for load until the retry budget ended.
	ErrThrottled = errors.New("s3: store is throttling requests")
	// ErrChanged means the object is no longer the revision that was listed.
	ErrChanged = errors.New("s3: object revision changed since it was listed")
)

// imdsURL is the instance metadata endpoint; tests point it at a fake.
var imdsURL = "http://" + imdsHost

// instrument is the HTTP layer shared by every client of a session. It limits
// concurrency and request rate, counts requests by operation and records the
// transport security that was observed.
type instrument struct {
	base http.RoundTripper
	sem  chan struct{}

	mu       sync.Mutex
	interval time.Duration
	next     time.Time

	requests atomic.Int64
	throttle atomic.Int64
	tlsSeen  atomic.Pointer[tlsInfo]
	plain    atomic.Bool
}

type tlsInfo struct {
	version  string
	verified bool
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return "unknown"
}

func (i *instrument) wait(ctx context.Context) error {
	if i.interval <= 0 {
		return nil
	}
	i.mu.Lock()
	now := time.Now()
	if i.next.Before(now) {
		i.next = now
	}
	at := i.next
	i.next = at.Add(i.interval)
	i.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

func (i *instrument) RoundTrip(r *http.Request) (*http.Response, error) {
	select {
	case i.sem <- struct{}{}:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	// The slot is held until the body is closed so that streaming reads count
	// against concurrency.
	if err := i.wait(r.Context()); err != nil {
		<-i.sem
		return nil, err
	}
	i.requests.Add(1)
	if r.URL.Scheme == "http" {
		i.plain.Store(true)
	}
	resp, err := i.base.RoundTrip(r)
	if err != nil {
		<-i.sem
		return nil, err
	}
	if resp.TLS != nil {
		i.tlsSeen.Store(&tlsInfo{version: tlsVersion(resp.TLS.Version), verified: true})
	}
	if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
		i.throttle.Add(1)
	}
	resp.Body = &slotBody{ReadCloser: resp.Body, release: func() { <-i.sem }}
	return resp, nil
}

type slotBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *slotBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

type session struct {
	cfg  connector.Config
	set  *settings
	ins  *instrument
	hc   *http.Client
	awsc aws.Config

	mu      sync.Mutex
	clients map[string]*awss3.Client // by region
	account string                   // AWS account ID once known
	arn     string

	retryBase time.Duration
	bps       int64
}

func newSession(ctx context.Context, cfg connector.Config, set *settings) (*session, error) {
	tr := cfg.Net.Transport()
	if set.caFile != "" {
		pool, err := cfg.Authorities(ctx, set.caFile)
		if err != nil {
			return nil, fmt.Errorf("s3: ca_file %s: %w", set.caFile, err)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	conc := cfg.Budget.MaxConcurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	rps := cfg.Budget.RequestsPerSecond
	if rps <= 0 {
		rps = defaultRPS
	}
	ins := &instrument{base: tr, sem: make(chan struct{}, conc), interval: time.Duration(float64(time.Second) / rps)}
	s := &session{cfg: cfg, set: set, ins: ins, clients: map[string]*awss3.Client{}, retryBase: retryBase, bps: cfg.Budget.BytesPerSecond}
	s.hc = &http.Client{Transport: ins, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	creds, err := s.credentials(ctx)
	if err != nil {
		return nil, err
	}
	// The config is built by hand. config.LoadDefaultConfig would read the
	// environment, shared files and the metadata service.
	s.awsc = aws.Config{
		Region:                     set.region,
		Credentials:                aws.NewCredentialsCache(creds),
		HTTPClient:                 s.hc,
		Retryer:                    s.retryer,
		RetryMaxAttempts:           6,
		ClientLogMode:              0,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}
	return s, nil
}

func (s *session) retryer() aws.Retryer {
	return retry.NewStandard(func(o *retry.StandardOptions) {
		o.MaxAttempts = 6
		o.RateLimiter = noRateLimit{}
		o.Backoff = jitterBackoff{base: s.retryBase, max: 20 * time.Second}
	})
}

type noRateLimit struct{}

func (noRateLimit) GetToken(context.Context, uint) (func() error, error) {
	return func() error { return nil }, nil
}
func (noRateLimit) AddTokens(uint) error { return nil }

type jitterBackoff struct{ base, max time.Duration }

func (b jitterBackoff) BackoffDelay(attempt int, _ error) (time.Duration, error) {
	d := b.base << min(attempt, 10)
	if d > b.max || d <= 0 {
		d = b.max
	}
	return time.Duration(rand.Int64N(int64(d)/2+1)) + d/2, nil
}

func (s *session) credentials(ctx context.Context) (aws.CredentialsProvider, error) {
	set := s.set
	secret := func(key string) (string, error) {
		if s.cfg.Secrets == nil {
			return "", fmt.Errorf("s3: secret %s is not available", key)
		}
		v, err := s.cfg.Secrets(ctx, key)
		if err != nil {
			return "", fmt.Errorf("s3: resolve secret %s: %w", key, err)
		}
		return v, nil
	}
	static := func() (aws.CredentialsProvider, error) {
		sec, err := secret("secret_access_key")
		if err != nil {
			return nil, err
		}
		tok := ""
		if set.mode == ModeStatic {
			// Optional: a missing session token is not an error.
			if v, err := s.cfg.Secrets(ctx, "session_token"); err == nil {
				tok = v
			}
		}
		return credentials.NewStaticCredentialsProvider(set.accessKeyID, sec, tok), nil
	}
	stsClient := func(c aws.CredentialsProvider) *sts.Client {
		return sts.New(sts.Options{Region: set.region, Credentials: c, HTTPClient: s.hc, Retryer: s.retryer(),
			BaseEndpoint: baseEndpoint(set.stsEndpoint)})
	}
	switch set.mode {
	case ModeStatic:
		return static()
	case ModeAssumeRole:
		base, err := static()
		if err != nil {
			return nil, err
		}
		return stscreds.NewAssumeRoleProvider(stsClient(base), set.roleARN, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = set.sessionName
			if set.externalID != "" {
				o.ExternalID = aws.String(set.externalID)
			}
			o.Duration = time.Hour
		}), nil
	case ModeWebIdentity:
		return stscreds.NewWebIdentityRoleProvider(stsClient(aws.AnonymousCredentials{}), set.roleARN,
			identityToken{cfg: s.cfg, path: set.tokenFile}, func(o *stscreds.WebIdentityRoleOptions) {
				o.RoleSessionName = set.sessionName
			}), nil
	case ModeInstanceRole:
		client := imds.New(imds.Options{HTTPClient: s.hc, Endpoint: imdsURL, ClientEnableState: imds.ClientEnabled})
		return ec2rolecreds.New(func(o *ec2rolecreds.Options) { o.Client = client }), nil
	case ModeContainer:
		tok, _ := s.cfg.Secrets(ctx, "container_authorization_token")
		return endpointcreds.New(set.containerURL.String(), func(o *endpointcreds.Options) {
			o.HTTPClient = s.hc
			o.AuthorizationToken = tok
		}), nil
	}
	return nil, fmt.Errorf("s3: credential mode %q", set.mode)
}

func baseEndpoint(u *url.URL) *string {
	if u == nil {
		return nil
	}
	return aws.String(u.String())
}

// client returns the S3 client for a region, creating it on first use.
func (s *session) client(region string) (*awss3.Client, error) {
	if region == "" {
		region = s.set.region
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.clients[region]; ok {
		return c, nil
	}
	if region != s.set.region && (!s.set.isAWS() || !contains(s.set.regions, region)) {
		return nil, fmt.Errorf("region %s is not in the configured regions", region)
	}
	c := awss3.NewFromConfig(s.awsc, func(o *awss3.Options) {
		o.Region = region
		o.UsePathStyle = s.set.addressing == "path"
		if s.set.endpoint != nil {
			o.BaseEndpoint = aws.String(s.set.endpoint.String())
		}
	})
	s.clients[region] = c
	return c, nil
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func (s *session) Close() error {
	s.ins.base.(*http.Transport).CloseIdleConnections()
	return nil
}

// Requests reports how many HTTP requests the session has made, for cost reporting.
func (s *session) Requests() int64 { return s.ins.requests.Load() }

// errInfo is a classified provider error.
type errInfo struct {
	code   string
	status int
	msg    string
}

func classify(err error) errInfo {
	var ae smithy.APIError
	var info errInfo
	if errors.As(err, &ae) {
		info.code, info.msg = ae.ErrorCode(), ae.ErrorMessage()
	}
	var re interface{ HTTPStatusCode() int }
	if errors.As(err, &re) {
		info.status = re.HTTPStatusCode()
	}
	return info
}

func (e errInfo) denied() bool {
	switch e.code {
	case "AccessDenied", "AllAccessDisabled", "AccessDeniedException", "Forbidden", "XAmzContentSHA256Mismatch":
		return e.code != "XAmzContentSHA256Mismatch"
	case "InvalidAccessKeyId", "SignatureDoesNotMatch":
		return false
	}
	return e.status == http.StatusForbidden && e.code == ""
}

func (e errInfo) kms() bool {
	return strings.HasPrefix(e.code, "KMS.") || strings.HasPrefix(e.code, "KMSInvalid") ||
		(e.denied() && strings.Contains(strings.ToLower(e.msg), "kms:"))
}

func (e errInfo) throttled() bool {
	switch e.code {
	case "SlowDown", "Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException", "ServiceUnavailable", "RequestThrottled":
		return true
	}
	return e.status == http.StatusServiceUnavailable || e.status == http.StatusTooManyRequests
}

func (e errInfo) notFound() bool {
	switch e.code {
	case "NoSuchKey", "NoSuchBucket", "NotFound", "NoSuchVersion":
		return true
	}
	return e.status == http.StatusNotFound && e.code == ""
}

// wrap turns a provider error into an error that callers can classify. The
// provider message may name resources but never carries object content.
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("s3 %s: %w", op, err)
	}
	var de *smithy.DeserializationError
	if errors.As(err, &de) {
		// The decoder's message quotes the offending value, which may be a
		// key name. Report the failure without it.
		e := classify(err)
		return fmt.Errorf("s3 %s: response could not be parsed (http status %d)", op, e.status)
	}
	e := classify(err)
	switch {
	case e.kms():
		return fmt.Errorf("s3 %s: %w: %w (%s)", op, ErrKeyUnavailable, connector.ErrDenied, e.code)
	case e.denied():
		return fmt.Errorf("s3 %s: %w (%s)", op, connector.ErrDenied, e.code)
	case e.throttled():
		return fmt.Errorf("s3 %s: %w (%s)", op, ErrThrottled, e.code)
	case e.code == "InvalidObjectState":
		return fmt.Errorf("s3 %s: %w", op, ErrArchived)
	case e.notFound():
		return fmt.Errorf("s3 %s: %w (%s)", op, connector.ErrNotFound, e.code)
	}
	return fmt.Errorf("s3 %s: %w", op, err)
}

// identityToken reads the token that a platform keeps up to date in a file, at
// every use and only from where the operator of the host allows it.
type identityToken struct {
	cfg  connector.Config
	path string
}

// GetIdentityToken implements stscreds.IdentityTokenRetriever.
func (t identityToken) GetIdentityToken() ([]byte, error) {
	b, err := t.cfg.File(context.Background(), t.path)
	if err != nil {
		return nil, fmt.Errorf("web_identity_token_file: %w", err)
	}
	return b, nil
}
