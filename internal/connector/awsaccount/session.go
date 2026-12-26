package awsaccount

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/s3"
	"github.com/ctlplne/datactl/internal/netx"
)

// wrapTransport replaces the transport below the request limits. Only tests set
// it, to lead the AWS host names to a stand-in.
var wrapTransport func(net *netx.Policy, base http.RoundTripper) http.RoundTripper

var (
	retryBase = 500 * time.Millisecond
	retryMax  = 30 * time.Second
)

// maxPages bounds every paged list, so that a provider that repeats a token
// cannot keep a scan busy for ever.
const maxPages = 2000

var errPages = errors.New("aws_account: the list did not end within the page limit")

type session struct {
	cfg  connector.Config
	set  *settings
	base *s3.AWS

	mu       sync.Mutex
	arn, own string // caller and its account
	accounts []*account
	denials  map[string]string // IAM action to the error code that refused it
	found    []found           // what the last listing in this session found
	complete bool              // that listing was complete
	groups   map[string]*groupSet
	backups  map[string]*backupSet
	unlisted cloudstore.Gaps // lists that the last listing could not complete
}

type account struct {
	id, name string
	state    string // state in the organisation; "" for the single account
	aws      *s3.AWS

	once    sync.Once
	regions []string
	off     []string // regions that are not enabled
	err     error
}

func open(ctx context.Context, cfg connector.Config) (*session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("aws_account: %w", err)
	}
	signIn := set.signIn
	signIn.Regions = set.regions
	if len(signIn.Regions) == 0 {
		signIn.Regions = knownRegions
	}
	signIn.Regions = append(append([]string(nil), signIn.Regions...), "us-east-1")
	var wrap func(http.RoundTripper) http.RoundTripper
	if wrapTransport != nil {
		wrap = func(base http.RoundTripper) http.RoundTripper { return wrapTransport(cfg.Net, base) }
	}
	base, err := s3.OpenAWS(ctx, cfg, signIn, wrap)
	if err != nil {
		return nil, err
	}
	return &session{cfg: cfg, set: set, base: base, denials: map[string]string{}, groups: map[string]*groupSet{}, backups: map[string]*backupSet{}}, nil
}

// Close implements connector.Session.
func (s *session) Close() error {
	s.base.Close()
	return nil
}

// sdk is the SDK configuration of one account for one region.
func (s *session) sdk(a *s3.AWS, region string) aws.Config {
	c := a.Config()
	c.Region = region
	// Every request goes to the host that is allowed for the service, not to a
	// host that carries the account number.
	c.AccountIDEndpointMode = aws.AccountIDEndpointModeDisabled
	c.Retryer = retryer
	c.RetryMaxAttempts = 6
	return c
}

func host(service, region string) *string {
	return aws.String("https://" + fmt.Sprintf(endpoints[service], region))
}

func retryer() aws.Retryer {
	return retry.NewStandard(func(o *retry.StandardOptions) {
		o.MaxAttempts = 6
		o.RateLimiter = unlimited{}
		o.Backoff = backoff{}
	})
}

type unlimited struct{}

func (unlimited) GetToken(context.Context, uint) (func() error, error) {
	return func() error { return nil }, nil
}
func (unlimited) AddTokens(uint) error { return nil }

// backoff waits as long as the Retry-After of the answer says, and otherwise
// twice as long after every attempt, with jitter.
type backoff struct{}

func (backoff) BackoffDelay(attempt int, err error) (time.Duration, error) {
	var re *smithyhttp.ResponseError
	if errors.As(err, &re) && re.Response != nil && re.Response.Response != nil {
		if n, perr := strconv.Atoi(strings.TrimSpace(re.Response.Header.Get("Retry-After"))); perr == nil && n >= 0 {
			return min(time.Duration(n)*time.Second, retryMax), nil
		}
	}
	d := retryBase << min(attempt, 10)
	if d > retryMax || d <= 0 {
		d = retryMax
	}
	return time.Duration(rand.Int64N(int64(d)/2+1)) + d/2, nil
}

// opError is a refused or failed call. Its text names the operation and the
// error code of AWS, and nothing else: provider messages quote ARNs, request
// parameters and addresses.
type opError struct {
	action, code string
	state        connector.ObjectState
	cause        error
}

func (e *opError) Error() string { return "aws_account " + e.action + ": " + e.code }

func (e *opError) Is(target error) bool {
	return target == connector.ErrDenied && e.state == connector.StateDenied
}

// Unwrap keeps cancellation and egress refusals visible to callers.
func (e *opError) Unwrap() error { return e.cause }

var deniedCodes = map[string]bool{
	"AccessDenied": true, "AccessDeniedException": true, "UnauthorizedOperation": true, "AuthorizationError": true,
	"NotAuthorized": true, "AllAccessDisabled": true,
}

// offCodes are the documented codes of a service that the account has not
// subscribed to.
var offCodes = map[string]bool{"OptInRequired": true, "SubscriptionRequiredException": true}

var throttleCodes = map[string]bool{
	"Throttling": true, "ThrottlingException": true, "RequestLimitExceeded": true, "TooManyRequestsException": true,
	"RequestThrottled": true, "ProvisionedThroughputExceededException": true, "SlowDown": true, "LimitExceededException": true,
}

// credentialCodes mean that the credential itself is not accepted.
var credentialCodes = map[string]bool{
	"InvalidClientTokenId": true, "UnrecognizedClientException": true, "SignatureDoesNotMatch": true,
	"InvalidAccessKeyId": true, "ExpiredToken": true, "ExpiredTokenException": true,
}

func errorCode(err error) (code string, status int) {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		code = ae.ErrorCode()
	}
	var re interface{ HTTPStatusCode() int }
	if errors.As(err, &re) {
		status = re.HTTPStatusCode()
	}
	return code, status
}

// hasCode reports whether AWS answered with one of the codes, which some calls
// use to say that there is nothing to return.
func hasCode(err error, codes ...string) bool {
	code, _ := errorCode(err)
	for _, c := range codes {
		if code == c {
			return true
		}
	}
	return false
}

// failed classifies an error of a call that needs the IAM action.
func (s *session) failed(action string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	code, status := errorCode(err)
	// A role that cannot be assumed fails the first call that needs it.
	if strings.Contains(err.Error(), "operation error STS: AssumeRole") {
		action = "sts:AssumeRole"
	}
	e := &opError{action: action, code: code, state: connector.StateUnreadable}
	var de *smithy.DeserializationError
	switch {
	case errors.Is(err, netx.ErrNotAllowed):
		e.code, e.cause = "the host of this region is not allowed", netx.ErrNotAllowed
	case errors.As(err, &de):
		e.code = "the answer could not be read"
	case offCodes[code]:
		e.state = connector.StateOff
	case deniedCodes[code] || code == "" && status == http.StatusForbidden || action == "sts:GetCallerIdentity" && credentialCodes[code]:
		e.state = connector.StateDenied
		if e.code == "" {
			e.code = "AccessDenied"
		}
		s.mu.Lock()
		s.denials[action] = e.code
		s.mu.Unlock()
	case throttleCodes[code] || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable:
		e.state = connector.StateThrottled
	case code == "":
		e.code = fmt.Sprintf("request failed (http status %d)", status)
	}
	return e
}

// outcome says how the node of a list that failed is stored.
func outcome(err error) (connector.ObjectState, string) {
	var e *opError
	switch {
	case err == nil:
		return connector.StatePresent, ""
	case errors.As(err, &e):
		switch e.state {
		case connector.StateDenied:
			return e.state, "access denied: " + e.action + " (" + e.code + ")"
		case connector.StateOff:
			return e.state, "the account has not subscribed to the service: " + e.action
		case connector.StateThrottled:
			return e.state, "AWS kept refusing for load: " + e.action + "; the next scan tries again"
		}
		return e.state, "could not be listed: " + e.action + " (" + e.code + ")"
	}
	return connector.StateUnreadable, "could not be listed completely"
}

// reason says what could not be read about one store.
func reason(err error) string {
	var e *opError
	if errors.As(err, &e) {
		if e.state == connector.StateDenied {
			return "denied: " + e.action
		}
		return "not read: " + e.action + " (" + e.code + ")"
	}
	return "not read"
}

// probeKey marks a context in which only the first page of each list and a few
// items are read, which Check does to try each permission.
type probeKey struct{}

// probeItems is how many items Check looks at per list.
const probeItems = 1

func probing(ctx context.Context) bool { return ctx.Value(probeKey{}) != nil }

func limit[T any](ctx context.Context, list []T) []T {
	if probing(ctx) && len(list) > probeItems {
		return list[:probeItems]
	}
	return list
}

// pages calls next until it returns an empty token.
func pages(ctx context.Context, next func(token *string) (*string, error)) error {
	var token *string
	for range maxPages {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := next(token)
		if err != nil {
			return err
		}
		if n == nil || *n == "" || probing(ctx) {
			return nil
		}
		token = n
	}
	return errPages
}

func (s *session) identify(ctx context.Context) error {
	s.mu.Lock()
	done := s.own != ""
	s.mu.Unlock()
	if done {
		return nil
	}
	c := sts.NewFromConfig(s.sdk(s.base, s.set.home))
	r, err := c.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return s.failed("sts:GetCallerIdentity", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.arn, s.own = aws.ToString(r.Arn), aws.ToString(r.Account)
	if !isAccountID(s.own) {
		s.own = ""
		return errors.New("aws_account: the token service returned no account number")
	}
	return nil
}

func itoa(n int) string { return strconv.Itoa(n) }

func isAccountID(v string) bool {
	if len(v) != 12 {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
