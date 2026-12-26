package dynamodb

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodbstreams"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/s3"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "dynamodb"

// Register makes the connector available to connector.Lookup.
func Register() { connector.Register(New()) }

// New returns the connector without registering it.
func New() connector.Connector { return &conn{} }

type conn struct{}

const changeGrant = "remove_grant"

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Amazon DynamoDB",
	Family:  "document",
	Summary: "Reads DynamoDB tables, their indexes, streams, backups and exports, reads items with a bounded share of the read capacity, and reports who can reach each table through IAM and resource policies.",
	Settings: []connector.Setting{
		{Key: "regions", Binds: true, Title: "Regions", Required: true, Example: "eu-west-1,eu-central-1", Help: "Comma separated regions whose tables are read."},
		{Key: "tables", Title: "Tables", Default: "*", Example: "orders-*,customers", Help: "Comma separated table names or patterns with *."},
		{Key: "credential_mode", Binds: true, Title: "Credential mode", Required: true, Default: s3.ModeAssumeRole,
			Options:     []string{s3.ModeStatic, s3.ModeAssumeRole, s3.ModeWebIdentity, s3.ModeInstanceRole, s3.ModeContainer},
			HostOptions: []string{s3.ModeInstanceRole, s3.ModeContainer}},
		{Key: "access_key_id", Title: "Access key ID"},
		{Key: "secret_access_key", Title: "Secret access key", Secret: true},
		{Key: "session_token", Title: "Session token", Secret: true},
		{Key: "role_arn", Title: "Role ARN"},
		{Key: "external_id", Title: "External ID"},
		{Key: "role_session_name", Title: "Role session name", Default: "datactl"},
		{Key: "web_identity_token_file", Host: connector.HostCredential, Title: "Web identity token file"},
		{Key: "container_credentials_uri", Binds: true, Title: "Container credentials URI"},
		{Key: "container_authorization_token", Title: "Container authorization token", Secret: true},
		{Key: "schema_items", Title: "Items inspected per table for the field list", Default: "100", Help: "0 to 1000. 0 lists the key attributes only."},
		{Key: "capacity_percent", Title: "Share of the read capacity, percent", Default: "10", Help: "For a table with provisioned capacity: the share that reading may use, 1 to 100."},
		{Key: "read_units_per_second", Title: "Read units a second for on-demand tables", Default: "50", Help: "On-demand tables have no capacity to take a share of, and AWS charges for every unit that is read."},
		{Key: "change_access_key_id", Group: "changes", Title: "Access key ID for changes"},
		{Key: "change_secret_access_key", Group: "changes", Title: "Secret access key for changes", Secret: true},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "dynamodb:ListTables, DescribeTable, DescribeContinuousBackups, DescribeTimeToLive, ListBackups, ListExports, DescribeExport",
			Why: "Lists the tables and the copies of them.", Revoke: "Delete the policy."},
		{Operation: "sample", Grant: "dynamodb:Scan on the tables", Why: "Reads items for classification. It uses read capacity.", Revoke: "Delete the statement."},
		{Operation: "permissions", Grant: "iam:GetAccountAuthorizationDetails, dynamodb:GetResourcePolicy", Why: "Reads who can reach the tables.", Revoke: "Delete the statement."},
		{Operation: "delta", Grant: "dynamodb:DescribeStream, GetShardIterator, GetRecords on the streams", Why: "Learns from the streams which tables changed. No record is kept.", Optional: true},
		{Operation: "change." + changeGrant, Grant: "For another identity: dynamodb:GetResourcePolicy, PutResourcePolicy, DeleteResourcePolicy on the tables", Why: "Takes one statement out of a resource policy after approval.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Tables of the configured regions with their indexes, stream, time to live and replicas, backups and exports to S3."},
		{Name: "sample", Support: "yes", Limits: "Parts of a parallel scan, chosen by the seed. Binary values are not read."},
		{Name: "full_read", Support: "yes", Limits: "A parallel scan. It cannot resume."},
		{Name: "permissions", Support: "partial", Limits: "As the account connector: service control policies, session policies, endpoint and key policies are not read; permission boundaries are named and not evaluated."},
		{Name: "delta", Support: "partial", Limits: "Only tables with a stream. Records are kept for 24 hours."},
		{Name: "activity", Support: "no", Limits: "CloudTrail is not read."},
		{Name: "labels", Support: "no"},
		{Name: "change." + changeGrant, Support: "partial", Limits: "Statements of a resource policy that have a Sid."},
	},
	Changes: []connector.ChangeKind{
		{ID: changeGrant, Title: "Remove a statement from a table's resource policy", Grant: "dynamodb:PutResourcePolicy and DeleteResourcePolicy", Why: "Ends what the statement gives to everybody it names."},
	},
	Notes: []string{
		"Reading items uses read capacity of the table. With on-demand capacity AWS charges for each unit.",
		"Items are read eventually consistent.",
	},
}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

type settings struct {
	regions      []string
	tables       []string
	signIn       s3.SignIn
	schemaItems  int
	percent      int
	onDemandRate int
	changeKey    string
}

var regionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

func list(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func parseSettings(cfg connector.Config) (settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := settings{regions: list(g("regions")), tables: list(g("tables")), changeKey: g("change_access_key_id"), signIn: s3.SignIn{
		Mode: g("credential_mode"), AccessKeyID: g("access_key_id"), RoleARN: g("role_arn"), ExternalID: g("external_id"),
		SessionName: g("role_session_name"), TokenFile: g("web_identity_token_file"),
	}}
	if len(s.regions) == 0 || len(s.regions) > 40 {
		return s, errors.New("regions names 1 to 40 regions")
	}
	for _, r := range s.regions {
		if !regionPattern.MatchString(r) || strings.HasPrefix(r, "cn-") || strings.HasPrefix(r, "us-gov-") {
			return s, fmt.Errorf("%q is not a region of the commercial partition", r)
		}
	}
	number := func(key string, low, high int) (int, error) {
		n, err := strconv.Atoi(g(key))
		if err != nil || n < low || n > high {
			return 0, fmt.Errorf("%s must be a number from %d to %d", key, low, high)
		}
		return n, nil
	}
	var err error
	if s.schemaItems, err = number("schema_items", 0, 1000); err != nil {
		return s, err
	}
	if s.percent, err = number("capacity_percent", 1, 100); err != nil {
		return s, err
	}
	if s.onDemandRate, err = number("read_units_per_second", 1, 100000); err != nil {
		return s, err
	}
	if s.signIn.Mode == s3.ModeContainer {
		u, err := url.Parse(g("container_credentials_uri"))
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return s, errors.New("container_credentials_uri must be a full URL")
		}
		s.signIn.ContainerURL = u
	}
	s.signIn.Regions = append(slices.Clone(s.regions), "us-east-1")
	s.signIn.Region = s.regions[0]
	return s, nil
}

func tableHost(region string) string   { return "dynamodb." + region + ".amazonaws.com" }
func streamsHost(region string) string { return "streams.dynamodb." + region + ".amazonaws.com" }

const iamHost = "iam.amazonaws.com"

// Endpoints allows the AWS hosts that are read, in the configured regions.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("dynamodb: %w", err)
	}
	out := []netx.Rule{{Host: iamHost, Port: 443, Purpose: "IAM users, roles and policies"}}
	add := func(host, why string) { out = append(out, netx.Rule{Host: host, Port: 443, Purpose: why}) }
	for _, r := range s.signIn.Regions {
		add("sts."+r+".amazonaws.com", "token service")
	}
	for _, r := range s.regions {
		add(tableHost(r), "tables and items")
		add(streamsHost(r), "change streams")
	}
	switch s.signIn.Mode {
	case s3.ModeInstanceRole:
		out = append(out, netx.Rule{Host: "169.254.169.254", Port: 80, Purpose: "instance role credentials"})
	case s3.ModeContainer:
		u := s.signIn.ContainerURL
		port := 80
		if u.Scheme == "https" {
			port = 443
		}
		if p := u.Port(); p != "" {
			if port, err = strconv.Atoi(p); err != nil {
				return nil, errors.New("dynamodb: the port of container_credentials_uri is not a number")
			}
		}
		out = append(out, netx.Rule{Host: u.Hostname(), Port: port, Purpose: "container credentials"})
	}
	return out, nil
}

// wrapTransport replaces the transport below the request limits. Only tests set
// it, to lead the AWS host names to a stand-in.
var wrapTransport func(net *netx.Policy, base http.RoundTripper) http.RoundTripper

type session struct {
	set  settings
	cfg  connector.Config
	base *s3.AWS

	account, arn string

	mu     sync.Mutex
	notes  []string
	pacers map[string]*pacer
}

func openSession(ctx context.Context, cfg connector.Config, set settings) (*session, error) {
	var wrap func(http.RoundTripper) http.RoundTripper
	if wrapTransport != nil {
		wrap = func(base http.RoundTripper) http.RoundTripper { return wrapTransport(cfg.Net, base) }
	}
	base, err := s3.OpenAWS(ctx, cfg, set.signIn, wrap)
	if err != nil {
		return nil, err
	}
	s := &session{set: set, cfg: cfg, base: base, pacers: map[string]*pacer{}}
	c := sts.NewFromConfig(s.sdk(set.regions[0]))
	r, err := c.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		base.Close()
		return nil, fail("sts:GetCallerIdentity", err)
	}
	s.account, s.arn = aws.ToString(r.Account), aws.ToString(r.Arn)
	if !regexp.MustCompile(`^[0-9]{12}$`).MatchString(s.account) {
		base.Close()
		return nil, errors.New("dynamodb: the token service returned no account number")
	}
	return s, nil
}

// Open signs in.
func (*conn) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("dynamodb: %w", err)
	}
	return openSession(ctx, cfg, set)
}

func (s *session) Close() error { s.base.Close(); return nil }

func (s *session) sdk(region string) aws.Config {
	c := s.base.Config()
	c.Region = region
	c.AccountIDEndpointMode = aws.AccountIDEndpointModeDisabled
	c.Retryer = func() aws.Retryer {
		return retry.NewStandard(func(o *retry.StandardOptions) { o.MaxAttempts = 6; o.MaxBackoff = 20 * time.Second })
	}
	return c
}

func (s *session) tables(region string) *ddb.Client {
	return ddb.NewFromConfig(s.sdk(region), func(o *ddb.Options) { o.BaseEndpoint = aws.String("https://" + tableHost(region)) })
}

func (s *session) streams(region string) *dynamodbstreams.Client {
	return dynamodbstreams.NewFromConfig(s.sdk(region), func(o *dynamodbstreams.Options) { o.BaseEndpoint = aws.String("https://" + streamsHost(region)) })
}

func (s *session) note(n string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.notes, n) && len(s.notes) < 50 {
		s.notes = append(s.notes, n)
	}
}

// Notes implements connector.Noter.
func (s *session) Notes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.notes)
}

// awsError is a refusal or failure, with the code of AWS and never its text,
// which can quote keys and policies.
type awsError struct{ action, code string }

func (e *awsError) Error() string { return "dynamodb: " + e.action + " failed (" + e.code + ")" }

func (e *awsError) Unwrap() error {
	switch e.code {
	case "AccessDeniedException", "AccessDenied", "UnrecognizedClientException", "InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredTokenException":
		return connector.ErrDenied
	case "ResourceNotFoundException", "BackupNotFoundException", "ExportNotFoundException":
		return connector.ErrNotFound
	}
	return nil
}

func fail(action string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		return &awsError{action, api.ErrorCode()}
	}
	return fmt.Errorf("dynamodb: %s: no answer", action)
}

func hasCode(err error, code string) bool {
	var api smithy.APIError
	return errors.As(err, &api) && api.ErrorCode() == code
}

// pacer spaces the pages of one table so that reading stays within its share of
// the capacity.
type pacer struct {
	mu   sync.Mutex
	rate float64 // read units a second
	next time.Time
}

// pause waits between two pages. Tests replace it to see how long.
var pause = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (p *pacer) wait(ctx context.Context) error {
	p.mu.Lock()
	d := time.Until(p.next)
	p.mu.Unlock()
	if d <= 0 {
		return ctx.Err()
	}
	return pause(ctx, d)
}

func (p *pacer) used(units float64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	p.next = p.next.Add(time.Duration(units / p.rate * float64(time.Second)))
}

// jitter spreads the start of parallel segments.
func jitter() time.Duration { return time.Duration(rand.IntN(20)) * time.Millisecond } //nolint:gosec // not a secret

// Leaving names what was set up for datactl.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	who := "the IAM identity of datactl"
	if m := regexp.MustCompile(`^arn:aws:(?:iam::[0-9]{12}:(?:user|role)|sts::[0-9]{12}:assumed-role)/([\w+=,.@/-]+)$`).FindStringSubmatch(identity); m != nil {
		who = "the IAM identity " + strings.Split(m[1], "/")[0]
	}
	out := []connector.LeavingStep{{Title: "Delete " + who + ", its policy and its access keys", Where: "in IAM of the account"}}
	if k := cfg.Setting(descriptor, "change_access_key_id"); k != "" {
		out = append(out, connector.LeavingStep{Title: "Delete the identity for changes and its access keys", Where: "in IAM of the account"})
	}
	return out
}
