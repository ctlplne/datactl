package s3

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "s3"

// Credential modes. The operator must choose one; there is no implicit chain.
const (
	ModeStatic       = "static"
	ModeAssumeRole   = "assume_role"
	ModeWebIdentity  = "web_identity"
	ModeInstanceRole = "instance_role"
	ModeContainer    = "container_role"
)

const (
	defaultConcurrency = 4
	defaultRPS         = 50
	defaultPageSize    = 1000
	maxPageSize        = 1000
	imdsHost           = "169.254.169.254"
)

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Amazon S3 and S3-compatible storage",
	Family:  "object",
	Summary: "Buckets, objects, versions, bucket protection settings and who can reach them, for AWS S3, MinIO, Ceph RGW and StorageGRID.",
	Settings: []connector.Setting{
		{Key: "flavor", Title: "Store type", Help: "aws for Amazon S3. minio, ceph or other for S3-compatible stores. Defaults to aws without an endpoint and other with one.", Options: []string{"aws", "minio", "ceph", "storagegrid", "other"}},
		{Key: "region", Title: "Region", Help: "Region used for signing and for the AWS endpoint. S3-compatible stores usually accept us-east-1.", Default: "us-east-1"},
		{Key: "regions", Title: "Additional regions", Help: "Comma-separated regions of buckets outside the main region. Only these regional endpoints are allowed.", Example: "eu-west-1,ap-southeast-2"},
		{Key: "endpoint", Binds: true, Title: "Endpoint URL", Help: "Base URL of an S3-compatible store. Leave empty for AWS.", Example: "https://minio.example.internal:9000"},
		{Key: "addressing", Title: "Addressing style", Help: "path puts the bucket in the path. virtual puts it in the host name and needs wildcard DNS. auto is virtual on AWS and path elsewhere.", Options: []string{"auto", "path", "virtual"}, Default: "auto"},
		{Key: "ca_file", Binds: true, Host: connector.HostFile, Title: "CA bundle file", Example: "/etc/datactl/secrets/store-ca.pem", Help: "PEM file on the server with the certificate authorities that sign the store's certificate, in a directory set aside for such files. The system roots are used when empty."},
		{Key: "credential_mode", Title: "Credential mode", Required: true, Options: []string{ModeStatic, ModeAssumeRole, ModeWebIdentity, ModeInstanceRole, ModeContainer}, HostOptions: []string{ModeInstanceRole, ModeContainer}, Default: ModeStatic,
			Help: "instance_role and container_role sign in with the identity of the server itself."},
		{Key: "access_key_id", Title: "Access key ID", Help: "Static key, or the base key used to assume a role."},
		{Key: "secret_access_key", Title: "Secret access key", Secret: true},
		{Key: "session_token", Title: "Session token", Secret: true, Help: "Only for temporary static credentials."},
		{Key: "role_arn", Title: "Role ARN", Help: "Role to assume. Required for assume_role and web_identity."},
		{Key: "external_id", Title: "External ID", Help: "Sent when assuming the role."},
		{Key: "role_session_name", Title: "Role session name", Default: "datactl"},
		{Key: "web_identity_token_file", Host: connector.HostCredential, Title: "Web identity token file", Help: "Absolute path of the projected token on the server, in a directory set aside for such files."},
		{Key: "sts_endpoint", Binds: true, Title: "STS endpoint URL", Help: "Required for assume_role and web_identity on a store that is not AWS."},
		{Key: "container_credentials_uri", Binds: true, Title: "Container credentials URI", Help: "Full URL of the container credentials endpoint, for container_role."},
		{Key: "container_authorization_token", Title: "Container authorization token", Secret: true},
		{Key: "buckets", Title: "Buckets", Help: "Comma-separated bucket names. Empty lists every bucket the credential can see; a credential without ListAllMyBuckets then needs this list."},
		{Key: "list_versions", Title: "List object versions", Help: "true lists every version and delete marker of versioned buckets. Costs more requests.", Default: "false", Options: []string{"true", "false"}},
		{Key: "folder_depth", Title: "Folder depth", Help: "Report key prefixes down to this depth as folders. 0 reports none.", Default: "0"},
		{Key: "owner_metadata_key", Title: "Owner metadata key", Help: "User metadata key that names the data owner, for example owner. Read with HEAD requests."},
		{Key: "max_head_requests", Title: "HEAD requests per discovery", Help: "Upper bound of HEAD requests that read owner metadata and detect encryption or denial per object. 0 disables. Defaults to 1000 when an owner key is set.", Example: "1000"},
		{Key: "page_size", Title: "Listing page size", Default: "1000"},
		{Key: "excess_check", Title: "Excess permission check", Help: "simulate asks IAM to simulate write actions for the identity (AWS only; needs iam:SimulatePrincipalPolicy and adds the iam.amazonaws.com endpoint). off reports the result as unknown.", Options: []string{"simulate", "off"}, Default: "off"},
		{Key: "admin_access_key_id", Title: "MinIO admin access key ID", Help: "MinIO only. Reads users, groups and policy attachments through the admin API."},
		{Key: "admin_extra_users", Title: "MinIO users to inspect", Help: "Comma-separated MinIO user names that are in no group. The admin API does not list users in a form this connector can read, so users are found through groups and this list."},
		{Key: "admin_secret_key", Title: "MinIO admin secret key", Secret: true},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "s3:ListAllMyBuckets, s3:ListBucket, s3:ListBucketVersions, s3:GetBucketLocation, s3:GetBucketVersioning, s3:GetEncryptionConfiguration, s3:GetBucketObjectLockConfiguration, s3:GetLifecycleConfiguration, s3:GetReplicationConfiguration, s3:GetBucketLogging, s3:GetBucketPublicAccessBlock, s3:GetBucketPolicyStatus", Why: "List buckets and objects and read their protection settings.", Revoke: "Remove the statement from the user or role policy."},
		{Operation: "sample", Grant: "s3:GetObject, s3:GetObjectVersion", Why: "Read bounded byte ranges for classification.", Optional: true},
		{Operation: "permissions", Grant: "s3:GetBucketPolicy, s3:GetBucketAcl, s3:ListAccessPoints (s3control), s3:GetAccessPointPolicy (s3control), s3:GetAccountPublicAccessBlock (s3control)", Why: "Read who can reach each bucket.", Optional: true},
		{Operation: "permissions", Grant: "iam:SimulatePrincipalPolicy on the identity's own ARN", Why: "Detect write permissions beyond the manifest without trying them.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Buckets, folders (optional), objects and versions. Bucket protection settings that a store does not implement are reported as unsupported."},
		{Name: "sample", Support: "yes", Limits: "Ranged GET up to the plan's byte limit. Archived objects are reported unsupported until restored."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by the plan; very large objects are read in ranges."},
		{Name: "permissions", Support: "partial", Limits: "Bucket policies, bucket ACLs, public access blocks and access point policies. Object ACLs, IAM identity policies, SCPs and VPC endpoint policies are not read. MinIO users, groups and policy attachments need an admin credential."},
		{Name: "activity", Support: "partial", Limits: "Server access logs and CloudTrail data event files that are written to a bucket. See the activity feeds."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no", Limits: "Event notifications are not consumed; scans list again."},
	},
	Notes: []string{
		"Multipart and encrypted objects have ETags that are not content hashes; they are reported with a different digest prefix.",
		"Objects in GLACIER and DEEP_ARCHIVE classes need a restore before they can be read.",
		"Listing cost is one request per 1000 keys. Bucket protection reads cost about a dozen requests per bucket.",
	},
}

// settings is the validated configuration.
type settings struct {
	flavor     string
	region     string
	regions    []string
	endpoint   *url.URL // nil for AWS
	addressing string   // path or virtual
	caFile     string
	mode       string

	accessKeyID  string
	roleARN      string
	externalID   string
	sessionName  string
	tokenFile    string
	stsEndpoint  *url.URL
	containerURL *url.URL

	// Endpoint overrides that only tests set; parseSettings never fills them.
	iamEndpoint, controlEndpoint *url.URL

	buckets     []string
	listVersion bool
	folderDepth int
	ownerKey    string
	maxHead     int
	pageSize    int
	simulate    bool

	adminKeyID string
	adminUsers []string
}

func (s *settings) isAWS() bool { return s.flavor == "aws" }

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{
		flavor: strings.ToLower(g("flavor")), region: g("region"), caFile: g("ca_file"),
		mode: g("credential_mode"), accessKeyID: g("access_key_id"), roleARN: g("role_arn"),
		externalID: g("external_id"), sessionName: g("role_session_name"), tokenFile: g("web_identity_token_file"),
		ownerKey: g("owner_metadata_key"), adminKeyID: g("admin_access_key_id"),
	}
	if ep := g("endpoint"); ep != "" {
		u, err := parseURL(ep)
		if err != nil {
			return nil, fmt.Errorf("endpoint: %w", err)
		}
		s.endpoint = u
	}
	if s.flavor == "" {
		s.flavor = "aws"
		if s.endpoint != nil {
			s.flavor = "other"
		}
	}
	if !slices.Contains([]string{"aws", "minio", "ceph", "storagegrid", "other"}, s.flavor) {
		return nil, fmt.Errorf("flavor %q is not supported", s.flavor)
	}
	if s.isAWS() && s.endpoint != nil {
		return nil, errors.New("an endpoint needs a flavor other than aws")
	}
	if !s.isAWS() && s.endpoint == nil {
		return nil, errors.New("endpoint is required for an S3-compatible store")
	}
	if s.region == "" {
		s.region = "us-east-1"
	}
	for _, r := range splitList(g("regions")) {
		if r != s.region {
			s.regions = append(s.regions, r)
		}
	}
	switch g("addressing") {
	case "", "auto":
		s.addressing = "path"
		if s.isAWS() {
			s.addressing = "virtual"
		}
	case "path", "virtual":
		s.addressing = g("addressing")
	default:
		return nil, fmt.Errorf("addressing %q is not supported", g("addressing"))
	}
	switch s.mode {
	case ModeStatic:
		if s.accessKeyID == "" {
			return nil, errors.New("access_key_id is required for static credentials")
		}
	case ModeAssumeRole:
		if s.accessKeyID == "" || s.roleARN == "" {
			return nil, errors.New("assume_role needs access_key_id for the base credential and role_arn")
		}
	case ModeWebIdentity:
		if s.roleARN == "" || s.tokenFile == "" {
			return nil, errors.New("web_identity needs role_arn and web_identity_token_file")
		}
		if !strings.HasPrefix(s.tokenFile, "/") {
			return nil, errors.New("web_identity_token_file must be an absolute path")
		}
	case ModeInstanceRole:
	case ModeContainer:
		if g("container_credentials_uri") == "" {
			return nil, errors.New("container_role needs container_credentials_uri")
		}
		u, err := parseURL(g("container_credentials_uri"))
		if err != nil {
			return nil, fmt.Errorf("container_credentials_uri: %w", err)
		}
		s.containerURL = u
	case "":
		return nil, errors.New("credential_mode must be chosen explicitly")
	default:
		return nil, fmt.Errorf("credential_mode %q is not supported", s.mode)
	}
	if v := g("sts_endpoint"); v != "" {
		u, err := parseURL(v)
		if err != nil {
			return nil, fmt.Errorf("sts_endpoint: %w", err)
		}
		s.stsEndpoint = u
	} else if !s.isAWS() && (s.mode == ModeAssumeRole || s.mode == ModeWebIdentity) {
		return nil, errors.New("sts_endpoint is required for this credential mode on a store that is not AWS")
	}
	s.buckets = splitList(g("buckets"))
	slices.Sort(s.buckets)
	s.buckets = slices.Compact(s.buckets)
	s.listVersion = g("list_versions") == "true"
	var err error
	if s.folderDepth, err = intSetting(g("folder_depth"), 0, 0, 16); err != nil {
		return nil, fmt.Errorf("folder_depth: %w", err)
	}
	if s.pageSize, err = intSetting(g("page_size"), defaultPageSize, 1, maxPageSize); err != nil {
		return nil, fmt.Errorf("page_size: %w", err)
	}
	headDefault := 0
	if s.ownerKey != "" {
		headDefault = 1000
	}
	if s.maxHead, err = intSetting(g("max_head_requests"), headDefault, 0, 10_000_000); err != nil {
		return nil, fmt.Errorf("max_head_requests: %w", err)
	}
	s.adminUsers = splitList(g("admin_extra_users"))
	s.simulate = g("excess_check") == "simulate"
	if s.simulate && !s.isAWS() {
		return nil, errors.New("excess_check simulate is available on AWS only")
	}
	if s.adminKeyID != "" && s.flavor != "minio" {
		return nil, errors.New("admin credentials are supported for the minio flavor only")
	}
	return s, nil
}

func parseURL(v string) (*url.URL, error) {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("must be an http or https URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("must not contain credentials")
	}
	return u, nil
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func intSetting(v string, def, lo, hi int) (int, error) {
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("must be a number from %d to %d", lo, hi)
	}
	return n, nil
}

func urlPort(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return n
	}
	if u.Scheme == "http" {
		return 80
	}
	return 443
}

func hostRules(u *url.URL, purpose string, wildcard bool) []netx.Rule {
	h := u.Hostname()
	rules := []netx.Rule{{Host: h, Port: urlPort(u), Purpose: purpose}}
	if wildcard && net.ParseIP(h) == nil {
		rules = append(rules, netx.Rule{Host: "*." + h, Port: urlPort(u), Purpose: purpose + " (virtual-hosted buckets)"})
	}
	return rules
}

// Endpoints lists exactly the destinations the configuration needs.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	return s.endpoints(), nil
}

func (s *settings) endpoints() []netx.Rule {
	src := "source " + "s3"
	var rules []netx.Rule
	virtual := s.addressing == "virtual"
	if s.isAWS() {
		for _, r := range append([]string{s.region}, s.regions...) {
			base := "s3." + r + ".amazonaws.com"
			rules = append(rules, netx.Rule{Host: base, Port: 443, Purpose: src + " S3 " + r})
			if virtual {
				if len(s.buckets) > 0 {
					for _, b := range s.buckets {
						rules = append(rules, netx.Rule{Host: b + "." + base, Port: 443, Purpose: src + " bucket " + b})
					}
				} else {
					rules = append(rules, netx.Rule{Host: "*." + base, Port: 443, Purpose: src + " buckets in " + r})
				}
			}
			rules = append(rules, netx.Rule{Host: "*.s3-control." + r + ".amazonaws.com", Port: 443, Purpose: src + " account settings and access points " + r})
		}
		rules = append(rules, netx.Rule{Host: "sts." + s.region + ".amazonaws.com", Port: 443, Purpose: src + " caller identity and role assumption"})
		if s.simulate {
			rules = append(rules, netx.Rule{Host: "iam.amazonaws.com", Port: 443, Purpose: src + " policy simulation"})
		}
	} else {
		rules = append(rules, hostRules(s.endpoint, src+" endpoint", virtual)...)
	}
	if s.stsEndpoint != nil {
		rules = append(rules, hostRules(s.stsEndpoint, src+" token service", false)...)
	}
	switch s.mode {
	case ModeInstanceRole:
		rules = append(rules, netx.Rule{Host: imdsHost, Port: 80, Purpose: src + " instance metadata credentials"})
	case ModeContainer:
		rules = append(rules, hostRules(s.containerURL, src+" container credentials", false)...)
	}
	return dedupeRules(rules)
}

func dedupeRules(in []netx.Rule) []netx.Rule {
	seen := map[string]bool{}
	var out []netx.Rule
	for _, r := range in {
		k := r.Host + ":" + strconv.Itoa(r.Port)
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

// Open builds a session. It makes no request; Check proves the credential.
func (c *conn) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("s3: no network policy; refusing to connect")
	}
	return newSession(ctx, cfg, s)
}

// retryBase is the first backoff delay; tests shorten it.
var retryBase = 500 * time.Millisecond
