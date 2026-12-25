package awsaccount

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/s3"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "aws_account"

const (
	// ScopeAccount reads one account.
	ScopeAccount = "account"
	// ScopeOrganization reads every active account of the organisation.
	ScopeOrganization = "organization"
	// ScopeUnit reads every account below one organisational unit.
	ScopeUnit = "organizational_unit"

	defaultParallel = 4
	globalRegion    = "global"
)

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Amazon Web Services account or organisation",
	Family:  "cloud",
	Summary: "Finds the data stores of an AWS account or of every account of an organisation, says which are public, unencrypted or without backup, and reads who can reach them through IAM and resource policies. It reads no content.",
	Settings: []connector.Setting{
		{Key: "scope", Title: "What to read", Options: []string{ScopeAccount, ScopeOrganization, ScopeUnit}, Default: ScopeAccount,
			Help: "organizational_unit reads the accounts below one unit. organization lists the accounts with AWS Organizations and takes a role in each. Sign in with the management account or a delegated administrator."},
		{Key: "organizational_unit_id", Title: "Organisational unit ID", Help: "For organizational_unit: the unit, or a root, for example ou-ab12-34cd5678.", Example: "ou-ab12-34cd5678"},
		{Key: "regions", Title: "Regions", Help: "Comma-separated regions. Empty reads every region that is enabled for each account.", Example: "eu-west-1,eu-central-1"},
		{Key: "home_region", Title: "Home region", Help: "Region of the token service and of the list of enabled regions.", Default: "us-east-1"},
		{Key: "credential_mode", Title: "Credential mode", Required: true,
			Options:     []string{s3.ModeStatic, s3.ModeAssumeRole, s3.ModeWebIdentity, s3.ModeInstanceRole, s3.ModeContainer},
			HostOptions: []string{s3.ModeInstanceRole, s3.ModeContainer}, Default: s3.ModeAssumeRole,
			Help: "instance_role and container_role sign in with the identity of the server itself."},
		{Key: "access_key_id", Title: "Access key ID", Help: "Static key, or the base key used to assume a role."},
		{Key: "secret_access_key", Title: "Secret access key", Secret: true},
		{Key: "session_token", Title: "Session token", Secret: true, Help: "Only for temporary static credentials."},
		{Key: "role_arn", Title: "Role ARN", Help: "Role to assume. Required for assume_role and web_identity."},
		{Key: "external_id", Title: "External ID", Help: "Sent when a role is assumed, here and in the member accounts. Required for an organisation."},
		{Key: "member_role_name", Title: "Role in member accounts", Help: "Name of the role that each member account has for datactl. Required for an organisation.", Example: "datactl-inventory"},
		{Key: "role_session_name", Title: "Role session name", Default: "datactl"},
		{Key: "web_identity_token_file", Host: connector.HostCredential, Title: "Web identity token file", Help: "Absolute path of the projected token on the server, in a directory set aside for such files."},
		{Key: "container_credentials_uri", Binds: true, Title: "Container credentials URI", Help: "Full URL of the container credentials endpoint, for container_role."},
		{Key: "container_authorization_token", Title: "Container authorization token", Secret: true},
	},
	Permissions: manifest(),
	Operations: []connector.Operation{
		{Name: "discover", Support: "partial", Limits: "The services of the permission list, in the commercial partition. Stores that run on virtual machines are not found. AWS Backup vaults and AWS Resource Explorer are not read."},
		{Name: "permissions", Support: "partial", Limits: "IAM users, groups, roles and their identity policies, role trust policies, and resource policies of S3, DynamoDB, OpenSearch, EFS, SQS, SNS, Kinesis, MSK and Secrets Manager. Service control policies, resource control policies, session policies, VPC endpoint policies and KMS key policies are not read. Permission boundaries are named and not evaluated."},
		{Name: "sample", Support: "no", Limits: "No content is read. Add a store as a source of its own to inspect it."},
		{Name: "full_read", Support: "no"},
		{Name: "activity", Support: "no", Limits: "CloudTrail is not read."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no", Limits: "Every scan lists again."},
	},
	Notes: []string{
		"public means configured so that anyone on the internet can reach or read the store: a public address with a security group open to the internet, a public snapshot or image, or a policy or ACL for everyone. Network access lists, routes and firewalls in front are not read.",
		"A service or region that AWS refuses is reported as denied, never as empty.",
		"The calls are control plane calls, which AWS does not charge for. S3 list and configuration requests are charged like other S3 requests. CloudTrail records every call.",
	},
}

type settings struct {
	org        bool     // many accounts, found through AWS Organizations
	unit       string   // only the accounts below this unit
	regions    []string // empty: every enabled region
	home       string
	signIn     s3.SignIn
	memberRole string
}

var (
	regionPattern = regexp.MustCompile(`^[a-z]{2}(-gov)?(-[a-z]+)+-[0-9]$`)
	unitID        = regexp.MustCompile(`^(ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}|r-[0-9a-z]{4,32})$`)
	roleName      = regexp.MustCompile(`^[\w+=,.@-]{1,64}$`)
	externalID    = regexp.MustCompile(`^[\w+=,.@:/-]+$`)
)

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{home: g("home_region"), memberRole: g("member_role_name"), signIn: s3.SignIn{
		Mode: g("credential_mode"), AccessKeyID: g("access_key_id"), RoleARN: g("role_arn"), ExternalID: g("external_id"),
		SessionName: g("role_session_name"), TokenFile: g("web_identity_token_file"),
	}}
	switch g("scope") {
	case ScopeAccount:
	case ScopeOrganization:
		s.org = true
	case ScopeUnit:
		s.org, s.unit = true, g("organizational_unit_id")
		if !unitID.MatchString(s.unit) {
			return nil, errors.New("organizational_unit_id must be the ID of an organisational unit or a root")
		}
	default:
		return nil, errors.New("scope must be account, organization or organizational_unit")
	}
	checkRegion := func(r string) error {
		if !regionPattern.MatchString(r) {
			return fmt.Errorf("%q is not the name of an AWS region", r)
		}
		if strings.HasPrefix(r, "cn-") || strings.HasPrefix(r, "us-gov-") {
			return fmt.Errorf("region %s: only the commercial AWS partition is supported", r)
		}
		return nil
	}
	if err := checkRegion(s.home); err != nil {
		return nil, err
	}
	for r := range strings.SplitSeq(g("regions"), ",") {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		if err := checkRegion(r); err != nil {
			return nil, err
		}
		if !slices.Contains(s.regions, r) {
			s.regions = append(s.regions, r)
		}
	}
	s.signIn.Region = s.home
	if n := len(s.signIn.ExternalID); n > 0 && (n < 2 || n > 1224 || !externalID.MatchString(s.signIn.ExternalID)) {
		return nil, errors.New("external_id has characters that AWS does not accept, or is shorter than 2")
	}
	switch s.signIn.Mode {
	case s3.ModeStatic:
		if s.signIn.AccessKeyID == "" {
			return nil, errors.New("access_key_id is required for static credentials")
		}
	case s3.ModeAssumeRole:
		if s.signIn.AccessKeyID == "" || s.signIn.RoleARN == "" {
			return nil, errors.New("assume_role needs access_key_id for the base credential and role_arn")
		}
	case s3.ModeWebIdentity:
		if s.signIn.RoleARN == "" || s.signIn.TokenFile == "" {
			return nil, errors.New("web_identity needs role_arn and web_identity_token_file")
		}
	case s3.ModeInstanceRole:
	case s3.ModeContainer:
		u, err := url.Parse(g("container_credentials_uri"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return nil, errors.New("container_role needs container_credentials_uri, a full http or https URL")
		}
		s.signIn.ContainerURL = u
	default:
		return nil, errors.New("credential_mode is not supported")
	}
	if s.org {
		if !roleName.MatchString(s.memberRole) {
			return nil, errors.New("an organisation needs member_role_name, the name of the role in each member account")
		}
		if s.signIn.ExternalID == "" {
			return nil, errors.New("an organisation needs external_id, which the roles of the member accounts require")
		}
	}
	return s, nil
}

// knownRegions are the regions of the commercial partition whose endpoints may
// be reached when the setting names none. A region that AWS adds later is
// reported as unreadable until it is added here or named in the settings.
var knownRegions = []string{
	"af-south-1", "ap-east-1", "ap-east-2", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-south-2",
	"ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7",
	"ca-central-1", "ca-west-1", "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1",
	"eu-west-2", "eu-west-3", "il-central-1", "me-central-1", "me-south-1", "mx-central-1", "sa-east-1", "us-east-1",
	"us-east-2", "us-west-1", "us-west-2",
}

// endpoints are the hosts of the regional services that are called. %s is the
// region.
var endpoints = map[string]string{
	"aoss":                "aoss.%s.amazonaws.com",
	"backup":              "backup.%s.amazonaws.com",
	"redshift-serverless": "redshift-serverless.%s.amazonaws.com",
	"bedrock-agent":       "bedrock-agent.%s.amazonaws.com",
	"dynamodb":            "dynamodb.%s.amazonaws.com",
	"ec2":                 "ec2.%s.amazonaws.com",
	"efs":                 "elasticfilesystem.%s.amazonaws.com",
	"elasticache":         "elasticache.%s.amazonaws.com",
	"es":                  "es.%s.amazonaws.com",
	"fsx":                 "fsx.%s.amazonaws.com",
	"kafka":               "kafka.%s.amazonaws.com",
	"kinesis":             "kinesis.%s.amazonaws.com",
	"memorydb":            "memory-db.%s.amazonaws.com",
	"rds":                 "rds.%s.amazonaws.com",
	"redshift":            "redshift.%s.amazonaws.com",
	"sagemaker":           "api.sagemaker.%s.amazonaws.com",
	"secretsmanager":      "secretsmanager.%s.amazonaws.com",
	"sns":                 "sns.%s.amazonaws.com",
	"sqs":                 "sqs.%s.amazonaws.com",
}

const (
	iamHost = "iam.amazonaws.com"
	orgHost = "organizations.us-east-1.amazonaws.com"
)

// Endpoints implements connector.Connector. Only the AWS hosts of the services
// that are read, in the configured regions, are allowed.
func (c *conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("aws_account: %w", err)
	}
	regions := set.regions
	if len(regions) == 0 {
		regions = knownRegions
	}
	var out []netx.Rule
	add := func(host, why string) {
		out = append(out, netx.Rule{Host: host, Port: 443, Purpose: why})
	}
	add(iamHost, "IAM users, roles and policies")
	if set.org {
		add(orgHost, "list of accounts")
	}
	if !slices.Contains(regions, set.home) {
		regions = append(slices.Clone(regions), set.home)
	}
	for _, r := range regions {
		add("sts."+r+".amazonaws.com", "token service")
		for _, h := range endpoints {
			add(fmt.Sprintf(h, r), "inventory")
		}
	}
	// Bucket reads go to the host of the bucket's region, with the bucket name
	// in front, and the list of buckets goes to us-east-1.
	for _, r := range append(slices.Clone(regions), "us-east-1") {
		add("s3."+r+".amazonaws.com", "bucket settings")
		add("*.s3."+r+".amazonaws.com", "bucket settings")
		add("*.s3-control."+r+".amazonaws.com", "account public access block and access points")
	}
	switch set.signIn.Mode {
	case s3.ModeInstanceRole:
		out = append(out, netx.Rule{Host: "169.254.169.254", Port: 80, Purpose: "instance role credentials"})
	case s3.ModeContainer:
		u := set.signIn.ContainerURL
		port := 80
		if u.Scheme == "https" {
			port = 443
		}
		if p := u.Port(); p != "" {
			if _, err := fmt.Sscan(p, &port); err != nil {
				return nil, errors.New("aws_account: the port of container_credentials_uri is not a number")
			}
		}
		out = append(out, netx.Rule{Host: u.Hostname(), Port: port, Purpose: "container credentials"})
	}
	return out, nil
}

// Open implements connector.Connector.
func (c *conn) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	return open(ctx, cfg)
}
