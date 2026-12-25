package googleworkspace

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "googleworkspace"

// Credential modes. The operator must choose one.
const (
	ModeServiceAccountKey = "service_account_key"
	ModeFederation        = "workload_identity_federation"
)

// What is read from mailboxes.
const (
	MailOff      = "off"
	MailMetadata = "metadata"
	MailContent  = "content"
)

// OAuth scopes, one per right.
const (
	scopeDriveMeta  = "https://www.googleapis.com/auth/drive.metadata.readonly"
	scopeDriveRead  = "https://www.googleapis.com/auth/drive.readonly"
	scopeDriveWrite = "https://www.googleapis.com/auth/drive"
	scopeLabels     = "https://www.googleapis.com/auth/drive.labels.readonly"
	scopeGmailMeta  = "https://www.googleapis.com/auth/gmail.metadata"
	scopeGmailRead  = "https://www.googleapis.com/auth/gmail.readonly"
	scopeUsers      = "https://www.googleapis.com/auth/admin.directory.user.readonly"
	scopeGroups     = "https://www.googleapis.com/auth/admin.directory.group.readonly"
	scopeMembers    = "https://www.googleapis.com/auth/admin.directory.group.member.readonly"
	scopeDomains    = "https://www.googleapis.com/auth/admin.directory.domain.readonly"
	googleDomain    = "googleapis.com"
	defaultSTS      = "https://sts.googleapis.com/v1/token"
	defaultIAM      = "https://iamcredentials.googleapis.com"
	defaultPageSize = 100
	defaultMaxPerms = 100000
	defaultRPS      = 10
	defaultInFlight = 4
)

// The API hosts. There is no setting for them: a delegated token acts for
// people of the domain and goes to Google only. Tests replace them.
var apiBases = struct{ token, drive, admin, gmail, labels string }{ //nolint:gosec // endpoint URLs, not credentials
	token: "https://oauth2.googleapis.com/token", drive: "https://www.googleapis.com",
	admin: "https://admin.googleapis.com", gmail: "https://gmail.googleapis.com", labels: "https://drivelabels.googleapis.com",
}

// testProviders are host:port values that tests treat as hosts of Google. It
// is empty in the product.
var testProviders = map[string]bool{}

func googleHost(u *url.URL) bool {
	return testProviders[u.Host] || connector.ProviderURL(u.String(), googleDomain)
}

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Google Workspace",
	Family:  "collaboration",
	Summary: "Shared drives, the My Drive of the people in scope, Gmail mailboxes, who can reach each file, and the directory of users, groups and domains.",
	Settings: []connector.Setting{
		{Key: "customer_id", Binds: true, Title: "Customer ID", Required: true, Help: "Shown in the Admin console under Account settings.", Example: "C01abc2de"},
		{Key: "admin_email", Binds: true, Title: "Administrator to act for", Required: true, Help: "An administrator with read access to users, groups and domains. Directory reads and shared drive administration run as this person.", Example: "datactl-reader@example.com"},
		{Key: "users", Binds: true, Title: "People in scope", Required: true, Help: "Comma-separated addresses, or * for every user of the customer. datactl never acts for a person outside this scope.", Example: "*"},
		{Key: "org_units", Binds: true, Title: "Organisational units", Help: "With users set to *, limit the scope to these units and the units below them.", Example: "/Finance,/Legal"},
		{Key: "exclude_users", Title: "People excluded", Help: "Comma-separated addresses that are never acted for."},
		{Key: "shared_drives", Title: "Read shared drives", Options: []string{"true", "false"}, Default: "true"},
		{Key: "my_drive", Title: "Read My Drive", Options: []string{"true", "false"}, Default: "true"},
		{Key: "mail", Binds: true, Title: "Gmail", Help: "off, metadata (senders, subjects, labels, sizes) or content (whole messages with attachments).", Options: []string{MailOff, MailMetadata, MailContent}, Default: MailOff},
		{Key: "mail_subjects", Title: "Store mail subjects", Help: "false (default) names a message by its date and an identifier and stores no subject, sender or label name of a person. true stores them.", Options: []string{"true", "false"}, Default: "false"},
		{Key: "drive_content", Title: "Read file content", Help: "false keeps the delegation to drive.metadata.readonly.", Options: []string{"true", "false"}, Default: "true"},
		{Key: "drive_labels", Title: "Read Drive labels", Options: []string{"true", "false"}, Default: "false"},
		{Key: "credential_mode", Title: "Credential mode", Required: true, Options: []string{ModeServiceAccountKey, ModeFederation}},
		{Key: "service_account_key", Title: "Service account key", Secret: true, Help: "The JSON key file of the service account that has domain-wide delegation."},
		{Key: "service_account_email", Binds: true, Title: "Service account", Help: "Federation: the delegated service account that the federated identity may sign for.", Example: "datactl-scan@contoso-prod.iam.gserviceaccount.com"},
		{Key: "audience", Binds: true, Title: "Federation audience", Example: "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/ci/providers/runner"},
		{Key: "subject_token_file", Binds: true, Host: connector.HostCredential, Title: "Subject token file", Help: "Absolute path on the server of the projected token, in a directory set aside for such files."},
		{Key: "subject_token_format", Title: "Subject token format", Options: []string{"text", "json"}, Default: "text"},
		{Key: "subject_token_field", Title: "Subject token field"},
		{Key: "subject_token_type", Title: "Subject token type", Default: "urn:ietf:params:oauth:token-type:jwt"},
		{Key: "sts_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "Security Token Service URL", Default: defaultSTS},
		{Key: "iam_credentials_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "IAM Credentials URL", Default: defaultIAM},
		{Key: "page_size", Title: "Listing page size", Default: "100"},
		{Key: "max_permission_reads", Title: "Permission reads per run", Help: "Upper bound of files whose permissions are read with a request of their own.", Default: "100000"},
		{Key: "change_user", Group: "changes", Title: "Administrator for changes", Help: "Leave empty to keep the source read-only. Changes to shared drives run as this administrator, changes to My Drive as the owner of the file.", Example: "datactl-change@example.com"},
		{Key: "change_service_account_key", Group: "changes", Secret: true, Title: "Service account key for changes", Help: "A second service account, delegated only the drive scope. It must not be the account that scans."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Remove one permission of a file, folder or shared drive, including link sharing",
			Grant: "Domain-wide delegation of https://www.googleapis.com/auth/drive for a second service account",
			Why:   "Drive has no narrower scope that deletes a permission. The account is used for approved changes only and only for people in scope.",
			Script: "gcloud iam service-accounts create datactl-change --project PROJECT\ngcloud iam service-accounts keys create change-key.json --iam-account datactl-change@PROJECT.iam.gserviceaccount.com\n" +
				"# Admin console > Security > API controls > Domain-wide delegation > Add new\n# Client ID of datactl-change, scope https://www.googleapis.com/auth/drive"},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: scopeDriveMeta + " (or " + scopeDriveRead + "), " + scopeUsers, Why: "List shared drives, files and their metadata, and the people in scope.", Revoke: "Admin console > Security > API controls > Domain-wide delegation: delete the client ID."},
		{Operation: "sample", Grant: scopeDriveRead, Why: "Read file content and exports.", Optional: true},
		{Operation: "discover", Grant: scopeGmailMeta + " (mail=metadata) or " + scopeGmailRead + " (mail=content)", Why: "Mailboxes and labels, and message content when asked.", Optional: true},
		{Operation: "permissions", Grant: scopeUsers + ", " + scopeGroups + ", " + scopeMembers + ", " + scopeDomains, Why: "Users, suspensions, groups with their members and the domains of the customer.", Optional: true},
		{Operation: "labels", Grant: scopeLabels, Why: "Names of Drive labels.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Files owned by people outside the scope are listed only through shared drives. Calendar, Chat, Sites and Vault are not read."},
		{Name: "sample", Support: "yes", Limits: "Google documents are exported, at most 10 MB by Google's limit."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by the plan and by the export limit."},
		{Name: "permissions", Support: "partial", Limits: "Drive permissions, shared drive members, directory groups and domains. Gmail delegation, target audience members and Cloud Identity policies are not read."},
		{Name: "activity", Support: "no"},
		{Name: "labels", Support: "partial", Limits: "Drive labels on files. Gmail labels are objects, not sensitivity labels."},
		{Name: "delta", Support: "yes", Limits: "Drive changes per shared drive and person, and Gmail history."},
		{Name: "change.remove_grant", Support: "partial", Limits: "Direct permissions of users, groups, domains and links. Owners and inherited permissions cannot be removed at the item."},
	},
	Notes: []string{
		"Domain-wide delegation lets whoever holds the key act for every person of the domain within the delegated scopes. datactl uses it only for the people in scope.",
		"An export of a Google document is limited to 10 MB.",
	},
}

var (
	emailForm    = regexp.MustCompile(`^[a-z0-9._%+'-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,}$`)
	customerForm = regexp.MustCompile(`^[A-Za-z0-9_]{2,40}$`)
	audienceForm = regexp.MustCompile(`^//iam\.googleapis\.com/[A-Za-z0-9_./-]{1,400}$`)
	saForm       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}@[a-z0-9.-]{1,120}\.gserviceaccount\.com$`)
)

type federation struct {
	audience, email, tokenFile, format, field, tokenType string
	sts, iam                                             *url.URL
}

type settings struct {
	customer, admin string
	allUsers        bool
	users           []string // when not allUsers
	orgUnits        []string
	excluded        []string

	sharedDrives, myDrive, content, labels, subjects bool
	mail                                             string

	mode               string
	fed                *federation
	pageSize, maxPerms int
	changeUser         string
}

func emails(v string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p == "" {
			continue
		}
		if !emailForm.MatchString(p) {
			return nil, errors.New("is not a list of e-mail addresses")
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{customer: g("customer_id"), admin: strings.ToLower(g("admin_email")), mail: g("mail"), mode: g("credential_mode"),
		sharedDrives: g("shared_drives") != "false", myDrive: g("my_drive") != "false", content: g("drive_content") != "false",
		labels: g("drive_labels") == "true", subjects: g("mail_subjects") == "true", changeUser: strings.ToLower(g("change_user"))}
	if !customerForm.MatchString(s.customer) {
		return nil, errors.New("customer_id is required, as the Admin console shows it")
	}
	if !emailForm.MatchString(s.admin) {
		return nil, errors.New("admin_email must be the address of an administrator")
	}
	var err error
	switch u := g("users"); u {
	case "":
		return nil, errors.New("users is required: name the people, or * for everybody")
	case "*":
		s.allUsers = true
	default:
		if s.users, err = emails(u); err != nil || len(s.users) == 0 {
			return nil, errors.New("users must be * or a list of e-mail addresses")
		}
	}
	if s.excluded, err = emails(g("exclude_users")); err != nil {
		return nil, fmt.Errorf("exclude_users %w", err)
	}
	for _, o := range strings.Split(g("org_units"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			if !strings.HasPrefix(o, "/") {
				return nil, errors.New("org_units are paths that begin with /")
			}
			s.orgUnits = append(s.orgUnits, strings.TrimRight(o, "/"))
		}
	}
	if len(s.orgUnits) > 0 && !s.allUsers {
		return nil, errors.New("org_units limit users=*; with named users leave it empty")
	}
	if s.changeUser != "" && !emailForm.MatchString(s.changeUser) {
		return nil, errors.New("change_user must be the address of an administrator")
	}
	switch s.mail {
	case MailOff, MailMetadata, MailContent:
	default:
		return nil, errors.New("mail must be off, metadata or content")
	}
	switch s.mode {
	case ModeServiceAccountKey:
	case ModeFederation:
		f := &federation{audience: g("audience"), email: g("service_account_email"), tokenFile: g("subject_token_file"),
			format: g("subject_token_format"), field: g("subject_token_field"), tokenType: g("subject_token_type")}
		switch {
		case !audienceForm.MatchString(f.audience):
			return nil, errors.New("audience must be the resource name of the pool provider, beginning with //iam.googleapis.com/")
		case !saForm.MatchString(f.email):
			return nil, errors.New("service_account_email is required for federation")
		case !strings.HasPrefix(f.tokenFile, "/"):
			return nil, errors.New("subject_token_file must be an absolute path")
		case f.format != "text" && f.format != "json", f.format == "json" && f.field == "":
			return nil, errors.New("subject_token_format must be text, or json with subject_token_field")
		}
		for key, into := range map[string]**url.URL{"sts_endpoint": &f.sts, "iam_credentials_endpoint": &f.iam} {
			u, err := url.Parse(g(key))
			if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Scheme != "https" && !testProviders[u.Host] {
				return nil, fmt.Errorf("%s must be an https URL", key)
			}
			u.Path = strings.TrimRight(u.Path, "/")
			*into = u
		}
		s.fed = f
	case "":
		return nil, errors.New("credential_mode must be chosen explicitly")
	default:
		return nil, fmt.Errorf("credential_mode %q is not supported", s.mode)
	}
	if s.pageSize, err = intSetting(g("page_size"), defaultPageSize, 1, 500); err != nil {
		return nil, fmt.Errorf("page_size %w", err)
	}
	if s.maxPerms, err = intSetting(g("max_permission_reads"), defaultMaxPerms, 0, 100_000_000); err != nil {
		return nil, fmt.Errorf("max_permission_reads %w", err)
	}
	return s, nil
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

func rule(v, purpose string) netx.Rule {
	u, _ := url.Parse(v)
	port := 443
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	} else if u.Scheme == "http" {
		port = 80
	}
	return netx.Rule{Host: u.Hostname(), Port: port, Purpose: "source googleworkspace " + purpose}
}

// Endpoints lists exactly the destinations the configuration needs. It reads
// no file and no environment variable.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	rules := []netx.Rule{rule(apiBases.token, "token service"), rule(apiBases.drive, "drive"), rule(apiBases.admin, "directory")}
	if s.mail != MailOff {
		rules = append(rules, rule(apiBases.gmail, "gmail"))
	}
	if s.labels {
		rules = append(rules, rule(apiBases.labels, "drive labels"))
	}
	if f := s.fed; f != nil {
		rules = append(rules, rule(f.sts.String(), "security token service"), rule(f.iam.String(), "signing for the service account"))
	}
	seen := map[string]bool{}
	var out []netx.Rule
	for _, r := range rules {
		if k := r.Host + ":" + strconv.Itoa(r.Port); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out, nil
}

// Open builds a session. It makes no request; Check proves the credential.
func (c *conn) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("googleworkspace: no network policy; refusing to connect")
	}
	return newSession(cfg, s, "service_account_key"), nil
}
