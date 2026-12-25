package gcs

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
const Kind = "gcs"

// Credential modes. The operator must choose one; there is no implicit chain.
const (
	ModeServiceAccountKey = "service_account_key"
	ModeFederation        = "workload_identity_federation"
	ModeMetadata          = "metadata_server"
)

const (
	defaultConcurrency = 4
	defaultRPS         = 50
	defaultPageSize    = 1000
	maxPageSize        = 1000
	defaultACLObjects  = 100000
	defaultAPI         = "https://storage.googleapis.com"
	defaultToken       = "https://oauth2.googleapis.com/token" //nolint:gosec // an endpoint URL, not a credential
	defaultCRM         = "https://cloudresourcemanager.googleapis.com"
	defaultSTS         = "https://sts.googleapis.com/v1/token"
	defaultIAM         = "https://iamcredentials.googleapis.com"
	// googleDomain holds every API host of Google Cloud.
	googleDomain = "googleapis.com"
)

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Google Cloud Storage",
	Family:  "object",
	Summary: "Buckets, folders, objects, generations, protection settings and who can reach them in Google Cloud Storage, including IAM with conditions, managed folders, ACLs and HMAC keys.",
	Settings: []connector.Setting{
		{Key: "project", Title: "Project ID", Help: "Project that owns the buckets. Needed to list buckets, HMAC keys and project IAM; not needed when buckets are named.", Example: "contoso-data-prod"},
		{Key: "buckets", Title: "Buckets", Help: "Comma-separated bucket names. Empty lists every bucket of the project."},
		{Key: "endpoint", Binds: true, Title: "API endpoint URL", Help: "Defaults to https://storage.googleapis.com. Set it for a private endpoint, restricted.googleapis.com or an emulator.", Default: defaultAPI},
		{Key: "allow_plaintext_endpoint", Binds: true, Title: "Allow plain HTTP", Help: "true declares that the endpoints are an emulator or private store on a trusted network. Without it, no credential is ever sent over http.", Options: []string{"true", "false"}, Default: "false"},
		{Key: "ca_file", Binds: true, Host: connector.HostFile, Title: "CA bundle file", Help: "PEM file on the server with the certificate authorities that sign the endpoint certificates, in a directory set aside for such files. Not for metadata_server or workload_identity_federation."},
		{Key: "credential_mode", Title: "Credential mode", Required: true, Options: []string{ModeServiceAccountKey, ModeFederation, ModeMetadata}, HostOptions: []string{ModeMetadata}},
		{Key: "service_account_key", Title: "Service account key", Secret: true, Help: "The JSON key file of the service account. Only client_email, private_key_id and private_key are used."},
		{Key: "token_endpoint", Binds: true, Title: "Token endpoint URL", Help: "OAuth token endpoint for service account keys. The token_uri inside the key is ignored so that the allowed destinations are known in advance.", Default: defaultToken},
		{Key: "audience", Binds: true, Title: "Federation audience", Help: "For workload_identity_federation: the full resource name of the pool provider.", Example: "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/ci/providers/runner"},
		{Key: "service_account_email", Binds: true, Title: "Service account to impersonate", Help: "Optional. The federated token is exchanged for a token of this service account with the read-only storage scope.", Example: "datactl-scan@contoso-data-prod.iam.gserviceaccount.com"},
		{Key: "subject_token_file", Binds: true, Host: connector.HostCredential, Title: "Subject token file", Help: "Absolute path on the server of the token that the platform projects, in a directory set aside for such files. Read at every token fetch.", Example: "/etc/datactl/secrets/gcp-token"},
		{Key: "subject_token_format", Title: "Subject token format", Help: "text when the file is the token, json when the token is a field of a JSON document.", Options: []string{"text", "json"}, Default: "text"},
		{Key: "subject_token_field", Title: "Subject token field", Help: "Name of the field that holds the token, for the json format."},
		{Key: "subject_token_type", Title: "Subject token type", Default: "urn:ietf:params:oauth:token-type:jwt"},
		{Key: "sts_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "Security Token Service URL", Help: "A host outside googleapis.com has to be allowed by the operator of the server.", Default: defaultSTS},
		{Key: "iam_credentials_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "IAM Credentials URL", Help: "Used to impersonate the service account. A host outside googleapis.com has to be allowed by the operator of the server.", Default: defaultIAM},
		{Key: "project_iam", Title: "Read project IAM", Help: "true reads the IAM policy of the project through Cloud Resource Manager (needs resourcemanager.projects.getIamPolicy and adds that endpoint).", Options: []string{"true", "false"}, Default: "false"},
		{Key: "resource_manager_endpoint", Binds: true, Title: "Resource Manager URL", Default: defaultCRM},
		{Key: "hmac_keys", Title: "Read HMAC keys", Help: "true lists the HMAC keys of the project (needs storage.hmacKeys.list and project).", Options: []string{"true", "false"}, Default: "false"},
		{Key: "list_versions", Title: "List noncurrent generations", Options: []string{"true", "false"}, Default: "false"},
		{Key: "list_soft_deleted", Title: "List soft-deleted objects", Options: []string{"true", "false"}, Default: "false"},
		{Key: "folder_depth", Title: "Folder depth", Help: "Report name prefixes down to this depth as folders on buckets without a hierarchical namespace. 0 reports none.", Default: "0"},
		{Key: "owner_metadata_key", Title: "Owner metadata key", Help: "Custom metadata key that names the data owner. Read from the listing at no extra request."},
		{Key: "max_acl_objects", Title: "Objects whose ACL is read", Help: "Upper bound of objects per bucket whose ACLs are read when uniform bucket-level access is off.", Default: "100000"},
		{Key: "page_size", Title: "Listing page size", Default: "1000"},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "roles/storage.objectViewer on the bucket (storage.objects.list, storage.objects.get) and roles/storage.legacyBucketReader or a custom role with storage.buckets.get; storage.buckets.list on the project to list buckets", Why: "List buckets and objects and read their settings.", Revoke: "gcloud storage buckets remove-iam-policy-binding gs://BUCKET --member=serviceAccount:EMAIL --role=ROLE"},
		{Operation: "sample", Grant: "storage.objects.get (included in roles/storage.objectViewer)", Why: "Read bounded byte ranges for classification.", Optional: true},
		{Operation: "permissions", Grant: "storage.buckets.getIamPolicy, storage.managedFolders.list, storage.managedFolders.getIamPolicy, storage.folders.list, storage.objects.getIamPolicy (object ACLs), storage.hmacKeys.list, resourcemanager.projects.getIamPolicy", Why: "Read who can reach each bucket.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Buckets, folders (hierarchical namespace buckets), managed folders, objects, optional noncurrent generations and soft-deleted objects."},
		{Name: "sample", Support: "yes", Limits: "Ranged GET pinned to the listed generation."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by the plan."},
		{Name: "permissions", Support: "partial", Limits: "Bucket and managed folder IAM with conditions, project IAM (optional), bucket and object ACLs when uniform bucket-level access is off, public access prevention, HMAC keys. IAM conditions are not evaluated. Organisation policy, deny policies, VPC Service Controls and Google group membership are not read."},
		{Name: "activity", Support: "no", Limits: "Cloud Audit Logs and usage logs are not read."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no", Limits: "Pub/Sub notifications are not consumed; scans list again."},
	},
	Notes: []string{
		"Objects in the ARCHIVE storage class are readable at once; only their retrieval fee differs.",
		"Objects encrypted with a customer-supplied key cannot be read; they are reported as encrypted.",
		"Listing cost is one Class A operation per page of up to 1,000 objects.",
	},
}

// metadataURL is the metadata server of the machine. Tests replace it.
var metadataURL = "http://metadata.google.internal"

// testProviders are host:port values that tests treat as hosts of Google. It is
// empty in the product.
var testProviders = map[string]bool{}

// googleHost reports a URL that a token of the machine's own identity may go to.
func googleHost(u *url.URL) bool {
	return testProviders[u.Host] || connector.ProviderURL(u.String(), googleDomain)
}

// hostCredential reports a mode whose token comes from the machine that runs
// the connector, from its metadata server or a token it projected.
func hostCredential(mode string) bool { return mode == ModeMetadata || mode == ModeFederation }

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
	projectID  = regexp.MustCompile(`^[a-z][a-z0-9-]{4,60}[a-z0-9]$`)
)

type settings struct {
	project     string
	buckets     []string
	api         *url.URL
	plain       bool
	caFile      string
	mode        string
	tokenURL    *url.URL
	fed         *federation
	metadata    *url.URL
	crm         *url.URL
	projectIAM  bool
	hmac        bool
	listVersion bool
	listDeleted bool
	folderDepth int
	ownerKey    string
	maxACL      int
	pageSize    int
}

// federation is the configuration of workload identity federation. It is made
// of single settings: the credential configuration file of Google can name any
// URL, file or program and is not accepted.
type federation struct {
	audience, email, tokenFile, format, field, tokenType string
	sts, iam                                             *url.URL
}

var (
	serviceAccountEmail = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}@[a-z0-9.-]{1,120}\.gserviceaccount\.com$`)
	audienceForm        = regexp.MustCompile(`^//iam\.googleapis\.com/[A-Za-z0-9_./-]{1,400}$`)
)

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{project: g("project"), mode: g("credential_mode"), caFile: g("ca_file"), ownerKey: g("owner_metadata_key"), plain: g("allow_plaintext_endpoint") == "true",
		projectIAM: g("project_iam") == "true", hmac: g("hmac_keys") == "true", listVersion: g("list_versions") == "true", listDeleted: g("list_soft_deleted") == "true"}
	u := func(key string, allowPlain bool) (*url.URL, error) {
		v, err := parseURL(g(key), allowPlain)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		return v, nil
	}
	var err error
	if s.api, err = u("endpoint", s.plain); err != nil {
		return nil, err
	}
	s.api.Path = strings.TrimRight(s.api.Path, "/")
	if s.project != "" && !projectID.MatchString(s.project) {
		return nil, errors.New("project is not a valid project ID")
	}
	s.buckets = splitList(g("buckets"))
	slices.Sort(s.buckets)
	s.buckets = slices.Compact(s.buckets)
	for _, b := range s.buckets {
		if !bucketName.MatchString(b) {
			return nil, fmt.Errorf("bucket name %q is not valid", b)
		}
	}
	if s.project == "" && len(s.buckets) == 0 {
		return nil, errors.New("project or buckets is required")
	}
	if (s.projectIAM || s.hmac) && s.project == "" {
		return nil, errors.New("project_iam and hmac_keys need project")
	}
	switch s.mode {
	case ModeServiceAccountKey:
		if s.tokenURL, err = u("token_endpoint", s.plain); err != nil {
			return nil, err
		}
	case ModeFederation:
		f := &federation{audience: g("audience"), email: g("service_account_email"), tokenFile: g("subject_token_file"),
			format: g("subject_token_format"), field: g("subject_token_field"), tokenType: g("subject_token_type")}
		switch {
		case !audienceForm.MatchString(f.audience):
			return nil, errors.New("audience must be the resource name of the pool provider, beginning with //iam.googleapis.com/")
		case !strings.HasPrefix(f.tokenFile, "/"):
			return nil, errors.New("subject_token_file must be an absolute path")
		case f.email != "" && !serviceAccountEmail.MatchString(f.email):
			return nil, errors.New("service_account_email is not the e-mail address of a service account")
		case f.format != "text" && f.format != "json":
			return nil, errors.New("subject_token_format must be text or json")
		case f.format == "json" && f.field == "":
			return nil, errors.New("subject_token_field is required for the json format")
		}
		if f.sts, err = u("sts_endpoint", s.plain); err != nil {
			return nil, err
		}
		if f.iam, err = u("iam_credentials_endpoint", s.plain); err != nil {
			return nil, err
		}
		f.iam.Path = strings.TrimRight(f.iam.Path, "/")
		s.fed = f
	case ModeMetadata:
		// The request to the metadata server carries no secret, so plain http
		// is how it is meant to be reached.
		if s.metadata, err = parseURL(metadataURL, true); err != nil {
			return nil, fmt.Errorf("metadata server: %w", err)
		}
	case "":
		return nil, errors.New("credential_mode must be chosen explicitly")
	default:
		return nil, fmt.Errorf("credential_mode %q is not supported", s.mode)
	}
	if s.projectIAM {
		if s.crm, err = u("resource_manager_endpoint", s.plain); err != nil {
			return nil, err
		}
	}
	if hostCredential(s.mode) {
		// A token that comes from the machine goes to Google and nowhere else.
		if !googleHost(s.api) || s.crm != nil && !googleHost(s.crm) {
			return nil, fmt.Errorf("%s signs in with what the server holds: endpoint and resource_manager_endpoint have to be https hosts of %s", s.mode, googleDomain)
		}
		if s.caFile != "" {
			return nil, fmt.Errorf("ca_file cannot be used with %s", s.mode)
		}
	}
	if s.folderDepth, err = intSetting(g("folder_depth"), 0, 0, 16); err != nil {
		return nil, fmt.Errorf("folder_depth: %w", err)
	}
	if s.pageSize, err = intSetting(g("page_size"), defaultPageSize, 1, maxPageSize); err != nil {
		return nil, fmt.Errorf("page_size: %w", err)
	}
	if s.maxACL, err = intSetting(g("max_acl_objects"), defaultACLObjects, 0, 100_000_000); err != nil {
		return nil, fmt.Errorf("max_acl_objects: %w", err)
	}
	return s, nil
}

// parseURL accepts an http or https URL without credentials. Plain http needs
// the operator's declaration.
func parseURL(v string, allowPlain bool) (*url.URL, error) {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("must be an http or https URL with a host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("must not contain credentials, a query or a fragment")
	}
	if u.Scheme == "http" && !allowPlain {
		return nil, errors.New("plain http is refused; set allow_plaintext_endpoint=true to declare an emulator or private store")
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

func rule(u *url.URL, purpose string) netx.Rule {
	return netx.Rule{Host: u.Hostname(), Port: urlPort(u), Purpose: "source gcs " + purpose}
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
	rules := []netx.Rule{rule(s.api, "storage API")}
	if s.tokenURL != nil {
		rules = append(rules, rule(s.tokenURL, "token service"))
	}
	if f := s.fed; f != nil {
		rules = append(rules, rule(f.sts, "security token service"))
		if f.email != "" {
			rules = append(rules, rule(f.iam, "service account impersonation"))
		}
	}
	if s.metadata != nil {
		rules = append(rules, rule(s.metadata, "metadata server"))
	}
	if s.crm != nil {
		rules = append(rules, rule(s.crm, "resource manager"))
	}
	seen := map[string]bool{}
	var out []netx.Rule
	for _, r := range rules {
		if k := r.Host + ":" + strconv.Itoa(r.Port); !seen[k] {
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
		return nil, errors.New("gcs: no network policy; refusing to connect")
	}
	return newSession(ctx, cfg, s)
}
