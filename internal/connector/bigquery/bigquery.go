package bigquery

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
const Kind = "bigquery"

// Ways to sign in. The operator chooses one; there is no default chain.
const (
	ModeServiceAccountKey = "service_account_key"
	ModeFederation        = "workload_identity_federation"
	ModeMetadata          = "metadata_server"
)

const (
	googleDomain      = "googleapis.com"
	defaultAPI        = "https://bigquery.googleapis.com"
	defaultCRM        = "https://cloudresourcemanager.googleapis.com"
	defaultIAMRoles   = "https://iam.googleapis.com"
	defaultHub        = "https://analyticshub.googleapis.com"
	defaultToken      = "https://oauth2.googleapis.com/token" //nolint:gosec // an endpoint URL, not a credential
	defaultSTS        = "https://sts.googleapis.com/v1/token"
	defaultCreds      = "https://iamcredentials.googleapis.com" //nolint:gosec // an endpoint URL, not a credential
	defaultMaxBilled  = 1 << 30
	defaultTimeoutSec = 120
	// A scan asks for the read-only scope. Every read of BigQuery and of
	// Resource Manager accepts it, queries included. Two reads do not list it:
	// roles.get wants the IAM scope, and the listings of Analytics Hub want the
	// BigQuery scope. Each of those uses a token of its own. Changes need the
	// cloud platform scope (authorization scopes on each method page).
	scopeRead   = "https://www.googleapis.com/auth/cloud-platform.read-only"
	scopeRoles  = "https://www.googleapis.com/auth/iam"
	scopeHub    = "https://www.googleapis.com/auth/bigquery"
	scopeChange = "https://www.googleapis.com/auth/cloud-platform"
)

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Google BigQuery",
	Family:  "analytics",
	Summary: "Datasets, tables, views, snapshots, external and BigLake tables and Analytics Hub listings of a Google Cloud project, who can read them through IAM, dataset entries and authorised views, and samples of rows.",
	Settings: []connector.Setting{
		{Key: "project", Title: "Project ID", Required: true, Example: "contoso-data-prod"},
		{Key: "datasets", Title: "Datasets", Help: "Comma separated dataset IDs. Empty reads every dataset of the project."},
		{Key: "credential_mode", Title: "Credential mode", Required: true, Options: []string{ModeServiceAccountKey, ModeFederation, ModeMetadata}, HostOptions: []string{ModeMetadata}},
		{Key: "service_account_key", Title: "Service account key", Secret: true, Help: "The JSON key file of the service account."},
		{Key: "audience", Binds: true, Title: "Federation audience", Example: "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/ci/providers/runner"},
		{Key: "service_account_email", Binds: true, Title: "Service account to impersonate", Help: "Optional, with federation."},
		{Key: "subject_token_file", Binds: true, Host: connector.HostCredential, Title: "Subject token file", Help: "Absolute path on the server of the token that the platform projects."},
		{Key: "subject_token_type", Title: "Subject token type", Default: "urn:ietf:params:oauth:token-type:jwt"},
		{Key: "query_views", Title: "Sample views and external tables with a query", Options: []string{"true", "false"}, Default: "false",
			Help: "Those cannot be listed. Each sample is a query that bills up to max_bytes_billed."},
		{Key: "max_bytes_billed", Title: "Most bytes billed for one query", Default: strconv.Itoa(defaultMaxBilled)},
		{Key: "activity_region", Title: "Region of the job history", Example: "region-eu", Help: "Empty reads no activity."},
		{Key: "listing_location", Title: "Location of Analytics Hub exchanges", Example: "eu", Help: "Empty reads no listings."},
		{Key: "api_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "BigQuery API URL", Default: defaultAPI},
		{Key: "resource_manager_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "Resource Manager URL", Default: defaultCRM},
		{Key: "iam_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "IAM URL", Default: defaultIAMRoles},
		{Key: "listing_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "Analytics Hub URL", Default: defaultHub},
		{Key: "token_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "Token endpoint URL", Default: defaultToken},
		{Key: "sts_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "Security Token Service URL", Default: defaultSTS},
		{Key: "iam_credentials_endpoint", Binds: true, Host: connector.HostEndpoint, ProviderHosts: []string{googleDomain}, Title: "IAM Credentials URL", Default: defaultCreds},
		{Key: "change_service_account_key", Binds: true, Group: "changes", Secret: true, Title: "Key of the service account for changes", Help: "Another service account than the one that scans."},
		{Key: "change_user", Binds: true, Group: "changes", Title: "Service account for changes", Example: "datactl-change@contoso-data-prod.iam.gserviceaccount.com"},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "roles/bigquery.metadataViewer on the project", Why: "List datasets and tables and read their settings.", Revoke: "gcloud projects remove-iam-policy-binding PROJECT --member=serviceAccount:EMAIL --role=roles/bigquery.metadataViewer"},
		{Operation: "permissions", Grant: "a custom role with bigquery.datasets.getIamPolicy, bigquery.tables.getIamPolicy, bigquery.rowAccessPolicies.list, resourcemanager.projects.getIamPolicy, iam.roles.get, and analyticshub.listings.list for listings", Why: "Read who can reach the data.", Optional: true},
		{Operation: "sample", Grant: "roles/bigquery.dataViewer on the datasets to sample; bigquery.jobs.create on the project only with query_views", Why: "Read sampled rows.", Optional: true},
		{Operation: "activity", Grant: "bigquery.jobs.listAll and bigquery.jobs.create on the project", Why: "Read the job history.", Optional: true},
		{Operation: "change.remove_grant", Grant: "a custom role with resourcemanager.projects.getIamPolicy and setIamPolicy, bigquery.datasets.get, getIamPolicy, update and setIamPolicy, bigquery.tables.getIamPolicy and setIamPolicy", Why: "Remove one member after review.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "One project. Routines and models are not listed."},
		{Name: "sample", Support: "partial", Limits: "tabledata.list for tables and snapshots. Views, materialised and external tables only with query_views. Columns with policy tags are not read."},
		{Name: "full_read", Support: "partial", Limits: "Bounded by the plan."},
		{Name: "permissions", Support: "partial", Limits: "IAM of the project, its folders and organisation where readable, dataset entries, table IAM, authorised views and datasets, listings. Deny policies, group members, policy tag readers and row policy grantees are not read."},
		{Name: "activity", Support: "partial", Limits: "INFORMATION_SCHEMA.JOBS_BY_PROJECT of one region: queries of this project, 180 days."},
		{Name: "delta", Support: "no", Limits: "BigQuery has no change feed of its catalogue; scans list again."},
		{Name: "labels", Support: "no"},
		{Name: "change.remove_grant", Support: "yes", Limits: "One member from one IAM binding of the project or a table, or one dataset access entry."},
	},
	Changes: []connector.ChangeKind{{ID: "remove_grant", Title: "Remove one member from one binding or dataset entry",
		Grant: "resourcemanager.projects.getIamPolicy and setIamPolicy, bigquery.datasets.get, getIamPolicy, update and setIamPolicy, bigquery.tables.getIamPolicy and setIamPolicy",
		Why:   "Only these read and write the three places where access is given.", Script: changeScript}},
	Notes: []string{"Metadata and tabledata.list bill no query bytes. Every query has maximumBytesBilled."},
}

const changeScript = `gcloud iam service-accounts create datactl-change --project PROJECT
gcloud iam roles create datactlChange --project PROJECT --permissions=resourcemanager.projects.getIamPolicy,resourcemanager.projects.setIamPolicy,bigquery.datasets.get,bigquery.datasets.getIamPolicy,bigquery.datasets.update,bigquery.datasets.setIamPolicy,bigquery.tables.getIamPolicy,bigquery.tables.setIamPolicy
gcloud projects add-iam-policy-binding PROJECT --member=serviceAccount:datactl-change@PROJECT.iam.gserviceaccount.com --role=projects/PROJECT/roles/datactlChange`

// testBase sends every request of the APIs to one stand-in. It is nil in the
// product.
var testBase *url.URL

// metadataURL is the metadata server of the machine.
var metadataURL = "http://metadata.google.internal"

var (
	projectID  = regexp.MustCompile(`^([a-z][a-z0-9.-]{0,62}:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	datasetID  = regexp.MustCompile(`^[\p{L}\p{N}_]+$`)
	accountRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}@[a-z0-9.-]{1,120}\.gserviceaccount\.com$`)
	audienceRE = regexp.MustCompile(`^//iam\.googleapis\.com/[A-Za-z0-9_./-]{1,400}$`)
	regionRE   = regexp.MustCompile(`^region-[a-z0-9-]{1,40}$`)
	locationRE = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
)

type settings struct {
	project                              string
	datasets                             []string
	mode                                 string
	api, crm, iam, hub                   *url.URL
	token, sts, creds, metadata          *url.URL
	audience, email, tokenFile, tokenTyp string
	queryViews                           bool
	maxBilled                            int64
	region, hubLocation                  string
	changeUser                           string
}

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{project: g("project"), mode: g("credential_mode"), audience: g("audience"), email: g("service_account_email"), tokenFile: g("subject_token_file"),
		tokenTyp: g("subject_token_type"), queryViews: g("query_views") == "true", region: g("activity_region"), hubLocation: g("listing_location"), changeUser: g("change_user")}
	if !projectID.MatchString(s.project) {
		return nil, errors.New("project is not a valid project ID")
	}
	for _, d := range strings.Split(g("datasets"), ",") {
		if d = strings.TrimSpace(d); d != "" {
			if len(d) > 1024 || !datasetID.MatchString(d) {
				return nil, errors.New("datasets holds something that is not a dataset ID")
			}
			s.datasets = append(s.datasets, d)
		}
	}
	// Every endpoint is an https host of Google. A token never goes elsewhere.
	endpoint := func(key string) (*url.URL, error) {
		v := g(key)
		u, err := url.Parse(v)
		if err != nil || !connector.ProviderURL(v, googleDomain) || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%s must be an https URL of a host below %s", key, googleDomain)
		}
		if testBase != nil {
			t := *testBase
			t.Path = strings.TrimRight(u.Path, "/")
			return &t, nil
		}
		u.Path = strings.TrimRight(u.Path, "/")
		return u, nil
	}
	var err error
	for key, to := range map[string]**url.URL{"api_endpoint": &s.api, "resource_manager_endpoint": &s.crm, "iam_endpoint": &s.iam, "listing_endpoint": &s.hub} {
		if *to, err = endpoint(key); err != nil {
			return nil, err
		}
	}
	switch s.mode {
	case ModeServiceAccountKey:
		if s.token, err = endpoint("token_endpoint"); err != nil {
			return nil, err
		}
	case ModeFederation:
		switch {
		case !audienceRE.MatchString(s.audience):
			return nil, errors.New("audience must be the resource name of the pool provider, beginning with //iam.googleapis.com/")
		case !strings.HasPrefix(s.tokenFile, "/"):
			return nil, errors.New("subject_token_file must be an absolute path")
		case s.email != "" && !accountRE.MatchString(s.email):
			return nil, errors.New("service_account_email is not the e-mail address of a service account")
		}
		if s.sts, err = endpoint("sts_endpoint"); err != nil {
			return nil, err
		}
		if s.creds, err = endpoint("iam_credentials_endpoint"); err != nil {
			return nil, err
		}
	case ModeMetadata:
		if s.metadata, err = url.Parse(metadataURL); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("credential_mode must be service_account_key, workload_identity_federation or metadata_server")
	}
	if s.changeUser != "" {
		if !accountRE.MatchString(s.changeUser) {
			return nil, errors.New("change_user is not the e-mail address of a service account")
		}
		if s.changeUser == s.email {
			return nil, errors.New("changes need a service account of their own, not the one that scans")
		}
		// The changes sign in with a key of their own, whatever the scan uses.
		if s.token == nil {
			if s.token, err = endpoint("token_endpoint"); err != nil {
				return nil, err
			}
		}
	}
	if s.maxBilled, err = strconv.ParseInt(g("max_bytes_billed"), 10, 64); err != nil || s.maxBilled < 10<<20 || s.maxBilled > 1<<40 {
		return nil, errors.New("max_bytes_billed must be a number from 10485760 to 1099511627776")
	}
	if s.region != "" && !regionRE.MatchString(s.region) {
		return nil, errors.New("activity_region must look like region-eu")
	}
	if s.hubLocation != "" && !locationRE.MatchString(s.hubLocation) {
		return nil, errors.New("listing_location is not a location")
	}
	return s, nil
}

func (s *settings) endpoints() []netx.Rule {
	list := []*url.URL{s.api, s.crm, s.iam, s.token, s.sts, s.metadata}
	if s.email != "" {
		list = append(list, s.creds)
	}
	if s.hubLocation != "" {
		list = append(list, s.hub)
	}
	var out []netx.Rule
	seen := []string{}
	for _, u := range list {
		if u == nil {
			continue
		}
		port := 443
		if u.Scheme == "http" {
			port = 80
		}
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
		if k := u.Hostname() + ":" + strconv.Itoa(port); !slices.Contains(seen, k) {
			seen = append(seen, k)
			out = append(out, netx.Rule{Host: u.Hostname(), Port: port, Purpose: "source bigquery"})
		}
	}
	return out
}

// Endpoints lists exactly the destinations the configuration needs.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	return s.endpoints(), nil
}

// Open builds a session. It makes no request.
func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("bigquery: no network policy; refusing to connect")
	}
	return newSession(cfg, s, false), nil
}
