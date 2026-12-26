package gcpproject

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/gcs"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "gcp_project"

// Scopes of a source.
const (
	ScopeProject      = "project"
	ScopeFolder       = "folder"
	ScopeOrganization = "organization"
)

// The APIs that are read. Each is one host.
const (
	hostResources = "cloudresourcemanager.googleapis.com"
	hostIAM       = "iam.googleapis.com"
	hostStorage   = "storage.googleapis.com"
	hostSQL       = "sqladmin.googleapis.com"
	hostBigQuery  = "bigquery.googleapis.com"
	hostSpanner   = "spanner.googleapis.com"
	hostFirestore = "firestore.googleapis.com"
	hostBigtable  = "bigtableadmin.googleapis.com"
	hostPubSub    = "pubsub.googleapis.com"
	hostFilestore = "file.googleapis.com"
	hostCompute   = "compute.googleapis.com"
	hostRedis     = "redis.googleapis.com"
	hostValkey    = "memorystore.googleapis.com"
	hostAlloyDB   = "alloydb.googleapis.com"
	vertexSuffix  = "-aiplatform.googleapis.com"
)

// cloudScope is the scope of the tokens. Cloud SQL, Spanner, Pub/Sub and
// Filestore document no read-only scope, so least privilege rests on the role.
const cloudScope = "https://www.googleapis.com/auth/cloud-platform"

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Google Cloud project, folder or organisation",
	Family:  "cloud",
	Summary: "Finds the data stores of a Google Cloud project or of every project below a folder or organisation, says which are open, and reads who can reach them through IAM. It reads no content.",
	Settings: []connector.Setting{
		{Key: "scope", Title: "What to read", Options: []string{ScopeProject, ScopeFolder, ScopeOrganization}, Default: ScopeProject},
		{Key: "project_id", Title: "Project ID", Help: "For a single project."},
		{Key: "folder_id", Title: "Folder ID", Help: "The number of the folder."},
		{Key: "organization_id", Title: "Organisation ID", Help: "The number of the organisation."},
		{Key: "vertex_regions", Title: "Vertex AI regions", Help: "Comma-separated. Vertex AI has no list over all regions; datasets are read in these regions only.", Example: "us-central1,europe-west4"},
		{Key: "credential_mode", Title: "Credential mode", Required: true, Options: []string{gcs.ModeServiceAccountKey, gcs.ModeFederation, gcs.ModeMetadata}, HostOptions: []string{gcs.ModeMetadata}},
		{Key: "service_account_key", Title: "Service account key", Secret: true, Help: "The JSON key file of the service account."},
		{Key: "audience", Binds: true, Title: "Federation audience", Help: "For workload_identity_federation: the full resource name of the pool provider."},
		{Key: "service_account_email", Binds: true, Title: "Service account to impersonate"},
		{Key: "subject_token_file", Binds: true, Host: connector.HostCredential, Title: "Subject token file", Help: "Absolute path on the server of the token that the platform projects."},
		{Key: "subject_token_format", Title: "Subject token format", Options: []string{"text", "json"}, Default: "text"},
		{Key: "subject_token_field", Title: "Subject token field"},
		{Key: "subject_token_type", Title: "Subject token type", Default: "urn:ietf:params:oauth:token-type:jwt"},
	},
	Permissions: manifest(),
	Operations: []connector.Operation{
		{Name: "discover", Support: "partial", Limits: "The services of the permission list. Stores that run on virtual machines are not found. Vertex AI is read in the named regions only."},
		{Name: "permissions", Support: "partial", Limits: "IAM policies of organisation, folders and projects, of buckets, datasets, topics and snapshots, and the permissions of the roles in them. Deny policies are named and not evaluated. Members of groups, Cloud SQL users, ACLs, VPC Service Controls and organisation policies are not read. Conditions are kept as text."},
		{Name: "sample", Support: "no", Limits: "No content is read. Add a store as a source of its own to inspect it."},
		{Name: "full_read", Support: "no"},
		{Name: "activity", Support: "no"},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no"},
	},
	Notes: []string{
		"public means that the IAM policy or access list lets anyone in, or that a Cloud SQL instance with a public address accepts every network.",
		"Google encrypts all stored customer content, so every store is reported as encrypted.",
		"An API that is not enabled in a project is reported as turned off. Stores left behind by a service that was turned off cannot be seen.",
	},
}

type settings struct {
	scope, id     string
	vertexRegions []string
	mode          string
}

var (
	projectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$|^[a-z0-9.-]{1,40}:[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	numberPattern  = regexp.MustCompile(`^[0-9]{5,25}$`)
	regionPattern  = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]{1,2}$`)
	serviceAccount = regexp.MustCompile(`^[a-z0-9-]{1,40}@[a-z0-9.-]{1,100}\.gserviceaccount\.com$`)
)

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{scope: g("scope"), mode: g("credential_mode")}
	switch s.scope {
	case ScopeProject:
		if s.id = g("project_id"); !projectPattern.MatchString(s.id) {
			return nil, errors.New("project_id is not a project ID")
		}
	case ScopeFolder:
		if s.id = g("folder_id"); !numberPattern.MatchString(s.id) {
			return nil, errors.New("folder_id must be the number of the folder")
		}
	case ScopeOrganization:
		if s.id = g("organization_id"); !numberPattern.MatchString(s.id) {
			return nil, errors.New("organization_id must be the number of the organisation")
		}
	default:
		return nil, errors.New("scope must be project, folder or organization")
	}
	for r := range strings.SplitSeq(g("vertex_regions"), ",") {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		if !regionPattern.MatchString(r) {
			return nil, fmt.Errorf("%q is not the name of a region", r)
		}
		s.vertexRegions = append(s.vertexRegions, r)
	}
	slices.Sort(s.vertexRegions)
	s.vertexRegions = slices.Compact(s.vertexRegions)
	switch s.mode {
	case gcs.ModeServiceAccountKey, gcs.ModeFederation, gcs.ModeMetadata:
	default:
		return nil, errors.New("credential_mode must be chosen explicitly")
	}
	return s, nil
}

// Endpoints implements connector.Connector.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("gcp_project: %w", err)
	}
	var out []netx.Rule
	add := func(why string, hosts ...string) {
		for _, h := range hosts {
			out = append(out, netx.Rule{Host: h, Port: 443, Purpose: why})
		}
	}
	add("inventory", hostResources, hostIAM, hostStorage, hostSQL, hostBigQuery, hostSpanner, hostFirestore, hostBigtable, hostPubSub, hostFilestore, hostCompute, hostRedis, hostValkey, hostAlloyDB)
	for _, r := range s.vertexRegions {
		add("inventory", r+vertexSuffix)
	}
	switch s.mode {
	case gcs.ModeServiceAccountKey:
		add("token service", "oauth2.googleapis.com")
	case gcs.ModeFederation:
		add("token service", "sts.googleapis.com", "iamcredentials.googleapis.com")
	case gcs.ModeMetadata:
		out = append(out, netx.Rule{Host: "metadata.google.internal", Port: 80, Purpose: "metadata server"})
	}
	return out, nil
}

// Open implements connector.Connector.
func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("gcp_project: %w", err)
	}
	return newSession(cfg, set)
}
