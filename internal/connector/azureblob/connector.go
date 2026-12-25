package azureblob

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "azureblob"

// Credential modes. The operator must choose one; there is no implicit chain.
const (
	ModeAccountKey   = "account_key"
	ModeSAS          = "sas"
	ModeSPSecret     = "service_principal_secret"
	ModeSPCertficate = "service_principal_certificate"
	ModeWorkloadID   = "workload_identity"
	ModeManagedID    = "managed_identity"
)

const (
	defaultConcurrency = 4
	defaultRPS         = 50
	defaultPageSize    = 1000
	maxPageSize        = 5000
	defaultACLReads    = 1000
)

// imdsURL is the metadata service of the machine. Tests replace it.
var imdsURL = "http://169.254.169.254"

// testProviders are host:port values that tests treat as hosts of Azure. It is
// empty in the product.
var testProviders = map[string]bool{}

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Azure Blob Storage and Data Lake Storage Gen2",
	Family:  "object",
	Summary: "Containers, folders, blobs, versions, protection settings and who can reach them in Azure storage accounts, including role assignments and Data Lake ACLs.",
	Settings: []connector.Setting{
		{Key: "account", Binds: true, Title: "Storage account name", Help: "Lower-case name of the account. Optional when the endpoint host starts with the account name.", Example: "contosodata"},
		{Key: "endpoint", Binds: true, Title: "Blob endpoint URL", Help: "Leave empty to use https://<account>.blob.core.windows.net (or the cloud's suffix). Set it for a private endpoint, a custom domain or an emulator.", Example: "https://contosodata.blob.core.windows.net"},
		{Key: "dfs_endpoint", Binds: true, Title: "Data Lake endpoint URL", Help: "Endpoint for file and folder ACLs on a hierarchical namespace account. Derived from the account name when the endpoint is not custom."},
		{Key: "cloud", Binds: true, Title: "Azure cloud", Options: []string{"public", "usgov", "china"}, Default: "public"},
		{Key: "allow_plaintext_endpoint", Binds: true, Title: "Allow plain HTTP", Help: "true declares that the endpoints are an emulator or a private store on a trusted network. Without it, no credential is ever sent over http.", Options: []string{"true", "false"}, Default: "false"},
		{Key: "ca_file", Binds: true, Host: connector.HostFile, Title: "CA bundle file", Help: "PEM file on the server with the certificate authorities that sign the endpoint certificates, in a directory set aside for such files. The system roots are used when empty. Not for managed_identity or workload_identity."},
		{Key: "credential_mode", Title: "Credential mode", Required: true, Options: []string{ModeAccountKey, ModeSAS, ModeSPSecret, ModeSPCertficate, ModeWorkloadID, ModeManagedID}, HostOptions: []string{ModeWorkloadID, ModeManagedID}},
		{Key: "account_key", Title: "Account key", Secret: true, Help: "Base64 key. It grants full control; prefer a token credential."},
		{Key: "sas_token", Title: "SAS token", Secret: true, Help: "Query string of an account, service or user delegation SAS, with or without the leading question mark."},
		{Key: "tenant_id", Binds: true, Title: "Tenant ID", Help: "Directory (tenant) ID for the service principal and workload identity modes."},
		{Key: "client_id", Title: "Client ID", Help: "Application (client) ID of the service principal, or the client ID of a user-assigned managed identity."},
		{Key: "client_secret", Title: "Client secret", Secret: true},
		{Key: "client_certificate", Title: "Client certificate and key", Secret: true, Help: "PEM text with the private key (PKCS#8 or PKCS#1, no passphrase) and the certificate."},
		{Key: "federated_token_file", Binds: true, Host: connector.HostCredential, Title: "Federated token file", Help: "Absolute path on the server of the projected service account token, for workload_identity, in a directory set aside for such files. Read at every token refresh."},
		{Key: "authority_host", Binds: true, Title: "Authority host URL", Help: "Token service. Defaults to the cloud's login host."},
		{Key: "containers", Title: "Containers", Help: "Comma-separated container names. Empty lists every container the credential can list."},
		{Key: "subscription_id", Title: "Subscription ID", Help: "With resource_group, turns on the management plane reads: account settings, role assignments, deny assignments and effective permissions. Not available with account_key or sas."},
		{Key: "resource_group", Title: "Resource group", Help: "Resource group that holds the storage account."},
		{Key: "management_endpoint", Binds: true, Title: "Resource Manager URL", Help: "Defaults to the cloud's management host."},
		{Key: "list_versions", Title: "List blob versions", Options: []string{"true", "false"}, Default: "false"},
		{Key: "list_deleted", Title: "List soft-deleted blobs", Options: []string{"true", "false"}, Default: "false"},
		{Key: "list_snapshots", Title: "List snapshots", Options: []string{"true", "false"}, Default: "false"},
		{Key: "folder_depth", Title: "Folder depth", Help: "Report name prefixes down to this depth as folders on accounts without a hierarchical namespace. 0 reports none.", Default: "0"},
		{Key: "owner_metadata_key", Title: "Owner metadata key", Help: "Blob metadata key that names the data owner. Read from the listing at no extra request."},
		{Key: "max_acl_reads", Title: "ACL reads per run", Help: "Upper bound of Data Lake ACL reads (one request each) per access read.", Default: "1000"},
		{Key: "page_size", Title: "Listing page size", Default: "1000"},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "Storage Blob Data Reader on the account or on each container (data actions Microsoft.Storage/storageAccounts/blobServices/containers/read and blobs/read)", Why: "List containers and blobs and read ranges.", Revoke: "az role assignment delete --assignee <id> --role \"Storage Blob Data Reader\" --scope <scope>"},
		{Operation: "sample", Grant: "Storage Blob Data Reader (blobs/read)", Why: "Read bounded byte ranges for classification.", Optional: true},
		{Operation: "permissions", Grant: "Reader on the storage account (Microsoft.Storage/storageAccounts/read, Microsoft.Authorization/roleAssignments/read, Microsoft.Authorization/denyAssignments/read, Microsoft.Authorization/roleDefinitions/read, Microsoft.Authorization/permissions/read)", Why: "Read account settings, role assignments, deny assignments and the caller's own permissions.", Optional: true},
		{Operation: "permissions", Grant: "Execute on the folders of the hierarchical namespace, read on the ACL (Storage Blob Data Reader suffices for getAccessControl)", Why: "Read file and folder ACLs on Data Lake Storage Gen2.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Containers, folders (real folders on hierarchical namespace accounts), blobs, optional versions, snapshots and soft-deleted blobs. Protection settings that need the management plane are unknown without it."},
		{Name: "sample", Support: "yes", Limits: "Ranged GET pinned to the listed ETag or version. Archived blobs are reported unsupported until rehydrated."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by the plan."},
		{Name: "permissions", Support: "partial", Limits: "Container public access, stored access policies, role assignments and deny assignments (management plane), Data Lake ACLs, shared key and SAS bypass. Conditions of role assignments are not evaluated. Microsoft Graph group membership is not read."},
		{Name: "activity", Support: "no", Limits: "Storage analytics logs and Azure Monitor are not read."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no", Limits: "The change feed is not consumed; scans list again."},
	},
	Notes: []string{
		"The account key and a SAS bypass role assignments, deny assignments and ACLs.",
		"Archived blobs cannot be read until they are rehydrated.",
		"Listing cost is one request per page of up to 5,000 names. Management plane reads cost about ten requests per account.",
	},
}

var accountName = regexp.MustCompile(`^[a-z0-9]{3,24}$`)

// settings is the validated configuration.
type settings struct {
	account  string
	blob     *url.URL // base URL without trailing slash; may carry an emulator path
	dfs      *url.URL
	cloud    cloudInfo
	plain    bool
	caFile   string
	mode     string
	clientID string
	tenant   string
	tokenFil string
	authHost *url.URL
	imds     *url.URL
	mgmt     *url.URL
	sub, rg  string

	containers  []string
	listVersion bool
	listDeleted bool
	listSnaps   bool
	folderDepth int
	ownerKey    string
	maxACL      int
	pageSize    int
}

// hostIdentity reports a mode that signs in as the machine that runs the connector.
func (s *settings) hostIdentity() bool { return s.mode == ModeManagedID || s.mode == ModeWorkloadID }

// cloudHost reports a URL that is one of the hosts of the chosen cloud for this
// account: the storage, token or management service, over https.
func (s *settings) cloudHost(u *url.URL) bool {
	if testProviders[u.Host] {
		return true
	}
	if u.Scheme != "https" || u.Port() != "" && u.Port() != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, ok := range []string{s.account + "." + s.cloud.blobSuffix, s.account + "." + s.cloud.dfsSuffix, hostname(s.cloud.authority), hostname(s.cloud.management)} {
		if host == ok {
			return true
		}
	}
	return false
}

func hostname(v string) string {
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

type cloudInfo struct{ blobSuffix, dfsSuffix, authority, management string }

var clouds = map[string]cloudInfo{
	"public": {"blob.core.windows.net", "dfs.core.windows.net", "https://login.microsoftonline.com", "https://management.azure.com"},
	"usgov":  {"blob.core.usgovcloudapi.net", "dfs.core.usgovcloudapi.net", "https://login.microsoftonline.us", "https://management.usgovcloudapi.net"},
	"china":  {"blob.core.chinacloudapi.cn", "dfs.core.chinacloudapi.cn", "https://login.chinacloudapi.cn", "https://management.chinacloudapi.cn"},
}

func (s *settings) tokenMode() bool {
	return s.mode != ModeAccountKey && s.mode != ModeSAS
}

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{account: strings.ToLower(g("account")), mode: g("credential_mode"), caFile: g("ca_file"), clientID: g("client_id"),
		tenant: g("tenant_id"), tokenFil: g("federated_token_file"), ownerKey: g("owner_metadata_key"), sub: g("subscription_id"), rg: g("resource_group"),
		plain: g("allow_plaintext_endpoint") == "true"}
	var ok bool
	if s.cloud, ok = clouds[g("cloud")]; !ok {
		return nil, fmt.Errorf("cloud %q is not supported", g("cloud"))
	}
	urlSetting := func(key string) (*url.URL, error) {
		v := g(key)
		if v == "" {
			return nil, nil
		}
		u, err := parseURL(v, s.plain)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		return u, nil
	}
	var err error
	if s.blob, err = urlSetting("endpoint"); err != nil {
		return nil, err
	}
	custom := s.blob != nil
	if s.account != "" && !accountName.MatchString(s.account) {
		return nil, errors.New("account must be 3 to 24 lower-case letters and digits")
	}
	if !custom {
		if s.account == "" {
			return nil, errors.New("account or endpoint is required")
		}
		s.blob = &url.URL{Scheme: "https", Host: s.account + "." + s.cloud.blobSuffix}
	} else if s.account == "" {
		first, _, _ := strings.Cut(s.blob.Hostname(), ".")
		if !accountName.MatchString(first) || net.ParseIP(s.blob.Hostname()) != nil {
			return nil, errors.New("account is required when the endpoint host does not start with the account name")
		}
		s.account = first
	}
	s.blob.Path = strings.TrimRight(s.blob.Path, "/")
	if s.dfs, err = urlSetting("dfs_endpoint"); err != nil {
		return nil, err
	}
	if s.dfs == nil && !custom {
		s.dfs = &url.URL{Scheme: "https", Host: s.account + "." + s.cloud.dfsSuffix}
	}
	if s.dfs != nil {
		s.dfs.Path = strings.TrimRight(s.dfs.Path, "/")
	}
	switch s.mode {
	case ModeAccountKey, ModeSAS:
	case ModeSPSecret, ModeSPCertficate:
		if s.tenant == "" || s.clientID == "" {
			return nil, errors.New("tenant_id and client_id are required for a service principal")
		}
	case ModeWorkloadID:
		if s.tenant == "" || s.clientID == "" || s.tokenFil == "" {
			return nil, errors.New("workload_identity needs tenant_id, client_id and federated_token_file")
		}
		if !strings.HasPrefix(s.tokenFil, "/") {
			return nil, errors.New("federated_token_file must be an absolute path")
		}
	case ModeManagedID:
	case "":
		return nil, errors.New("credential_mode must be chosen explicitly")
	default:
		return nil, fmt.Errorf("credential_mode %q is not supported", s.mode)
	}
	if s.tokenMode() {
		if s.authHost, err = urlSetting("authority_host"); err != nil {
			return nil, err
		}
		if s.authHost == nil && s.mode != ModeManagedID {
			s.authHost, _ = url.Parse(s.cloud.authority)
		}
		if s.mode == ModeManagedID {
			// The request to the metadata service carries no secret, so plain
			// http is how it is meant to be reached.
			if s.imds, err = parseURL(imdsURL, true); err != nil {
				return nil, fmt.Errorf("metadata service: %w", err)
			}
		}
	}
	if s.sub != "" || s.rg != "" {
		if s.sub == "" || s.rg == "" {
			return nil, errors.New("subscription_id and resource_group go together")
		}
		if !s.tokenMode() {
			return nil, errors.New("the management plane needs a token credential, not an account key or SAS")
		}
		if s.mgmt, err = urlSetting("management_endpoint"); err != nil {
			return nil, err
		}
		if s.mgmt == nil {
			s.mgmt, _ = url.Parse(s.cloud.management)
		}
	}
	if s.hostIdentity() {
		// A token that comes from the machine goes to the hosts of the chosen
		// cloud and nowhere else.
		for _, u := range []*url.URL{s.blob, s.dfs, s.authHost, s.mgmt} {
			if u != nil && !s.cloudHost(u) {
				return nil, fmt.Errorf("%s signs in with the identity of the server: endpoint, dfs_endpoint, authority_host and management_endpoint have to be left to the hosts of the %s cloud", s.mode, g("cloud"))
			}
		}
		if s.caFile != "" {
			return nil, fmt.Errorf("ca_file cannot be used with %s", s.mode)
		}
	}
	s.containers = splitList(g("containers"))
	slices.Sort(s.containers)
	s.containers = slices.Compact(s.containers)
	s.listVersion, s.listDeleted, s.listSnaps = g("list_versions") == "true", g("list_deleted") == "true", g("list_snapshots") == "true"
	if s.folderDepth, err = intSetting(g("folder_depth"), 0, 0, 16); err != nil {
		return nil, fmt.Errorf("folder_depth: %w", err)
	}
	if s.pageSize, err = intSetting(g("page_size"), defaultPageSize, 1, maxPageSize); err != nil {
		return nil, fmt.Errorf("page_size: %w", err)
	}
	if s.maxACL, err = intSetting(g("max_acl_reads"), defaultACLReads, 0, 10_000_000); err != nil {
		return nil, fmt.Errorf("max_acl_reads: %w", err)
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
	return netx.Rule{Host: u.Hostname(), Port: urlPort(u), Purpose: "source azureblob " + purpose}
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
	rules := []netx.Rule{rule(s.blob, "blob service")}
	if s.dfs != nil {
		rules = append(rules, rule(s.dfs, "data lake file system ACLs"))
	}
	if s.authHost != nil {
		rules = append(rules, rule(s.authHost, "token service"))
	}
	if s.imds != nil {
		rules = append(rules, rule(s.imds, "managed identity token"))
	}
	if s.mgmt != nil {
		rules = append(rules, rule(s.mgmt, "resource manager"))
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
		return nil, errors.New("azureblob: no network policy; refusing to connect")
	}
	return newSession(ctx, cfg, s)
}
