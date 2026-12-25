package microsoft365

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
const Kind = "microsoft365"

// Credential modes of the account that scans.
const (
	ModeSecret      = "client_secret"
	ModeCertificate = "client_certificate"
	ModeWorkload    = "workload_identity"
)

const (
	// The lowest documented per-application limit is 1,250 resource units a
	// minute, and a permission request costs 5 of them.
	defaultRPS         = 4
	defaultConcurrency = 4
	defaultPermReads   = 100_000
	defaultMaxItems    = 500_000
	defaultMaxFile     = 100 << 20
)

// cloudInfo names the hosts of one national cloud.
type cloudInfo struct {
	graph, login string
	sharepoint   string // suffix of the tenant's SharePoint hosts
}

var clouds = map[string]cloudInfo{
	"public":  {"https://graph.microsoft.com", "https://login.microsoftonline.com", "sharepoint.com"},
	"gcchigh": {"https://graph.microsoft.us", "https://login.microsoftonline.us", "sharepoint.us"},
	"dod":     {"https://dod-graph.microsoft.us", "https://login.microsoftonline.us", "sharepoint-mil.us"},
	"china":   {"https://microsoftgraph.chinacloudapi.cn", "https://login.chinacloudapi.cn", "sharepoint.cn"},
}

// stand replaces the hosts of a cloud in tests. It is nil in the product.
var stand *standIn

type standIn struct {
	graph, login string
	downloads    []string // base URLs that stand for the SharePoint hosts
}

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Microsoft 365: SharePoint, OneDrive, Teams and Exchange Online",
	Family:  "collaboration",
	Summary: "Sites, libraries, files, lists, team channels and mailboxes through Microsoft Graph, who can reach them through sharing links, grants and groups, and reviewed removal of one link or grant.",
	Settings: []connector.Setting{
		{Key: "tenant_id", Binds: true, Required: true, Title: "Tenant ID", Help: "Directory (tenant) ID, not a domain name.", Example: "0b8c1f3a-1111-2222-3333-444455556666"},
		{Key: "cloud", Binds: true, Title: "Microsoft cloud", Options: []string{"public", "gcchigh", "dod", "china"}, Default: "public", Help: "GCC (not High) uses public."},
		{Key: "sharepoint_hostname", Binds: true, Required: true, Title: "SharePoint tenant name", Help: "The first label of your SharePoint address: contoso for contoso.sharepoint.com. File downloads go to this host and to the -my host, and nowhere else.", Example: "contoso"},
		{Key: "credential_mode", Required: true, Title: "Credential mode", Options: []string{ModeSecret, ModeCertificate, ModeWorkload}, HostOptions: []string{ModeWorkload}},
		{Key: "client_id", Required: true, Binds: true, Title: "Client ID", Help: "Application (client) ID of the application that scans."},
		{Key: "client_secret", Title: "Client secret", Secret: true},
		{Key: "client_certificate", Title: "Client certificate and key", Secret: true, Help: "PEM text with the private key (no passphrase) and the certificate."},
		{Key: "federated_token_file", Binds: true, Host: connector.HostCredential, Title: "Federated token file", Help: "Absolute path on the server of the projected service account token, for workload_identity."},
		{Key: "sites", Title: "Sites", Help: "Site IDs or host:/sites/name, one per line or separated by spaces. Empty lists every site of the tenant, which needs Sites.Read.All. Required with Sites.Selected."},
		{Key: "sharepoint", Title: "Read SharePoint", Options: []string{"true", "false"}, Default: "true"},
		{Key: "site_groups", Title: "Read site groups and administrators", Options: []string{"true", "false"}, Default: "false", Help: "Uses the SharePoint REST interface, which needs a certificate and an application permission of the SharePoint API."},
		{Key: "lists", Title: "Read lists", Options: []string{"true", "false"}, Default: "true", Help: "List items are read as rows."},
		{Key: "onedrive", Title: "Read OneDrive", Options: []string{"true", "false"}, Default: "false"},
		{Key: "teams", Title: "Read teams and channels", Options: []string{"true", "false"}, Default: "false"},
		{Key: "teams_messages", Title: "Read channel messages", Options: []string{"true", "false"}, Default: "false", Help: "Needs teams and ChannelMessage.Read.All."},
		{Key: "mail", Title: "Read mail", Options: []string{"true", "false"}, Default: "false"},
		{Key: "users", Title: "People", Help: "User principal names or IDs whose OneDrive and mailbox are read. Empty reads every member of the directory."},
		{Key: "labels", Title: "Labels", Options: []string{"none", "sensitivity", "retention", "all"}, Default: "none", Help: "One extra request per file and kind of label."},
		{Key: "max_permission_reads", Title: "Permission reads per run", Default: strconv.Itoa(defaultPermReads), Help: "Items past this bound are reported as unknown."},
		{Key: "max_items_per_drive", Title: "Items per drive", Default: strconv.Itoa(defaultMaxItems)},
		{Key: "max_file_bytes", Title: "Largest file that is read", Default: strconv.Itoa(defaultMaxFile), Help: "Larger files are reported as unsupported."},
		{Key: "change_user", Group: "changes", Binds: true, Title: "Client ID for changes", Help: "A second application that may write. It must not be the one that scans."},
		{Key: "change_client_secret", Group: "changes", Title: "Client secret for changes", Secret: true},
		{Key: "change_client_certificate", Group: "changes", Title: "Client certificate for changes", Secret: true, Help: "PEM key and certificate; used instead of the secret when set."},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "Sites.Read.All", Why: "Enumerate all sites (getAllSites), their libraries, files and lists.", Revoke: "Remove the application permission and its admin consent."},
		{Operation: "discover", Grant: "Sites.Selected", Why: "Pilot alternative to Sites.Read.All and Files.Read.All: only the sites you grant with role read, and named in the sites setting.", Optional: true},
		{Operation: "sample", Grant: "Files.Read.All", Why: "Read file content in every drive, including OneDrive.", Optional: true},
		{Operation: "permissions", Grant: "User.Read.All", Why: "Tell members from guests and list the people who are meant by everyone."},
		{Operation: "permissions", Grant: "Sites.FullControl.All", Why: "Only for site_groups, as a permission of the SharePoint API, not of Graph: members of site groups and site collection administrators. Microsoft does not document a smaller one for these reads.", Optional: true},
		{Operation: "permissions", Grant: "GroupMember.Read.All", Why: "Read the members of groups that are granted access."},
		{Operation: "discover", Grant: "Team.ReadBasic.All", Why: "List teams.", Optional: true},
		{Operation: "discover", Grant: "Channel.ReadBasic.All", Why: "List channels, including shared and private ones.", Optional: true},
		{Operation: "permissions", Grant: "ChannelMember.Read.All", Why: "Read the members of channels.", Optional: true},
		{Operation: "sample", Grant: "ChannelMessage.Read.All", Why: "Read channel messages.", Optional: true},
		{Operation: "sample", Grant: "Mail.Read", Why: "Read folders, messages and attachments. Restrict it to chosen mailboxes with RBAC for Applications.", Optional: true},
		{Operation: "change.remove_membership", Grant: "Files.ReadWrite.All", Why: "Delete one sharing link or direct grant, with the separate application for changes.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Sites from getAllSites or the sites setting, libraries, folders, files, lists, OneDrives, teams, channels, messages, mail folders and messages. Subsites of named sites are not followed."},
		{Name: "sample", Support: "yes", Limits: "Ranged download of the listed version. Encrypted, malware-flagged and oversized files are states."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by max_file_bytes and the plan."},
		{Name: "permissions", Support: "partial", Limits: "Item permissions, sharing links, grants, groups and channel members. Members of SharePoint site groups, site collection administrators, permissions of lists and mailbox delegation are not available through Graph v1.0."},
		{Name: "activity", Support: "no", Limits: "Audit logs are not read."},
		{Name: "labels", Support: "partial", Limits: "Sensitivity label IDs and retention label names of files, when the labels setting asks for them. Label display names are not read."},
		{Name: "delta", Support: "partial", Limits: "Drives only, through the delta interface; scans list again."},
		{Name: "change.remove_membership", Support: "partial", Limits: "One sharing link or one direct grant on a file or folder. Inherited permissions, site groups and owners are refused. A removed link cannot be restored. Expiry of an existing link cannot be set through Graph v1.0."},
	},
	Changes: []connector.ChangeKind{{ID: "remove_membership", Title: "Remove one sharing link or direct grant", Grant: "Files.ReadWrite.All on a second application",
		Why: "DELETE of a driveItem permission needs it.",
		Script: "appId=$(az ad app create --display-name datactl-change --query appId -o tsv)\naz ad sp create --id $appId\n" +
			"# 75359482-378d-4052-8f01-80520e7db3cd is the application role Files.ReadWrite.All of Microsoft Graph\n" +
			"az ad app permission add --id $appId --api 00000003-0000-0000-c000-000000000000 --api-permissions 75359482-378d-4052-8f01-80520e7db3cd=Role\n" +
			"az ad app permission admin-consent --id $appId\naz ad app credential reset --id $appId --display-name datactl --years 1"}},
	Notes: []string{
		"Members of SharePoint site groups cannot be read through Graph, so those groups are shown with unknown members.",
		"SharePoint does not return where a permission is inherited from. datactl compares an item with its folder.",
		"Removing a sharing link is final: its address never works again.",
	},
}

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

type settings struct {
	tenant, cloud, mode, clientID, tokenFile string
	graph, login                             *url.URL
	downloads                                []*url.URL // the only hosts a download address may name

	sites, users                                                  []string
	sharepoint, lists, onedrive, teams, messages, mail, sens, ret bool
	siteGroups                                                    bool
	maxPerm, maxItems                                             int
	maxFile                                                       int64
}

var (
	guid    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	spLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
)

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{tenant: strings.ToLower(g("tenant_id")), cloud: g("cloud"), mode: g("credential_mode"), clientID: g("client_id"), tokenFile: g("federated_token_file")}
	c, ok := clouds[s.cloud]
	if !ok {
		return nil, fmt.Errorf("cloud %q is not supported", s.cloud)
	}
	if !guid.MatchString(s.tenant) {
		return nil, errors.New("tenant_id must be the directory ID, a GUID")
	}
	if !guid.MatchString(s.clientID) {
		return nil, errors.New("client_id must be the application ID, a GUID")
	}
	name := strings.ToLower(g("sharepoint_hostname"))
	if !spLabel.MatchString(name) {
		return nil, errors.New("sharepoint_hostname must be one host label, such as contoso")
	}
	switch s.mode {
	case ModeSecret, ModeCertificate:
	case ModeWorkload:
		if !strings.HasPrefix(s.tokenFile, "/") {
			return nil, errors.New("workload_identity needs federated_token_file, an absolute path")
		}
	default:
		return nil, errors.New("credential_mode must be client_secret, client_certificate or workload_identity")
	}
	graph, login := c.graph, c.login
	downloads := []string{"https://" + name + "." + c.sharepoint, "https://" + name + "-my." + c.sharepoint}
	if stand != nil {
		graph, login, downloads = stand.graph, stand.login, stand.downloads
	}
	var err error
	if s.graph, err = url.Parse(graph); err != nil {
		return nil, err
	}
	if s.login, err = url.Parse(login); err != nil {
		return nil, err
	}
	for _, d := range downloads {
		u, err := url.Parse(d)
		if err != nil {
			return nil, err
		}
		s.downloads = append(s.downloads, u)
	}
	yes := func(k string) bool { return g(k) == "true" }
	s.sharepoint, s.lists, s.onedrive, s.teams, s.messages, s.mail = yes("sharepoint"), yes("lists"), yes("onedrive"), yes("teams"), yes("teams_messages"), yes("mail")
	if s.siteGroups = yes("site_groups"); s.siteGroups && s.mode != ModeCertificate {
		return nil, errors.New("site_groups needs credential_mode client_certificate: SharePoint accepts applications with a certificate only")
	}
	if s.messages && !s.teams {
		return nil, errors.New("teams_messages needs teams")
	}
	switch l := g("labels"); l {
	case "none":
	case "sensitivity":
		s.sens = true
	case "retention":
		s.ret = true
	case "all":
		s.sens, s.ret = true, true
	default:
		return nil, fmt.Errorf("labels %q is not one of none, sensitivity, retention, all", l)
	}
	// Site IDs hold commas, so sites are separated by new lines or spaces.
	s.sites, s.users = strings.Fields(g("sites")), splitList(g("users"))
	slices.Sort(s.sites)
	s.sites = slices.Compact(s.sites)
	number := func(k string, lo, hi int) (int, error) {
		n, err := strconv.Atoi(g(k))
		if err != nil || n < lo || n > hi {
			return 0, fmt.Errorf("%s must be a number from %d to %d", k, lo, hi)
		}
		return n, nil
	}
	if s.maxPerm, err = number("max_permission_reads", 0, 10_000_000); err != nil {
		return nil, err
	}
	if s.maxItems, err = number("max_items_per_drive", 1, 5_000_000); err != nil {
		return nil, err
	}
	max, err := number("max_file_bytes", 1, 1<<31-1)
	if err != nil {
		return nil, err
	}
	s.maxFile = int64(max)
	if change := g("change_user"); change != "" {
		if !guid.MatchString(change) {
			return nil, errors.New("change_user must be the application ID of the account for changes, a GUID")
		}
		if strings.EqualFold(change, s.clientID) {
			return nil, errors.New("change_user must be another application than client_id: the account that scans cannot make changes")
		}
	}
	return s, nil
}

// splitList splits on commas and new lines, sorted and without repeats.
func splitList(v string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func rule(u *url.URL, purpose string) netx.Rule {
	port := 443
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	} else if u.Scheme == "http" {
		port = 80
	}
	return netx.Rule{Host: u.Hostname(), Port: port, Purpose: "source microsoft365 " + purpose}
}

// Endpoints lists exactly the destinations the configuration needs: Graph, the
// token service of the cloud and the tenant's two SharePoint hosts.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	out := []netx.Rule{rule(s.graph, "graph"), rule(s.login, "token service")}
	for _, d := range s.downloads {
		out = append(out, rule(d, "file downloads"))
	}
	return out, nil
}

// Open builds a session. It makes no request; Check proves the credential.
func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("microsoft365: no network policy; refusing to connect")
	}
	cred := credential{clientID: s.clientID, mode: s.mode, secretKey: "client_secret", certKey: "client_certificate"}
	return newSession(cfg, s, cred), nil
}
