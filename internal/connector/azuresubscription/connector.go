package azuresubscription

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "azure_subscription"

// Scopes of a source.
const (
	ScopeSubscription    = "subscription"
	ScopeManagementGroup = "management_group"
)

// Credential modes, the token credentials of the Azure Blob connector.
const (
	ModeSecret      = "service_principal_secret"
	ModeCertificate = "service_principal_certificate"
	ModeWorkload    = "workload_identity"
	ModeManaged     = "managed_identity"
)

const (
	managementHost = "management.azure.com"
	loginHost      = "login.microsoftonline.com"
	imdsHost       = "169.254.169.254"
)

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Azure subscription or management group",
	Family:  "cloud",
	Summary: "Finds the data stores of an Azure subscription or of every subscription below a management group, says which are open, and reads who can reach them through role assignments. It reads no content.",
	Settings: []connector.Setting{
		{Key: "scope", Title: "What to read", Options: []string{ScopeSubscription, ScopeManagementGroup}, Default: ScopeSubscription},
		{Key: "subscription_id", Title: "Subscription ID", Help: "For a single subscription."},
		{Key: "management_group_id", Title: "Management group ID", Help: "Every subscription below it is read. The tenant root group has the ID of the tenant."},
		{Key: "tenant_id", Title: "Tenant ID", Help: "Needed by every mode except managed_identity."},
		{Key: "credential_mode", Title: "Credential mode", Required: true, Options: []string{ModeSecret, ModeCertificate, ModeWorkload, ModeManaged},
			HostOptions: []string{ModeWorkload, ModeManaged}, Default: ModeSecret, Help: "workload_identity and managed_identity sign in as the server itself."},
		{Key: "client_id", Title: "Application (client) ID", Help: "Optional for managed_identity with more than one identity."},
		{Key: "client_secret", Title: "Client secret", Secret: true},
		{Key: "client_certificate", Title: "Client certificate and key (PEM)", Secret: true},
		{Key: "federated_token_file", Host: connector.HostCredential, Title: "Federated token file", Help: "Absolute path of the projected token on the server, in a directory set aside for such files."},
	},
	Permissions: manifest(),
	Operations: []connector.Operation{
		{Name: "discover", Support: "partial", Limits: "The services of the permission list in the public cloud. Stores that run on virtual machines are not found. The secrets of key vaults are not listed."},
		{Name: "permissions", Support: "partial", Limits: "Role assignments, role definitions, deny assignments and key vault access policies. Group members, database users, Cosmos DB data roles, shared keys and SAS tokens are not read. ABAC conditions are kept as text."},
		{Name: "sample", Support: "no", Limits: "No content is read. Add a store as a source of its own to inspect it."},
		{Name: "full_read", Support: "no"},
		{Name: "activity", Support: "no"},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no"},
	},
	Notes: []string{
		"public means that anyone can read without signing in (a blob container with anonymous access that the network lets through), or that a database server is open to the whole internet. public_network says that the service answers from all networks to callers who sign in.",
		"A service that Azure refuses is reported as denied, never as empty.",
		"Azure Resource Manager reads are not charged. Azure limits them per subscription and principal.",
	},
}

type settings struct {
	scope, subscription, group, tenant, mode, clientID, tokenFile string
}

var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// groupID is the syntax of management group IDs.
var groupID = regexp.MustCompile(`^[A-Za-z0-9._()-]{1,90}$`)

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{scope: g("scope"), subscription: strings.ToLower(g("subscription_id")), group: g("management_group_id"),
		tenant: g("tenant_id"), mode: g("credential_mode"), clientID: g("client_id"), tokenFile: g("federated_token_file")}
	switch s.scope {
	case ScopeSubscription:
		if !guid.MatchString(s.subscription) {
			return nil, errors.New("subscription_id must be the ID of a subscription")
		}
	case ScopeManagementGroup:
		if !groupID.MatchString(s.group) || strings.Trim(s.group, ".") == "" {
			return nil, errors.New("management_group_id is not a management group ID")
		}
	default:
		return nil, errors.New("scope must be subscription or management_group")
	}
	if s.clientID != "" && !guid.MatchString(s.clientID) {
		return nil, errors.New("client_id must be an application ID")
	}
	switch s.mode {
	case ModeManaged:
		return s, nil
	case ModeSecret, ModeCertificate, ModeWorkload:
	default:
		return nil, errors.New("credential_mode is not supported")
	}
	if !guid.MatchString(s.tenant) || s.clientID == "" {
		return nil, fmt.Errorf("%s needs tenant_id and client_id", s.mode)
	}
	if s.mode == ModeWorkload && s.tokenFile == "" {
		return nil, errors.New("workload_identity needs federated_token_file")
	}
	return s, nil
}

// Endpoints implements connector.Connector.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("azure_subscription: %w", err)
	}
	rules := []netx.Rule{{Host: managementHost, Port: 443, Purpose: "Azure Resource Manager reads"}}
	if s.mode == ModeManaged {
		return append(rules, netx.Rule{Host: imdsHost, Port: 80, Purpose: "managed identity"}), nil
	}
	return append(rules, netx.Rule{Host: loginHost, Port: 443, Purpose: "token service"}), nil
}

// Open implements connector.Connector.
func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("azure_subscription: %w", err)
	}
	return newSession(cfg, set), nil
}
