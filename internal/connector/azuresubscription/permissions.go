package azuresubscription

import (
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

type need struct {
	operation, why string
	optional       bool
	actions        []string
}

// needs is the manifest: every RBAC action that a request of this connector
// needs, and nothing else. All of them read the Resource Manager.
var needs = []need{
	{operation: "discover", why: "List the subscriptions below a management group.", optional: true,
		actions: []string{"Microsoft.Management/managementGroups/descendants/read"}},
	{operation: "discover", why: "List the data stores and their protection settings.",
		actions: []string{"Microsoft.Storage/storageAccounts/read", "Microsoft.Storage/storageAccounts/blobServices/containers/read",
			"Microsoft.Sql/servers/read", "Microsoft.Sql/servers/databases/read", "Microsoft.Sql/servers/firewallRules/read", "Microsoft.Sql/managedInstances/read",
			"Microsoft.DocumentDB/databaseAccounts/read", "Microsoft.DBforPostgreSQL/flexibleServers/read", "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read",
			"Microsoft.DBforMySQL/flexibleServers/read", "Microsoft.DBforMySQL/flexibleServers/firewallRules/read", "Microsoft.Synapse/workspaces/read",
			"Microsoft.Databricks/workspaces/read", "Microsoft.Search/searchServices/read", "Microsoft.KeyVault/vaults/read",
			"Microsoft.Compute/disks/read", "Microsoft.Compute/snapshots/read",
			"Microsoft.Cache/redis/read", "Microsoft.Cache/redis/firewallRules/read", "Microsoft.Cache/redisEnterprise/read"}},
	{operation: "permissions", why: "Read who has which role where.", optional: true,
		actions: []string{"Microsoft.Authorization/roleAssignments/read", "Microsoft.Authorization/roleDefinitions/read", "Microsoft.Authorization/denyAssignments/read"}},
}

func manifest() []connector.Permission {
	var out []connector.Permission
	for _, n := range needs {
		out = append(out, connector.Permission{Operation: n.operation, Grant: strings.Join(n.actions, ", "), Why: n.why, Optional: n.optional,
			Revoke: "Delete the role assignment and the custom role."})
	}
	return out
}

func inManifest(action string) bool {
	return slices.ContainsFunc(needs, func(n need) bool {
		return slices.ContainsFunc(n.actions, func(a string) bool { return strings.EqualFold(a, action) })
	})
}
