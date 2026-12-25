package azuresubscription

import "strings"

// The operations that reach the data of each kind of store or change its
// protection, with what they amount to, after
// https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/.
// An operation that begins with "data:" is a data action, which a role gives
// through dataActions; the others are given through actions.

type operation struct {
	name    string
	data    bool
	classes []string
}

func operations(groups ...string) []operation {
	var out []operation
	for i := 0; i+1 < len(groups); i += 2 {
		classes := strings.Fields(groups[i])
		for _, n := range strings.Fields(groups[i+1]) {
			name, data := strings.CutPrefix(n, "data:")
			out = append(out, operation{name, data, classes})
		}
	}
	return out
}

func server(provider string) []operation {
	p := "Microsoft." + provider
	return operations(
		"admin", p+"/write "+p+"/firewallRules/write",
		"delete", p+"/delete",
		"list", p+"/read")
}

var storeOperations = map[string][]operation{
	"azure_storage_account": operations(
		// Whoever can list the keys can do everything with the data.
		"read write delete", "Microsoft.Storage/storageAccounts/listKeys/action Microsoft.Storage/storageAccounts/listAccountSas/action",
		"read", "data:Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read data:Microsoft.Storage/storageAccounts/fileServices/fileshares/files/read",
		"write", "data:Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
		"delete", "data:Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete Microsoft.Storage/storageAccounts/delete",
		"admin", "Microsoft.Storage/storageAccounts/write Microsoft.Storage/storageAccounts/blobServices/containers/write",
		"list", "Microsoft.Storage/storageAccounts/read"),
	"azure_sql_server":           server("Sql/servers"),
	"azure_sql_managed_instance": server("Sql/managedInstances"),
	"azure_postgres_server":      server("DBforPostgreSQL/flexibleServers"),
	"azure_mysql_server":         server("DBforMySQL/flexibleServers"),
	"cosmos_account": operations(
		"read write delete", "Microsoft.DocumentDB/databaseAccounts/listKeys/action",
		"read", "Microsoft.DocumentDB/databaseAccounts/readonlykeys/action",
		"admin", "Microsoft.DocumentDB/databaseAccounts/write",
		"delete", "Microsoft.DocumentDB/databaseAccounts/delete",
		"list", "Microsoft.DocumentDB/databaseAccounts/read"),
	"synapse_workspace":    server("Synapse/workspaces"),
	"databricks_workspace": operations("admin read write", "Microsoft.Databricks/workspaces/write", "delete", "Microsoft.Databricks/workspaces/delete", "list", "Microsoft.Databricks/workspaces/read"),
	"ai_search_service": operations(
		"read write delete", "Microsoft.Search/searchServices/listAdminKeys/action",
		"read", "data:Microsoft.Search/searchServices/indexes/documents/read",
		"write", "data:Microsoft.Search/searchServices/indexes/documents/write",
		"admin", "Microsoft.Search/searchServices/write",
		"delete", "Microsoft.Search/searchServices/delete",
		"list", "Microsoft.Search/searchServices/read"),
	"key_vault": operations(
		"read", "data:Microsoft.KeyVault/vaults/secrets/getSecret/action",
		"write", "data:Microsoft.KeyVault/vaults/secrets/setSecret/action",
		"delete", "data:Microsoft.KeyVault/vaults/secrets/delete Microsoft.KeyVault/vaults/delete",
		"admin", "Microsoft.KeyVault/vaults/write",
		"list", "data:Microsoft.KeyVault/vaults/secrets/readMetadata/action Microsoft.KeyVault/vaults/read"),
	"azure_redis": operations(
		"read write delete", "Microsoft.Cache/redis/listKeys/action",
		"admin", "Microsoft.Cache/redis/write",
		"delete", "Microsoft.Cache/redis/delete",
		"list", "Microsoft.Cache/redis/read"),
	"azure_managed_redis": operations(
		"read write delete", "Microsoft.Cache/redisEnterprise/databases/listKeys/action",
		"admin", "Microsoft.Cache/redisEnterprise/write",
		"delete", "Microsoft.Cache/redisEnterprise/delete",
		"list", "Microsoft.Cache/redisEnterprise/read"),
	"managed_disk": operations(
		"read", "Microsoft.Compute/disks/beginGetAccess/action",
		"admin", "Microsoft.Compute/disks/write",
		"delete", "Microsoft.Compute/disks/delete",
		"list", "Microsoft.Compute/disks/read"),
	"disk_snapshot": operations(
		"read", "Microsoft.Compute/snapshots/beginGetAccess/action",
		"admin", "Microsoft.Compute/snapshots/write",
		"delete", "Microsoft.Compute/snapshots/delete",
		"list", "Microsoft.Compute/snapshots/read"),
}
