// Package azuresubscription reads which data stores an Azure subscription, or
// every subscription below a management group, holds, what protects them and
// who can reach them through role assignments. It reads Azure Resource Manager
// only: no blob, row, secret, key or connection string is ever asked for.
//
// Every call is a GET of the Resource Manager, listed with its permission in
// the manifest. The pages that the requests and fields were taken from, read
// on 2026-12-25 and 2026-12-26, all below https://learn.microsoft.com/en-us/:
//
//	rest/api/resources/subscriptions/list
//	rest/api/managementgroups/management-groups/get-descendants
//	rest/api/storagerp/storage-accounts/list
//	rest/api/storagerp/blob-containers/list
//	rest/api/sql/servers/list, databases/list-by-server, firewall-rules/list-by-server, managed-instances/list
//	rest/api/cosmos-db-resource-provider/database-accounts/list
//	rest/api/postgresql/servers/list-by-subscription, firewall-rules/list-by-server
//	rest/api/mysql/servers/list, firewall-rules/list-by-server
//	rest/api/synapse/resourcemanager/workspaces/list
//	rest/api/databricks/workspaces/list-by-subscription
//	rest/api/searchmanagement/services/list-by-subscription
//	rest/api/keyvault/keyvault/vaults/list-by-subscription
//	rest/api/compute/disks/list, snapshots/list, snapshots/get
//	rest/api/redis/redis/list-by-subscription, firewall-rules/list; rest/api/redis/redisenterprisecache/redis-enterprise/list
//	rest/api/authorization/role-assignments/list-for-subscription, role-definitions/list, deny-assignments/list-for-scope
//	azure/role-based-access-control/custom-roles, permissions/storage, databases, security, compute
//	azure/azure-resource-manager/management/request-limits-and-throttling
//	entra/identity-platform/v2-oauth2-client-creds-grant-flow
//	entra/identity/managed-identities-azure-resources/how-to-use-vm-token
//
// Where the documentation is silent:
//   - whether the role assignments of a subscription include those inherited
//     from management groups when no filter is given. Both forms are asked for
//     and joined.
//   - whether a Redis cache with public access and no firewall rule accepts
//     every address. It is reported as unknown.
//   - Azure Resource Manager has no documented list of the secrets of a key
//     vault. Only the vaults are listed.
//
// Azure Resource Graph is not used: it does not hold firewall rules, so the
// list of each service would be read anyway, and with access to only some
// subscriptions it leaves the others out without saying so.
package azuresubscription
