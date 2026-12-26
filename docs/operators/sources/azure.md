# Microsoft Azure subscriptions and management groups

Connector kind: `azure_subscription`. It finds the data stores of one Azure subscription, or of every subscription below a management group. It says what protects them and who can reach them, and it shows which of them datactl reads through a source of its own. It sends `GET` requests to Azure Resource Manager only. It never reads a blob, a row, a secret, a key or a connection string, and it changes nothing. Only the public Azure cloud is supported.

## What is found

| Service | Stores | `public` is `yes` when |
|---|---|---|
| Storage accounts (Blob, Files, Data Lake) | One per account | A container can be read without signing in and the network rules let everyone through |
| Azure SQL | Logical servers with the names of their databases | A firewall rule opens the server to the whole internet or a large part of it |
| SQL managed instances | Instances | Never `yes`: with a public data endpoint it is `unknown`, because the network security group is not read |
| PostgreSQL and MySQL flexible servers | Servers | As Azure SQL |
| Cosmos DB, Synapse, Databricks, AI Search | Accounts, workspaces, services | Never. `public_network` says that the service answers from all networks to callers who sign in |
| Key Vault | Vaults (names of secrets are not listed) | Never |
| Disks and snapshots | Each | Never |
| Azure Cache for Redis | Caches | A firewall rule lets the whole internet in; with public access and no rule it is `unknown` |
| Azure Managed Redis | Clusters | Never |

A firewall rule from 0.0.0.0 to 0.0.0.0 lets every resource inside Azure in, of any customer; `public` is then `unknown`.

Facts are `yes`, `no` or `unknown`. `unknown` is never treated as safe. Encryption of SQL databases, MySQL servers, Synapse, Databricks and Search, and backups of SQL, storage and others that these calls do not return, stay `unknown`.

A list that Azure refuses is kept as `denied`, a throttled one as `throttled`, another failure as `unreadable`. None of them counts as empty.

## What is not found

- Databases on virtual machines, containers or App Service.
- Services that the table does not name, for example Data Explorer, Service Bus, Event Hubs, Elastic SAN, NetApp Files, Machine Learning datasets and Fabric.
- Secrets, keys and certificates in Key Vaults: Resource Manager has no documented list of them.
- Azure Backup and Site Recovery vaults.
- Azure Resource Graph is not used. It does not hold firewall rules, and it leaves out subscriptions that the identity cannot read without saying so.

## Who can reach a store

datactl reads the role assignments, role definitions and deny assignments of each subscription, including what is inherited from management groups, and the access policies of key vaults that do not use roles. An assignment on the subscription or above is recorded once on the subscription. The `listKeys` actions of a storage account, a Cosmos DB account or a search service give read, write and delete, because the keys give all of them.

When a part cannot be read (a refused service or region, a policy, the role assignments of one subscription), the collection records a gap there. What was known under it stays, every answer that rests on it says since when it could not be confirmed, and permissions that were removed anywhere else end as usual.

What is turned off at the provider (a resource provider that the subscription has not registered) is kept apart from a refusal: it does not make a scan partial, and the summary of the coverage names it. Stores left behind by a service that was turned off cannot be seen; where datactl saw a store there before, the gap counts like a refusal.

Not read, and named with every answer: the members of Entra groups, the names of users and applications (only their object IDs), Azure Policy, network rules, shared keys and SAS tokens that were given out, Cosmos DB data roles and database users. ABAC conditions are kept as text and keep the answer open.

## Set it up

datactl needs an identity with one custom role that holds only read actions. Save the role as `datactl-role.json` and put your scope in `AssignableScopes` (a subscription, or one management group: `/providers/Microsoft.Management/managementGroups/ID`). You may leave out the three `Microsoft.Authorization` actions; then datactl does not say who can reach the stores.

```json
{
  "Name": "datactl inventory reader",
  "IsCustom": true,
  "Description": "Lets datactl list data stores and who has a role on them. Read only.",
  "Actions": [
    "Microsoft.Management/managementGroups/descendants/read",
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/read",
    "Microsoft.Sql/servers/read",
    "Microsoft.Sql/servers/databases/read",
    "Microsoft.Sql/servers/firewallRules/read",
    "Microsoft.Sql/managedInstances/read",
    "Microsoft.DocumentDB/databaseAccounts/read",
    "Microsoft.DBforPostgreSQL/flexibleServers/read",
    "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read",
    "Microsoft.DBforMySQL/flexibleServers/read",
    "Microsoft.DBforMySQL/flexibleServers/firewallRules/read",
    "Microsoft.Synapse/workspaces/read",
    "Microsoft.Databricks/workspaces/read",
    "Microsoft.Search/searchServices/read",
    "Microsoft.KeyVault/vaults/read",
    "Microsoft.Compute/disks/read",
    "Microsoft.Compute/snapshots/read",
    "Microsoft.Cache/redis/read",
    "Microsoft.Cache/redis/firewallRules/read",
    "Microsoft.Cache/redisEnterprise/read",
    "Microsoft.Authorization/roleAssignments/read",
    "Microsoft.Authorization/roleDefinitions/read",
    "Microsoft.Authorization/denyAssignments/read"
  ],
  "NotActions": [],
  "DataActions": [],
  "NotDataActions": [],
  "AssignableScopes": [
    "/subscriptions/00000000-0000-0000-0000-000000000000"
  ]
}
```

### With the Azure CLI

```sh
SCOPE=/subscriptions/YOUR-SUBSCRIPTION-ID
az role definition create --role-definition datactl-role.json
# An application with a certificate (better than a secret).
az ad sp create-for-rbac --name datactl-inventory --create-cert
az role assignment create --assignee APPLICATION-ID --role 'datactl inventory reader' --scope "$SCOPE"
```

For a management group, use it as the scope in both places. Azure needs a few minutes until a new role works.

Where datactl runs in Azure, use a managed identity instead: assign the role to it and choose `managed_identity` or `workload_identity`.

### With Terraform

```hcl
data "azurerm_subscription" "current" {}

resource "azurerm_role_definition" "datactl" {
  name  = "datactl inventory reader"
  scope = data.azurerm_subscription.current.id

  permissions {
    actions = [
      "Microsoft.Management/managementGroups/descendants/read",
      "Microsoft.Storage/storageAccounts/read",
      "Microsoft.Storage/storageAccounts/blobServices/containers/read",
      "Microsoft.Sql/servers/read",
      "Microsoft.Sql/servers/databases/read",
      "Microsoft.Sql/servers/firewallRules/read",
      "Microsoft.Sql/managedInstances/read",
      "Microsoft.DocumentDB/databaseAccounts/read",
      "Microsoft.DBforPostgreSQL/flexibleServers/read",
      "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read",
      "Microsoft.DBforMySQL/flexibleServers/read",
      "Microsoft.DBforMySQL/flexibleServers/firewallRules/read",
      "Microsoft.Synapse/workspaces/read",
      "Microsoft.Databricks/workspaces/read",
      "Microsoft.Search/searchServices/read",
      "Microsoft.KeyVault/vaults/read",
      "Microsoft.Compute/disks/read",
      "Microsoft.Compute/snapshots/read",
      "Microsoft.Cache/redis/read",
      "Microsoft.Cache/redis/firewallRules/read",
      "Microsoft.Cache/redisEnterprise/read",
      "Microsoft.Authorization/roleAssignments/read",
      "Microsoft.Authorization/roleDefinitions/read",
      "Microsoft.Authorization/denyAssignments/read",
    ]
  }

  assignable_scopes = [data.azurerm_subscription.current.id]
}

resource "azurerm_role_assignment" "datactl" {
  scope              = data.azurerm_subscription.current.id
  role_definition_id = azurerm_role_definition.datactl.role_definition_resource_id
  principal_id       = var.datactl_principal_object_id
}
```

### The source

Add a source of kind `azure_subscription` with `scope` `subscription` and `subscription_id`, or `scope` `management_group` and `management_group_id`. Give `tenant_id`, `client_id`, the `credential_mode` and its secret. Then check it. The check names each action that is missing and each action that the identity's roles give beyond the manifest. It sees the roles assigned to the identity itself, not those of its groups.

## Coverage, proposals and changes

The same as for AWS: see [the AWS page](aws.md#coverage-proposals-and-changes).

## Cost and load

Resource Manager reads are not charged. One scan sends about eleven lists per subscription, plus one to three per storage account with anonymous access, database server or SQL server, and the lists of role assignments. Azure limits reads per subscription and principal; a throttled request is tried again after the time of `Retry-After`. The budget of the source defaults to 20 requests per second.

## Network

`management.azure.com` and `login.microsoftonline.com`, or `169.254.169.254` for a managed identity.

## Removal

`GET /api/v1/sources/{id}/leaving` lists the steps: remove the role assignment, delete the custom role, and delete the application if it serves nothing else.

```sh
az role assignment delete --assignee APPLICATION-ID --role 'datactl inventory reader' --scope "$SCOPE"
az role definition delete --name 'datactl inventory reader' --scope "$SCOPE"
az ad app delete --id APPLICATION-ID
```

## Not proven

Nothing here was tried against a real Azure subscription. The connector was built from the Azure documentation, whose pages and dates are named in the documentation of `internal/connector/azuresubscription`, and tested against a stand-in written from it.
