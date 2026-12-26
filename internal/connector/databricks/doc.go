// Package databricks reads one Unity Catalog metastore as a Databricks
// workspace shows it: catalogs, schemas, tables, views, volumes and their
// files, external locations, storage credentials by name, Delta Sharing shares
// and recipients, functions and models, and who may reach them.
//
// Metadata and grants come from the REST API, which needs no running
// warehouse. Rows and activity are read with SQL on the warehouse that the
// operator names, and are billed with it. Only hosts of the configured
// workspace are called.
//
// Pages read on 2026-12-26, below https://docs.databricks.com unless said
// otherwise:
//
//   - /aws/en/dev-tools/auth/oauth-m2m: POST /oidc/v1/token on the workspace,
//     client credentials in basic authentication, tokens of one hour.
//   - /api/workspace/api/scopes: the scope names unity-catalog, sql, files,
//     scim and sharing. That a token request takes them together is not
//     confirmed.
//   - /api/workspace/statementexecution/executestatement
//   - /api/workspace/metastores/summary, /catalogs/list, /schemas/list,
//     /tables/list, /volumes/list, /functions/list, /registeredmodels/list,
//     /externallocations/list, /storagecredentials/list, /recipients/list,
//     /shares/get, /shares/updatepermissions, /grants/get, /grants/update,
//     /grants/geteffective, /policies/listpolicies,
//     /workspacebindings/getbindings, /serviceprincipals/list, /groups/list,
//     /currentuser/me, /files/listdirectorycontents, /files/download, each
//     below /api/workspace
//   - /aws/en/data-governance/unity-catalog/manage-privileges/privileges,
//     /ownership and /admin-privileges
//   - /aws/en/data-governance/unity-catalog/filters-and-masks/
//   - /aws/en/admin/users-groups/groups
//   - /aws/en/admin/system-tables/lineage, /audit-logs and
//     /aws/en/admin/account-settings/audit-logs (filesystem filesGet)
//
// Not confirmed by those pages, and treated as unknown where an answer depends
// on it:
//
//   - the listing of shares (GET /shares) and GET /shares/{name}/permissions;
//     the list of users of the workspace SCIM API;
//   - whether a principal that is not an admin may list users and groups, and
//     whether the members of account groups are listed to a workspace;
//   - the spelling READ_METADATA of the privilege in the API;
//   - how a file path is to be escaped in the Files API;
//   - the fields of user_identity in system.access.audit beyond email, and how
//     late rows of the system tables arrive;
//   - GET /tables/{full_name}, whose page was not read; it answers with the
//     object that the listing of tables describes;
//   - whether owning a catalog gives USE SCHEMA below it.
package databricks
