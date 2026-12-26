# Databricks Unity Catalog

datactl reads one Unity Catalog metastore through one workspace on AWS, Azure or Google Cloud. It calls only the host of that workspace.

## What has been tested

Nothing has run against a real Databricks workspace. Every test uses a stand-in written from the REST and SQL reference. The scopes, the privilege names, the answers of the listings and the system tables are only proven as far as those pages say.

## What it reads

- The metastore, catalogs, schemas, tables, views, materialized views, streaming tables, volumes and their files, external locations, storage credentials (names only), Delta Sharing shares and recipients, functions and registered models.
- Owners and grants, with inheritance from the metastore (only `READ METADATA`), catalog and schema. Reading a table or file also needs `USE CATALOG` and `USE SCHEMA`.
- Row filters, column masks and attribute-based policies.
- Samples of rows with SQL, and of files of volumes with the Files API.
- Reads of tables and files from the system tables.

It does not read the legacy Hive metastore or the `system` catalog. Fields of recipients that hold tokens, activation links or sharing codes are not read.

## Least-privilege setup

Make a service principal for datactl in the account, add it to the workspace, create an OAuth secret, and give it `CAN USE` on one SQL warehouse. Then, as a metastore admin, with its application ID:

```sql
-- See every object, its grants and its policies, and no data.
GRANT READ METADATA ON METASTORE TO `<application id>`;
-- See what is shared outside (optional).
GRANT USE SHARE, USE RECIPIENT ON METASTORE TO `<application id>`;
-- Sample rows and files, for each catalog.
GRANT USE CATALOG, USE SCHEMA, SELECT, READ VOLUME ON CATALOG <catalog> TO `<application id>`;
-- Read who used tables and volumes (optional).
GRANT USE CATALOG ON CATALOG system TO `<application id>`;
GRANT USE SCHEMA, SELECT ON SCHEMA system.access TO `<application id>`;
```

Without `READ METADATA` the listings leave out what the principal may not see, and datactl reports a gap on the metastore.

Whether a principal that is not a workspace admin may list users, service principals and groups is not stated by Databricks. When it may not, the grants still name their holders, the members of groups are unknown, and there is a gap.

## Settings

| Setting | Meaning |
|---|---|
| `workspace_url` | The https address of the workspace. |
| `auth_mode` | `oauth` (default) or `personal_access_token`. |
| `client_id`, `client_secret` | Application ID and OAuth secret of the service principal. |
| `oauth_scopes` | Default `unity-catalog sql files scim sharing`. If the workspace refuses these, use `all-apis`; `Check` warns about it. |
| `token` | A personal access token. It acts as a person and lives long; `Check` warns. |
| `warehouse_id` | The SQL warehouse for samples and activity. |
| `catalogs` | Comma separated. Empty reads every catalog. |
| `statement_timeout_seconds` | Default 300. |
| `change_client_id`, `change_client_secret` | A second service principal for reviewed changes. |

## Check

`Check` reads the metastore summary, lists recipients, shares, groups and catalogs, reads one row of one table (`SELECT 1 ... LIMIT 1`) and one row of each system table, and lists what the principal holds on each catalog beyond reading. The statements start the warehouse.

## Masks, row filters and policies

- A column with a mask is not read. It is shown as `masked`, never as clean.
- An attribute-based column mask policy names columns by tags, which datactl does not read. When such a policy may apply to the scanning principal, no column of the table is read. Add the principal to the policy's `EXCEPT` list to have it scanned.
- A table with a row filter is sampled, and never counted as read completely.
- When policies may not be listed, a table is never counted as read completely.
- A deny policy or a binding of the catalog to some workspaces leaves a right open. A grant policy is reported as a gap.

## Load and cost

Listings, grants and files use the REST API and need no running warehouse. Discovery and permissions make one request for the grants of each object, and one for the policies of each table. Each sample is one statement, `SELECT <columns> FROM <table> LIMIT <n>`, on the warehouse you name; it starts a stopped warehouse, and Databricks bills the time it runs. `LIMIT` takes the first rows, not a random sample. One statement returns at most 25 MiB.

## Activity

Add the [activity feed](../activity.md) `databricks_audit`. It reads reads of tables from `system.access.table_lineage` and downloads of volume files from `system.access.audit`. Lineage records only part of what reads, so an identity with no event is not proven unused. How late a row appears is not documented; datactl stays 3 hours behind and asks again for the last 6.

## Reviewed changes

One kind, `remove_grant`: revoke one privilege of one principal on one object, or remove one recipient from one share. The second service principal needs `MANAGE` on the object, or ownership; for a share, ownership of it.

datactl reads the privileges the principal holds on the object, refuses if they differ from the reviewed ones, sends one `PATCH` that removes one privilege, and looks again. The API takes no condition, so a change between the read and the write is not noticed; only the named privilege is removed. When the principal also holds the privilege through a catalog or schema, the plan says so and names it. Revoke it there. Reversal grants the same privilege again.

## Errors

| Error | Meaning |
|---|---|
| `ErrCredential` | The workspace refused the sign-in. |
| `connector.ErrDenied` | A privilege is missing. |
| `connector.ErrNotFound` | The object is gone, or changed since it was listed. |
| `cloudhttp.ErrThrottled` | The workspace asked to slow down. |
| `connector.ErrImpossible`, `connector.ErrUncertain`, `connector.ErrConflict` | Reviewed changes. |

Messages of the workspace are not kept, only status and error codes.

## Limits

- Path access to the files of external tables, cloud IAM, the logic of filters, masks and policies, and what a recipient passes on are not evaluated.
- Members of account groups may not all be listed to a workspace, and the reference shows no field that tells a group of the workspace from one of the account. So every group keeps its listed members as readers, and is also shown with members that are unknown.
- Whether owning a catalog gives `USE SCHEMA` below it is not stated, so it is shown as open.

Only a real workspace can show, first of all: whether the members of account groups are all listed to a workspace, and whether groups carry `meta.resourceType`, which would let workspace groups count as listed in full. Then: whether the scope names work together; what `READ METADATA` lets a service principal list; whether it may list users and groups; the answer of `/scim/v2/Me` for a service principal; the listing of shares and their permissions; how the Files API takes paths with `#`, `?` or spaces; and how late the system tables are.

## Removing access

The source page in datactl gives the exact statements: the principal for changes first, then the grants of the scanning principal, its warehouse access and its secret.
