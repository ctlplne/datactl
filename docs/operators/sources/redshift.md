# Amazon Redshift

Connector kind: `redshift`. It reads one database of a provisioned cluster or a serverless workgroup: schemas, tables, views, late-binding views, external tables, datashares, columns, who can read them through users, groups and roles, and samples of rows. A scan sends only `SELECT`. A reviewed change sends `REVOKE` or `GRANT` with a user of its own.

There are two ways in: the Redshift Data API (`data_api`, signed with IAM credentials), and the PostgreSQL protocol (`wire`) for installations that cannot use the API.

## What has been tested

| What | Against | Result |
|---|---|---|
| Discovery, result pages, statements that run on and are cancelled, throttling, refused signatures, what each kind of user can see, sampling, masked columns, row-level security, gaps, activity, `Check`, revoking and granting again, a full scan in the product | A stand-in written here for the Data API and the catalogue views; it verifies the SigV4 signature | passes |
| Who can read a table | 120 random warehouses, compared with a second evaluator written from the documentation | passes |
| `wire`: connection, bound values, values as text, read-only transactions, statement timeout, error codes, quoted names, revoking and granting a privilege on a table, schema and column for a user | A real PostgreSQL 16, **only for what PostgreSQL and Redshift share** | passes |

**Nothing has run against a real Redshift warehouse.** The catalogue views do not exist in PostgreSQL, and role statements differ.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `transport` | `data_api` | `data_api` or `wire`. |
| `database` | required | One database for each source. |
| `region`, `cluster_identifier`, `workgroup` | | `data_api`: the region and either the cluster or the serverless workgroup. |
| `credential_mode`, `access_key_id`, `secret_access_key`, `session_token`, `role_arn`, `external_id` | | `data_api`: `static_keys`, `assume_role` or `instance_role`. |
| `endpoint`, `sts_endpoint` | AWS hosts | Only `https` hosts below `amazonaws.com`. |
| `secret_arn` | | `data_api`: a Secrets Manager secret with the database user. Without it and without `user`, the database user is made from the IAM identity. |
| `user` | | `wire`: required. `data_api` with a cluster: take temporary credentials for this user. |
| `password`, `host`, `port`, `ca_file` | `port` 5439 | `wire`. TLS with certificate verification is always used. |
| `grant_reader` | `false` | Read grants and policies with a second user. |
| `grant_reader_user`, `grant_reader_secret_arn`, `grant_reader_password` | | That user. |
| `schemas` | all | Comma separated schema names. |
| `statement_timeout_seconds` | `120` | At most 3600. |
| `sample_external` | `false` | Sample external tables. Redshift Spectrum bills by the data scanned. |
| `change_user`, `change_secret_arn`, `change_password` | | The user for reviewed changes. It must differ from the others. |

## Least-privilege setup

As a superuser:

```sql
CREATE USER datactl_scan PASSWORD DISABLE;      -- or a password for wire
CREATE ROLE datactl_scan_role;
GRANT ROLE datactl_scan_role TO datactl_scan;

-- discover and sample, for each schema that datactl should read
GRANT USAGE ON SCHEMA <schema> TO ROLE datactl_scan_role;
GRANT SELECT ON ALL TABLES IN SCHEMA <schema> TO ROLE datactl_scan_role;

-- permissions: see the grants of others
GRANT ACCESS SYSTEM TABLE TO ROLE datactl_scan_role;
ALTER USER datactl_scan SYSLOG ACCESS UNRESTRICTED;
```

No step needs `sys:secadmin` or a superuser. Without the last two statements the scan still works; what it could not see is shown as a gap of the database or of each schema, with the statement that would open it. `SYSLOG ACCESS UNRESTRICTED` also shows the text of other people's statements in system views; datactl never asks for that text.

For the IAM identity: `redshift-data:ExecuteStatement`, `DescribeStatement`, `GetStatementResult`, `CancelStatement`, and `redshift:GetClusterCredentials` for the database user (cluster) or `redshift-serverless:GetCredentials` (workgroup), or `secretsmanager:GetSecretValue` on the secret.

### datactl asks the warehouse whether the views agree

Two pages of the Amazon documentation disagree on whether `SYSLOG ACCESS UNRESTRICTED` shows the grants of others on tables. So unless the user that reads grants is a superuser, each reading of permissions asks `HAS_TABLE_PRIVILEGE` about up to 200 pairs of a user and a table, the same pairs each time, in up to four statements.

- The warehouse allows a read that the views do not show: the views hide grants. Every schema gets a gap that names one such pair and says that a right to see every grant is missing, and `Check` lists it as missing. `Check` gives the comparison 60 seconds; when that is not enough it says so, and the next scan finishes it.
- The views show a read that the warehouse denies: this is noted on the user as a sign of a defect. It changes no answer.
- The function cannot be asked: the views are unproven, and every schema gets a gap that says so.

Agreement on a sample is evidence, not proof.

### Row-level security and masking

Only `sys:secadmin` or a superuser can read which policies are attached. Without that, row-level security and masking are **unknown**, never "none", and no table is reported as completely read. To know them, set up a second user that only reads:

```sql
CREATE USER datactl_grants PASSWORD DISABLE;
GRANT ROLE sys:secadmin TO datactl_grants;
ALTER USER datactl_grants SYSLOG ACCESS UNRESTRICTED;
```

`sys:secadmin` can also create and drop users and roles, grant roles and manage policies. `Check` lists this as excess. Set `grant_reader` to `true`.

## What is read

- Objects from `SVV_ALL_SCHEMAS`, `SVV_ALL_TABLES`, `SVV_ALL_COLUMNS`, `SVV_TABLE_INFO`, `PG_CLASS`, `PG_VIEWS` and `SVV_DATASHARES`. A table of the warehouse is known by its OID, so a rename keeps it. External tables are known by name.
- A sample is `SELECT <columns> FROM <table> LIMIT n`: the first rows. Redshift has no sampling clause, and a random order would read the whole table.
- A column under a masking policy is not selected. A table with row-level security, a view, and any table while the policies are unknown, are never reported as completely read.
- `SVV_DATASHARES` shows a user only the datashares it owns or may use; a user that is not a superuser has one entry that says so.
- There is no scan of changes: the catalogue keeps no time of change.

## Who can read what

Users hold what their groups, their roles (nested) and `PUBLIC` hold, without a step. Reading a table needs `SELECT` on it, on the tables of its schema, or ownership, and `USAGE` on the schema or ownership of it. A superuser reads everything. Default privileges are shown on the schema as rights to what will be created. A datashare is an outside reader of the tables in it.

Not evaluated: IAM and Lake Formation permissions on external data, views and procedures that run with their owner's rights, the conditions of policies.

## Activity

Add the [activity feed](../activity.md) `redshift_queries`. It reads which user scanned which table from `SYS_QUERY_DETAIL` and `SYS_QUERY_HISTORY`, one event for each query and table. A user without `SYSLOG ACCESS UNRESTRICTED` sees only its own queries, so the feed is then blind and says why. The documentation does not state how long the `SYS` views keep rows (the `STL` views keep 7 days).

## Reviewed changes

| Change | Statement | Way back |
|---|---|---|
| One privilege on a schema, table, view or column from a user, role, group or `PUBLIC` | `REVOKE … FROM …` | `GRANT`, with the grant option it had |
| One role from a user or role | `REVOKE ROLE … FROM …` | `GRANT ROLE` |

Redshift lets only a superuser, or the grantor, revoke a privilege, and a statement of somebody else can succeed and change nothing. datactl looks again after each statement and reports that as not possible (`connector.ErrImpossible`). The user for changes must see the grants (`ACCESS SYSTEM TABLE`, `SYSLOG ACCESS UNRESTRICTED` or superuser), or it refuses to say that a grant is gone. Scoped privileges, default privileges, group membership, ownership and datashares are not changed.

## Load and cost

A scan sends about six catalogue queries for each schema, one query for the columns of each sampled table and one for its rows, and about fifteen for the grants. They run on the warehouse and are billed with it; Redshift Serverless bills the seconds it works. The Data API keeps a result for 24 hours and limits it to 500 MB.

## Errors

| Error | Meaning |
|---|---|
| `ErrCredential` | The signature, key or password was rejected. |
| `connector.ErrDenied` | A permission is missing. |
| `connector.ErrNotFound` | The object does not exist. |
| `ErrThrottled` | The Data API refused for load. |
| `ErrTimeout` | A statement ran longer than its timeout and was cancelled. |
| `ErrFailed` | The statement failed. The message of the warehouse is not repeated: it can quote values. |
| `connector.ErrUncertain`, `connector.ErrConflict`, `connector.ErrImpossible` | Reviewed changes. |

## Limits

Only a real warehouse can show: whether `ACCESS SYSTEM TABLE` and `SYSLOG ACCESS UNRESTRICTED` open every grant view (two pages of the documentation disagree about the second; the comparison above shows a disagreement on a sample, on each installation); how `HAS_TABLE_PRIVILEGE` answers for another user through roles, and whether it takes a bound table name; how `SVV_ATTACHED_MASKING_POLICY` writes its column lists; the columns of `SVV_DATASHARE_OBJECTS`, `SVV_DATASHARE_CONSUMERS`, `SVV_TABLE_INFO` and `PG_GET_LATE_BINDING_VIEW_COLS`, which were written without their page; the form of `table_name` in `SYS_QUERY_DETAIL`; and the error texts by which refusals are told apart.

## Removing access

The source page in datactl gives the exact statements: the user for changes first, then the user that reads grants, the user that scans, and the IAM policy and keys.
