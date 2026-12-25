# PostgreSQL source

The `postgres` connector reads PostgreSQL 13 to 18 and, with the limits below, compatible services. It lists databases, schemas, tables, partitions, views, materialized views and foreign tables, reads the access model (roles, memberships, ACLs, row level security), and samples or streams rows. A scan never changes the source: every session is read-only. Reviewed changes to permissions use a second account that you create for them; see [Account for changes](#account-for-changes).

PostgreSQL 16 is the version this connector was tested against in this repository. Versions 13 to 15, 17 and 18 are covered by version switches in the code (membership options, `MAINTAIN`, multiranges) that are not yet exercised by a test run. Treat them as expected to work, not as proven.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `hosts` | required | Comma separated `host` or `host:port`, up to 8. IPv6 as `[::1]:5432`. Unix sockets are refused because every connection goes through the egress policy. |
| `port` | 5432 | Port for hosts without one. |
| `database` | required | A database name, or `*` to read every database the role may connect to. |
| `maintenance_database` | `postgres` | Used to list databases when `database` is `*`. |
| `user` | required | The scanning role. |
| `password` | required, secret | Resolved at the moment of use, never stored in settings. |
| `sslmode` | `verify-full` | `verify-full`, `verify-ca`, `require`, `prefer`, `allow`, `disable`. Anything but `verify-full` is accepted only when chosen explicitly and is reported as a warning by every check. |
| `sslrootcert` | system roots | PEM file with the signing authority, on the server in a [directory set aside for such files](../secrets.md#files-folders-and-the-identity-of-the-server). |
| `application_name` | `datactl` | Visible in `pg_stat_activity` and the server log. Use it to find and to alert on scanner traffic. |
| `target_session_attrs` | `any` | `read-only`, `standby` or `prefer-standby` keep scans off the primary. |

Environment variables such as `PGHOST` or `PGSSLCERT` do not change behaviour. Client certificates are not supported; use password authentication over TLS (SCRAM recommended).

Scope patterns match `database/schema/table`, for example `appdb/public/**` or `*/hr/*`. System schemas (`pg_catalog`, `information_schema`, `pg_toast`) are never listed.

## Network

The worker opens TCP connections to the configured hosts and ports and nothing else. Allow outbound traffic from the worker to those addresses. A pooler in front of the database (PgBouncer, RDS Proxy) must accept the startup parameters `statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`, `default_transaction_read_only`, `row_security`, `search_path`, `timezone`, `datestyle`, `intervalstyle`, `extra_float_digits` and `bytea_output` (PgBouncer: `ignore_startup_parameters` must not be needed, but session pooling is the safe mode). Connecting straight to the server avoids the question.

## Least-privilege setup

Create the role once per cluster. Run as a superuser or the provider's admin role.

```sql
CREATE ROLE datactl_scan LOGIN PASSWORD '<secret>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 4;
-- Defence in depth; the connector sets these itself.
ALTER ROLE datactl_scan SET default_transaction_read_only = on;
```

Then, per operation:

**Discover** (databases, schemas, tables, columns, row level security, sizes). Catalog metadata is readable by every role; the role only needs to reach the objects.
```sql
GRANT CONNECT ON DATABASE appdb TO datactl_scan;
GRANT USAGE ON SCHEMA public, sales TO datactl_scan;   -- every schema to inventory
```
Without `USAGE` on a schema its tables are listed with state `denied`; without `CONNECT` the database is listed as `denied`.

**Permissions** (roles, memberships, grants, policies). Needs nothing beyond Discover: `pg_roles`, `pg_auth_members`, `pg_policy`, `pg_default_acl` and the ACL columns are readable by every role. Role names, attributes and the whole grant graph are visible to the scanning role.

**Sample and full read** (row content).
```sql
GRANT SELECT ON ALL TABLES IN SCHEMA public, sales TO datactl_scan;
-- Tables created later by the application's owner role:
ALTER DEFAULT PRIVILEGES FOR ROLE appowner IN SCHEMA public GRANT SELECT ON TABLES TO datactl_scan;
```
or, on PostgreSQL 14 and later, one membership for everything including future tables:
```sql
GRANT pg_read_all_data TO datactl_scan;
```
Row level security still applies to a role holding `pg_read_all_data`. Grant narrower `SELECT`, including column-level `GRANT SELECT (col, ...)`, if some data must stay out of reach. Columns the role cannot read come back as nulls and are reported.

**Activity** (optional).
```sql
GRANT pg_read_all_stats TO datactl_scan;
-- and the extension must be installed in the primary database:
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;  -- needs shared_preload_libraries and a restart
```

**Check** reads the same catalogs and one row of the first readable table.

### Account for changes

datactl can remove and restore memberships in roles and grants on databases, schemas, tables and columns. This is optional and needs an account of its own, which the settings `change_user` and `change_password` name. The scanning account is refused.

On PostgreSQL 16 and later, run the helper script that datactl shows for the source (`GET /api/v1/sources/{id}/change-account`). It creates a schema `datactl_change` with functions that can take away only what you list in `datactl_change.allowed` and give back only what they took away themselves. The account itself cannot read data, grant anything or switch to another role.

```sql
INSERT INTO datactl_change.allowed VALUES ('role', 'finance'), ('schema', 'public');
```

Without the helper, the account needs the rights itself: admin rights on the group roles, or membership in the role that owns the tables. That is more than the helper gives. Grants that a third role passed on can only be removed in the name of that role, so the account must be able to switch to it.

Two details of PostgreSQL that the plan shows:

- A membership can be given by several roles. The member keeps it until all of them are taken back, so one step removes and restores all of them.
- `REVOKE` on a table also takes the same privilege on its columns. The plan gives those back in the same transaction, because they are grants of their own.

### Removing the role

Run in every database the role was used in, then once in the cluster:
```sql
REVOKE ALL ON ALL TABLES IN SCHEMA public, sales FROM datactl_scan;
REVOKE USAGE ON SCHEMA public, sales FROM datactl_scan;
REVOKE CONNECT ON DATABASE appdb FROM datactl_scan;
ALTER DEFAULT PRIVILEGES FOR ROLE appowner IN SCHEMA public REVOKE SELECT ON TABLES FROM datactl_scan;
REVOKE pg_read_all_data FROM datactl_scan;
REVOKE pg_read_all_stats FROM datactl_scan;
-- Simplest: remove everything the role holds in this database.
DROP OWNED BY datactl_scan;
-- Then, once:
DROP ROLE datactl_scan;
```
To stop one operation only, revoke what that operation needs: for example `REVOKE SELECT` leaves discovery and permissions working and turns content reads into `denied`.

## What is read

Everything is a `SELECT`, a `SHOW`, `SET TRANSACTION READ ONLY`, a cursor declaration or transaction control. Each unit of work runs in `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY` and is rolled back. The session is opened with `default_transaction_read_only=on`, so a statement outside a transaction is refused too. A test drives every operation as a role whose statements the server logs and fails on any statement that could write.

| Operation | Source |
|---|---|
| Identity, version, TLS | `current_user`, `version()`, `pg_stat_ssl` for the own backend |
| Excess privileges | `pg_roles`, `has_*_privilege()` functions, `pg_has_role()` |
| Objects | `pg_database`, `pg_namespace`, `pg_class`, `pg_attribute`, `pg_inherits`, `pg_policy`, `pg_default_acl`, `pg_stat_all_tables`, `pg_tablespace`, `pg_seclabel` |
| Sizes | `reltuples`, `pg_total_relation_size()` |
| Rows | `SELECT ... FROM table [TABLESAMPLE ...]` through a server-side cursor |
| Access | `pg_roles`, `pg_auth_members`, `aclexplode()` over every ACL, `acldefault()` for NULL ACLs |
| Activity | `pg_stat_statements` |

### Identity of objects

IDs are `pg:<system identifier>:<database oid>:r<relation oid>` (schemas `n<oid>`, roles `role:<oid>`). They survive renames and moves between schemas; the current name is in `Path` (`schema/table`). Where `pg_control_system()` is not allowed, the host name replaces the system identifier and Check says so; IDs then change if the endpoint changes.

### Revision

`rfn:<relfilenode>;w:<inserts+updates+deletes>;s:<structure hash>`. A rewrite (`TRUNCATE`, `VACUUM FULL`, `CLUSTER`), any DML counted by `pg_stat`, a column change or a view redefinition changes it. Limits: PostgreSQL flushes counters from an idle session up to 10 seconds after the write; counters reset after a crash or `pg_stat_reset()`, which also changes the revision; with `track_counts = off` or no statistics row, the revision is relfilenode and structure only and `revision_basis` says so. Views and partitioned parents have no storage: structure only.

### Row sampling

Sample mode estimates rows from `reltuples` (or from the size on disk when the table was never analyzed) and picks:

- `TABLESAMPLE SYSTEM (p) REPEATABLE (seed)` for tables where the sample covers at least 30 pages, and for every table over about 160 MB so that a sample never costs a full scan. It reads whole pages, so rows stored together arrive together.
- `TABLESAMPLE BERNOULLI (p) REPEATABLE (seed)` for smaller tables. It reads the whole table but returns an even sample.
- A plain limited read when the table is not much larger than the sample, and for views (which cannot be sampled). The method is in `ReadStats.Method`.

`p` is sized to reach `MaxRows` with high probability and the result is cut at `MaxRows`. The same seed reproduces the sample while the data is unchanged. A sample is never `Complete`, except a small table read whole.

Full mode streams through a cursor in heap order with `synchronize_seqscans` off. It holds one transaction for the whole table; `idle_in_transaction_session_timeout` is 5 minutes, so a consumer that stalls longer loses the read. Long reads delay vacuum on the source for their duration.

### Row level security and partial visibility

`ReadStats.Note` states what the reader saw. When `row_security_active()` is true for the scanning role, `Complete` is false and the note names the policy count: the rows read are only those the policies let this role see. When RLS is enabled but does not apply to the role (owner, `BYPASSRLS`, superuser), the note says other roles see fewer rows. Views run with their owner's rights unless `security_invoker=true`, and the note says so. Columns without `SELECT` are returned as nulls and counted in the note.

### Text rendering

Values are the server's own text output, as `psql` shows them, with fixed session formats: UTC, ISO dates, `postgres` interval style, hex bytea output, `extra_float_digits=1`. `bool` is `t`/`f`. Arrays, ranges, composites, json and enums use the server's output functions. `bytea`, and any array, composite, range or domain that contains `bytea`, is returned as a length only (`<bytea 4 bytes>`), never as content. Values longer than 1,048,576 characters are cut and the read is marked incomplete. 

### Access facts

- Principals: every role, and `PUBLIC` as kind `everyone`. Attributes: login, superuser, inherit, bypass RLS, createrole, createdb, replication, connection limit, valid until, predefined. A login role past `VALID UNTIL` is marked `password_expired`: PostgreSQL ends only the password then, so the role may still sign in with a certificate or a directory. Its access is shown as possible, with that condition.
- Memberships: one per `pg_auth_members` row. On PostgreSQL 16 and later, `Inherits` is the grant's `INHERIT` option and `Attributes` carry `set_option`, `admin_option` and `grantor`. Before 16, `Inherits` is the member's `INHERIT` attribute. `ChangeRef` is JSON naming role, member and grantor for `REVOKE ... GRANTED BY`.
- Grants: ACL entries on the database (`CONNECT`, `CREATE`, `TEMPORARY`), schemas (`USAGE`, `CREATE`), and tables, views, materialized views, foreign tables and columns. A NULL ACL is expanded with `acldefault()`, so the owner and, for databases, `PUBLIC` appear as the server applies them. Actions are normalised (`SELECT` read; `INSERT`, `UPDATE`, `CREATE` write; `DELETE`, `TRUNCATE` delete; `USAGE`, `CONNECT` list; the rest admin). `Native` lists the privileges of the grant. `Attributes["grant_option"]` marks `WITH GRANT OPTION`. `ChangeRef` is JSON with kind, database, schema, object, OID, privileges, columns, grantee, grantor and grant option: exactly one ACL entry group.
- Schema `USAGE`: a table or column grant does not give access without it. Every table and column grant carries `Attributes["schema_usage"]` = `granted` or `missing` for that grantee (inheritance included), and schema `USAGE` grants are facts of their own.
- Implicit access, flagged with `Attributes["implicit"]`: `SUPERUSER` (all actions on the database), the predefined roles `pg_read_all_data`, `pg_write_all_data`, `pg_read_server_files`, `pg_write_server_files`, `pg_execute_server_program` (a grant on the database object whose `covers` attribute says what it reaches), `ownership` (the owner's admin action; its privileges are ordinary ACL entries), and the membership of the database owner in `pg_database_owner`.
- Row level security: a grant on a table with RLS enabled carries `Condition` listing the policies that restrict that action, with their role lists and expressions. It does not apply to the owner (unless forced), superusers or `BYPASSRLS` roles; those grants have no condition.
- Default privileges (`ALTER DEFAULT PRIVILEGES`) are an attribute `default_privileges` on the schema object: role, object type and ACL, for the schema and for the whole database.

A differential test generates 200 random role graphs (deep nesting, `NOINHERIT`, column grants, schemas without `USAGE`, ownership changes, `pg_read_all_data`, database owner) and checks that a small evaluator working only from these facts agrees with `has_table_privilege`, `has_column_privilege` and `has_schema_privilege` for every role, table and column.

### Activity

Two feeds, described in [Activity](../activity.md).

**Statement counters** (`postgres_statements`): per-role, per-database counters of `pg_stat_statements`. Needs `GRANT pg_read_all_stats TO datactl_scan;` and the extension in the primary database. They say how often a role ran statements of a kind, not when and not on what. Statement text is never read into datactl.

**pgaudit in the server log** (`postgres_csvlog`, `postgres_jsonlog`): who did what to which table, when. It needs **no right in the database**: datactl reads the log files from a folder of the host that runs datactl, which you fill by mounting or shipping the log directory. Reading logs through SQL (`pg_read_file`, `log_fdw`) is not offered, because it needs `pg_read_server_files`, which lets an account read any file of the server.

Settings of PostgreSQL:

```ini
shared_preload_libraries = 'pgaudit'
pgaudit.log = 'read, write, role, ddl'
pgaudit.log_relation = on      # one entry per table, with its name
pgaudit.log_rows = on          # rows, needed to notice bulk reads
pgaudit.log_statement = off    # keeps statements, and their values, out of the log
pgaudit.log_parameter = off
log_min_error_statement = panic   # failed statements are not logged with their text
logging_collector = on
log_destination = 'csvlog'     # or jsonlog, PostgreSQL 15 and later
log_timezone = 'UTC'
log_file_mode = 0640
```

With `pgaudit.log_statement = off` datactl needs nothing from statement text. If you keep it on, datactl reads it for table names and drops it; values are never stored, but they are in your log files. Without `log_relation`, names come from the text and a table that the inventory does not have, or an unqualified name that exists in two schemas, stays unresolved.

Give the account that runs datactl read access to the folder, for example the group of the log files. Lines in other languages than English are not matched for refused attempts: keep `lc_messages = 'C'`. Rotate with a new file name (`log_filename = 'postgresql-%Y-%m-%d_%H%M%S.csv'`) and keep old files at least a day. A cluster needs the logs of every server that answers queries, including replicas.

The layout of `csvlog` and `jsonlog` follows PostgreSQL 13 to 18; the pgaudit entry follows the pgaudit documentation. Neither has been run against a live pgaudit in this repository.

## Expected load

Per database: one pass of about 6 catalog queries per 500 relations (plus an `ACL` pass of 3 queries for permissions), all index scans over catalogs. `pg_total_relation_size()` stats each relation file once per scan. Content reads: at most `MaxConcurrency` connections (default 2, at most 4), `MaxRows` rows per table in sample mode, the statement timeout from the budget (default 60 s), lock timeout 5 s, `RequestsPerSecond` spaces statements, `BytesPerSecond` spaces fetches of 500 rows. BERNOULLI sampling reads a whole table of up to about 160 MB; SYSTEM reads about `MaxRows` worth of pages.

## Managed services

What follows comes from provider documentation and has not been verified against live services.

- **Amazon RDS and Aurora PostgreSQL.** The admin user is not a superuser; it holds `rds_superuser`, which Check reports as excess. Use a dedicated role. `pg_read_all_data` can be granted on 14+. Set `rds.force_ssl=1` and use `verify-full` with the regional bundle in `sslrootcert`. Aurora: use the cluster or reader endpoint; readers are standbys, so `pg_stat` counters there are the reader's own and revisions may differ from the writer's. RDS Proxy limits startup parameters; connect directly or test first. `pg_control_system()` may be restricted, in which case IDs use the endpoint host name.
- **Azure Database for PostgreSQL (flexible server).** The admin role belongs to `azure_pg_admin` (reported as excess). `require_secure_transport` is on by default. Extensions such as `pg_stat_statements` must be allow-listed through `azure.extensions` and preloaded through server parameters. Connections through PgBouncer built in to the service use port 6432.
- **Google Cloud SQL for PostgreSQL.** The `postgres` user holds `cloudsqlsuperuser` (reported as excess). Server certificates carry the instance identity rather than its IP or DNS name, so `verify-full` fails when connecting by address; use `verify-ca` with the instance CA, the Cloud SQL connector, or per-instance DNS names with a matching certificate. Activity needs the `pg_stat_statements` flag.
- **CockroachDB.** Speaks the protocol but lacks parts of the catalogs this connector uses (`acldefault`, `row_security_active`, `TABLESAMPLE`, per-table `pg_stat` counters). The connector detects it and warns; Check, and probably Discover and ReadAccess, will report errors. Not supported.
- **YugabyteDB (YSQL).** Detected from the version string. Catalogs follow PostgreSQL 11 or 15 depending on the release; `pg_stat_all_tables` is not populated from DocDB, so revisions are structure only, and `TABLESAMPLE` support varies. Not verified.

## Limits

- Sequences, indexes, functions, types, triggers and extensions are not inventoried. System schemas are skipped.
- Foreign tables are listed but never read, because the query would leave the server through a foreign data wrapper.
- Temporary tables of other sessions are invisible by design.
- `anon` (PostgreSQL Anonymizer) security labels are reported when present (`Column.Masked`, `Protection["masking"]`) but have only been written, not run against the extension.
- No client certificates, no unix sockets, no SSH tunnels.
- The `Modified` and `Created` times of objects are not available from the catalog and stay empty.

## Troubleshooting

| Symptom | Cause and action |
|---|---|
| Check says the server could not be reached; `server refused TLS` | The server has no TLS. Enable it, or choose a weaker `sslmode` deliberately. `verify-full` never falls back to plain text. |
| `certificate is valid for ... not ...` | The name in `hosts` is not in the server certificate. Use the certificate's name, or `verify-ca` where the provider's certificate names the instance only. |
| `destination is not configured` | The host is not in `hosts`, or the setting changed without the egress policy being rebuilt. |
| Check reports login refused (`ErrDenied`) | Wrong password, `NOLOGIN`, `VALID UNTIL` passed, or `pg_hba.conf` has no rule for the worker address. |
| Database listed `denied` | The role has no `CONNECT`. Grant it or ignore the database with an exclude pattern. |
| Tables listed `denied`, Missing says `USAGE on schema` | Grant `USAGE` on the schema. A `SELECT` grant alone does not reach a table. |
| `database_state: empty` | The database has no user tables or views. Check that `database` names the right database and that the objects are not only in schemas excluded by scope. |
| Samples have fewer rows than requested | Statistics are stale or the table has not been analyzed. Run `ANALYZE`. The note gives the counts. |
| Rows missing or fewer than other roles see | Row level security applies to the scanning role; see the note on the read and the policies on the object. |
| `canceling statement due to statement timeout` | Raise the source budget's statement timeout, or lower `MaxRows`. |
| `terminating connection due to idle-in-transaction timeout` | A full read stalled for more than 5 minutes between fetches. |
| `unrecognized configuration parameter` on connect | A server or pooler that rejects startup parameters; see Network. |
