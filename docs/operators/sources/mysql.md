# MySQL and MariaDB sources

The `mysql` and `mariadb` connectors read MySQL 8.0 and later and MariaDB 10.6 and later. One implementation serves both kinds; they differ where the products differ, and this page says where. They list databases, tables, views and partitions, read the access model (accounts, roles, grants at every level, partial revokes, proxies, `SQL SECURITY DEFINER` objects) and sample or page rows. They never change the source: every session is read-only and the connector holds no change capability.

Use the kind that matches the server. A `mysql` source that finds MariaDB (or the reverse) works for discovery but Check warns, because the privilege tables differ and the access model would be read the wrong way.

## What has been tested

| Product | Version | How |
|---|---|---|
| MySQL | 8.4.13 | Community server in a container: every test in the repository's `connectors` suite |
| MariaDB | 11.8.5 | Official image in a container: the same suite |

MySQL 8.0, 9.x and MariaDB 10.6 to 11.7 are covered by the same code paths and by version switches in the code (the user table of MariaDB is read from `mysql.global_priv`, `SHOW REPLICA STATUS` falls back to its older column names), but no test run has exercised them. Treat them as expected to work, not as proven. MySQL 5.7 and MariaDB 10.5 and earlier get a warning from Check and are not supported. Percona Server is detected and treated as MySQL. TiDB, Doris, OceanBase and SingleStore speak the protocol but not the catalogs; they are detected, Check says so, and nothing is verified.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `hosts` | required | Comma separated `host` or `host:port`, up to 8. IPv6 as `[::1]:3306`. Unix sockets are refused because every connection goes through the egress policy. |
| `port` | 3306 | Port for hosts without one. |
| `databases` | required | Comma separated database names, or `*` for every database the account can see. `mysql`, `information_schema`, `performance_schema` and `sys` are never read and are refused in the list. |
| `user` | required | The scanning account. It authenticates from the address of the worker; create it for that address (`'datactl_scan'@'10.1.2.3'`) rather than `%` where you can. |
| `password` | required, secret | Resolved at the moment of use, never stored in settings. |
| `tls_mode` | `verify-full` | `verify-full`: certificate chain and host name. `verify-ca`: chain only. `require`: encrypted but the server is not verified. `disable`: clear text. See below. |
| `tls_ca` | system roots | PEM file with the authority that signed the server certificate, on the datactl server in a [directory set aside for such files](../secrets.md#files-folders-and-the-identity-of-the-server). |
| `tls_cert`, `tls_key` | none | PEM client certificate and key for accounts created with `REQUIRE X509` or `REQUIRE SUBJECT`. Set together. |
| `replica_preference` | `any` | `prefer-replica`, `replica` or `primary` choose among `hosts`; see below. |
| `statistics` | `fresh` | `cached` uses the server's cached table statistics. See "Expected load". |

Environment variables such as `MYSQL_HOST` and option files such as `~/.my.cnf` do not change behaviour: the connector sets everything itself.

Scope patterns match `database/table`, for example `appdb/customers` or `*/audit_*`. Partitions are `database/table/partition`.

## Network

The worker opens TCP connections to the configured hosts and ports and nothing else. Allow outbound traffic from the worker to those addresses. The driver never opens a socket of its own: it is handed a dial function that is the egress policy, and a test shows that a destination outside the configured hosts is refused before any socket exists. Connection attributes sent to the server are `program_name=datactl`; use it to find and alert on scanner traffic in `performance_schema.session_connect_attrs` and the processlist.

A proxy in front of the server (ProxySQL, MaxScale, RDS Proxy) must forward the session statements the connector sends at connect (`SET SESSION ...`; the full list is in the code, `initStatements`) and the read-only transaction statements. Connecting straight to the server avoids the question.

## TLS

Nothing falls back silently. The connector never sends a password in `mysql_clear_password`, never sends a file the server asks for with `LOAD DATA LOCAL INFILE` and never continues without TLS when `tls_mode` asks for it.

| `tls_mode` | Checks | When the server has no TLS | Check says |
|---|---|---|---|
| `verify-full` | chain and host name | the connection fails with a typed `tls` error | nothing |
| `verify-ca` | chain only | fails | a warning: another server with a certificate from the same authority is accepted |
| `require` | nothing | fails | a warning: an active attacker can impersonate the server |
| `disable` | nothing | works, in clear text | a warning, and the property `tls` is `off` |

`disable` exists for servers on a trusted network that have no TLS. With it, a password exchange with `caching_sha2_password` or `sha256_password` uses the server's RSA key, which an active attacker can substitute; the warning says so. Server certificates generated by the server itself (the default in the official images) are self-signed and name no host, so they pass `verify-ca` with the certificate as `tls_ca` and fail `verify-full`; use a certificate with the host name in it for `verify-full`.

## Least-privilege setup

Create the account once per server, for the worker's address. Run as an administrator.

MySQL:
```sql
CREATE USER 'datactl_scan'@'<worker address>' IDENTIFIED BY '<secret>'
  REQUIRE SSL WITH MAX_USER_CONNECTIONS 4;
GRANT SHOW DATABASES ON *.* TO 'datactl_scan'@'<worker address>';
```
MariaDB:
```sql
CREATE USER 'datactl_scan'@'<worker address>' IDENTIFIED BY '<secret>'
  REQUIRE SSL WITH MAX_USER_CONNECTIONS 4;
GRANT SHOW DATABASES ON *.* TO 'datactl_scan'@'<worker address>';
```

Then, per operation:

**Discover** (databases, tables, views, partitions, columns). MySQL and MariaDB show an account only the objects it holds a privilege on, so discovery needs the privileges the other operations need; `SHOW DATABASES` (above) is what lets the connector list databases the account cannot read and report them as `denied` instead of not seeing them at all. Without it a database that does not exist and one the account cannot see look the same, and the connector says so.

**Sample and full read** (row content).
```sql
GRANT SELECT, SHOW VIEW ON appdb.* TO 'datactl_scan'@'<worker address>';
```
Grant per database rather than `ON *.*`: a global `SELECT` also reaches the `mysql` schema, where password hashes are stored, and Check reports it as excess. Column-level grants (`GRANT SELECT (id, name) ON appdb.people ...`) are respected: other columns come back as nulls and are reported, and the table description marks them. `SHOW VIEW` lets view definitions be fingerprinted for the revision.

**Permissions** (accounts, roles, grants). The account and grant tables are in the `mysql` schema. The connector reads only the columns it needs and never selects the column that holds the password hash (`authentication_string`), and these are the exact statements, which a test keeps equal to what Check runs:

MySQL:
```sql
GRANT SELECT ON mysql.db TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.tables_priv TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.columns_priv TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.procs_priv TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.proxies_priv TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.role_edges TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.default_roles TO 'datactl_scan'@'<worker address>';
GRANT SELECT (Host, User, plugin, password_expired, password_last_changed, password_lifetime, account_locked, User_attributes, Select_priv, Insert_priv, Update_priv, Delete_priv, Create_priv, Drop_priv, Reload_priv, Shutdown_priv, Process_priv, File_priv, Grant_priv, References_priv, Index_priv, Alter_priv, Show_db_priv, Super_priv, Create_tmp_table_priv, Lock_tables_priv, Execute_priv, Repl_slave_priv, Repl_client_priv, Create_view_priv, Show_view_priv, Create_routine_priv, Alter_routine_priv, Create_user_priv, Event_priv, Trigger_priv, Create_tablespace_priv, Create_role_priv, Drop_role_priv) ON mysql.user TO 'datactl_scan'@'<worker address>';
GRANT SHOW_ROUTINE ON *.* TO 'datactl_scan'@'<worker address>';
```
`User_attributes` also holds a second password hash for accounts with dual passwords. The connector reads it only through `JSON_EXTRACT(User_attributes, '$.Restrictions')` on the server, so the hash never leaves it, but the column grant would let this account read it. The cost of not granting it is that partial revokes are not seen and Check says the user table is unreadable.

MariaDB:
```sql
GRANT SELECT ON mysql.db TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.tables_priv TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.columns_priv TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.procs_priv TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.proxies_priv TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.roles_mapping TO 'datactl_scan'@'<worker address>';
GRANT SELECT ON mysql.global_priv TO 'datactl_scan'@'<worker address>';
GRANT SHOW CREATE ROUTINE ON *.* TO 'datactl_scan'@'<worker address>';
```
MariaDB keeps the password hash in the same JSON column (`Priv`) as the lock and expiry state and the global privileges, and a column grant cannot split a JSON document. Granting `SELECT` on `mysql.global_priv` therefore lets this account read the hashes; the connector extracts each field on the server with `JSON_VALUE` and never selects the document, a test reads the server's statement log to prove it, and Check carries a warning for the exposure. If you will not accept it, grant `SELECT (Host, User, plugin, password_expired, is_role, default_role, <the privilege columns>) ON mysql.user` instead: roles, default roles and global privileges are still read, but lock state and password lifetime are reported as unknown.

**Replica state** (optional): `GRANT REPLICATION CLIENT ON *.* TO ...` on MySQL, `GRANT REPLICA MONITOR ON *.* TO ...` on MariaDB 10.5.9 and later. Without it Check reports the replica state as unknown and decides replica preference from `read_only` alone.

**Check** reads the same catalogs, runs `SHOW GRANTS` for its own account and one row of the first readable table.

### Removing the account

```sql
DROP USER 'datactl_scan'@'<worker address>';
```
This removes every grant with it. To stop one operation only, revoke what that operation needs: for example `REVOKE SELECT ON appdb.*` leaves discovery and permissions working and turns content reads into `denied`.

## What is read

Everything is a `SELECT`, a `SHOW`, a `SET SESSION` or transaction control. A test enables the server's general log, runs every operation and fails on any statement that could write, that selects a password column or that has a side-effect function (`SLEEP`, `GET_LOCK`, `LOAD_FILE`).

| Operation | Source |
|---|---|
| Identity, version, TLS | `CURRENT_USER()`, `USER()`, `CURRENT_ROLE()`, `VERSION()`, `SHOW SESSION STATUS` (`Ssl_cipher`) |
| Own privileges | `SHOW GRANTS` (the text is parsed and dropped: MariaDB prints the account's password hash in it) |
| Objects | `information_schema` `SCHEMATA`, `TABLES`, `COLUMNS`, `VIEWS`, `PARTITIONS`, `STATISTICS` |
| Rows | `SELECT ... FROM table [PARTITION (p)] WHERE key >= ? ORDER BY key LIMIT n` |
| Access | the `mysql` tables above, `information_schema.ROUTINES`, `information_schema.VIEWS` |
| Replica state | `SHOW REPLICA STATUS`, `@@read_only` |

### Read-only sessions

Three layers keep the connector from writing even when the account could:

1. The first statement on every connection is `SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`, and the connection is refused if the server does not then report `transaction_read_only = 1`. Nothing sets it back.
2. Every unit of work runs in `START TRANSACTION READ ONLY` (with `WITH CONSISTENT SNAPSHOT` for samples) and is rolled back: nothing here has anything to commit.
3. The statements the connector builds are reads only, which the log test enforces.

Tests give the connector's own sessions an account with `ALL PRIVILEGES` and attempt `INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `TRUNCATE`, `CREATE`/`ALTER`/`DROP` of tables, indexes, views and databases, `CALL` of a procedure that updates, `CREATE USER` and `GRANT`, inside a unit of work and outside one. The server refuses each (error 1792, "Cannot execute statement in a READ ONLY transaction") and the engine's row counters (`Innodb_rows_inserted`, `_updated`, `_deleted`), the table contents and the binary log position do not move. The same counters and the `Com_*` counters for every write statement are unchanged across a full run of Check, Discover, Estimate, ReadAccess and both read modes.

What a read-only transaction does not stop, observed on the tested versions: on MariaDB 11.8, `SELECT ... INTO OUTFILE` runs in a read-only transaction when the account holds `FILE` (MySQL refuses it). The connector never sends it, and Check reports `FILE` as excess. Temporary tables are refused on both products in a session set up this way, but the connector does not rely on that: it never creates one, and Check reports `CREATE TEMPORARY TABLES`. A read-only session can be switched back by an account that runs `SET SESSION TRANSACTION READ WRITE`; the connector does not, and the test that takes the protection away does so by hand to prove the driver then still refuses to send a file.

Statements are bounded: `max_execution_time` (MySQL, milliseconds) or `max_statement_time` (MariaDB, seconds) from the budget's statement timeout, default 60 s; `lock_wait_timeout` and `innodb_lock_wait_timeout` of 5 s; `wait_timeout` of 15 minutes for idle connections. Sessions also fix `sql_mode`, `time_zone` (UTC) and the character set (`utf8mb4`) so that values render the same on every scan.

### Check

Check reports the product and version, the identity (`CURRENT_USER()`, the connecting address, active roles), the TLS state of its own connection, the replica state (`SHOW REPLICA STATUS`: threads, seconds behind; or "read-only server, not replicating"; or unknown without the privilege), and what the account may do:

- `Excess`: every privilege beyond what reading needs, by level, with what it allows: `FILE`, `SUPER`, `PROCESS` (sees other sessions' statements), `INSERT`, `UPDATE`, `DELETE`, schema changes, `GRANT OPTION`, `CREATE TEMPORARY TABLES`, global `SELECT` (reaches the `mysql` schema), dynamic privileges, whatever roles add. Statement text is built from parsed privilege names only; no statement of `SHOW GRANTS` is repeated.
- `Missing`: `SELECT` where there is none, each privilege table that `ReadAccess` needs and cannot read, `SHOW DATABASES` when `databases` is `*`, databases that are configured and not visible.
- `ReadProof`: the exact read performed: `SELECT 1 FROM db.table LIMIT 1` on the first readable table, or the reason there is none.
- `Properties`: `database_state` (`ok`, `empty`, `tables are visible but none can be read`, `no configured database is visible`), `tables_visible`, `connected_host`, `server_read_only`, `replica`, `tls`.

### Identity of objects

IDs are built from names: `my:db:<database>`, `my:t:<database>/<table>` (views and partitioned tables too), `my:p:<database>/<table>/<partition>`, `my:u:<user>@<host>` for accounts and roles, `my:public`. A `/` or `@` in a name is escaped so that two objects cannot share an ID.

No server identity is in an ID, so reading a replica instead of the primary, or after a failover, gives the same IDs. The cost is that a rename is one removed object and one new one. MySQL and MariaDB offer no identifier of a table that survives both a rename and an `ALTER TABLE`: the InnoDB table id (`information_schema.INNODB_TABLES`) survives `RENAME TABLE` but changes with every `ALTER` that adds or changes a column (measured on 8.4: renaming kept it, adding a column, even an instant one, changed it), and views, MyISAM, Aria and MEMORY tables have none. `ALTER` is far more common than `RENAME`, so names are the identity. Databases cannot be renamed on either product.

### Revision

`s:<structure hash>;u:<update time>`. The structure hash covers engine, collation, options, table comment, every column (name, type, nullability, generation, comment) and partition names; for views also the definition (a hash computed on the server, so it needs `SHOW VIEW`: without it a redefinition is not seen). The update time is the engine's `UPDATE_TIME`, used when present. InnoDB keeps it in memory, so it is empty after a server restart and the revision is then structure only; MariaDB's InnoDB never reports one. Each object says which it used in `Attributes["revision_basis"]`. A change to rows that the engine does not report is not detected until the structure changes.

### Row sampling

Sample mode does not scan. It uses the key. `MaxRows` defaults to 1000.

- A table with a primary key, or else a unique index whose columns are all `NOT NULL`, whole (no prefix) and of a type that survives a round trip through text (integers, `decimal`, `year`, dates and times, `char`, `varchar`, `binary`, `varbinary`), is sampled in key-range blocks. The smallest and largest value of the first key column are found with two index dives. Block starts are chosen at random between them (integers, decimals, dates and times uniformly; strings by varying the first byte where the extremes differ and one byte after it), and each block is `WHERE key >= probe ORDER BY key LIMIT 25`. Probes that land on a block already taken are dropped, so a key with big gaps yields fewer distinct blocks; if too few are found, rows from the start of the key order are added and the note says so. Rows are never ordered or ranked by `RAND()`.
- A composite key with up to 32 distinct values in its first column (`tenant_id, id` is the usual case) is sampled inside each value: the distinct values are found one index dive each, and each gets its own range on the second column.
- A partitioned table is sampled across its partitions (up to 32 chosen at random), each by its own key range, with `PARTITION (p)` so that the server reads only those.
- A table the estimate says has at most twice `MaxRows` rows, one with an estimate of zero, a table with no usable key, and a view are read from the start with `LIMIT`. A table with no usable key is read in storage order and a view in whatever order it returns; both are marked as not a random sample in the note, and `Complete` is true only if the read reached the end.
- Everything runs in one `START TRANSACTION READ ONLY, WITH CONSISTENT SNAPSHOT`, so the blocks are consistent with one another.

Measured on a table of one million rows (`BIGINT` primary key, InnoDB), asking for 1000 rows with seed 11 (the same seed repeats the sample, another changes it):

| Server | rows returned | rows examined by the server | method |
|---|---|---|---|
| MySQL 8.4.13 | 1000 | 1,002 (`Innodb_rows_read` before and after); 1,042 index reads (`Handler_read_*`); no full scan (`Handler_read_rnd_next` flat apart from catalog reads) | 40 blocks of 25 rows from 40 probes |
| MariaDB 11.8.5 | 1000 | 1,002 index reads (`Handler_read_first`, `_key`, `_next`, `_last`; `Innodb_rows_read` is not updated promptly on MariaDB) | the same |

Every quarter of the key range held at least 120 of the 1000 rows. Samples of string, composite, datetime, decimal, unique-index and partitioned tables are checked in the test suite for size, distinctness and spread.

### Full reads

Full mode pages by key: `SELECT ... WHERE (key > last) ORDER BY key LIMIT 500`, written as `(k1 > ?) OR (k1 = ? AND k2 > ?)`. Each page is its own short read-only transaction, so a full read never holds a snapshot open (no undo growth on the source) and a failure costs one page. It is not point-in-time consistent: rows inserted or deleted during the read can be missed or seen. Pages are bounded by 500 rows and 4 MiB, and the budget's `BytesPerSecond` spaces them.

`ReadStats.Resume` is an opaque token naming the key of the last row delivered. Passing it as `ReadPlan.Since` continues after that row; it is refused when it belongs to another table or the key has changed. The read retries on its own after a lost connection (below) and resumes from the last row it delivered, so every row arrives exactly once. A table without a usable key is streamed in one statement and cannot resume.

### Values

Values are text. Numbers keep the server's own text (`CAST(... AS CHAR)`, so `FLOAT` prints as MySQL prints it and `ZEROFILL` keeps its zeros). Dates and times are as stored, in UTC, and **zero dates (`0000-00-00`) and zero parts arrive as they are**. `BIT(n)` is its bits (`b'101'` as `00000101` for `BIT(8)`). `ENUM` and `SET` are their labels. `JSON` is the server's text. Spatial types are well-known text (`POINT(1 2)`). Text columns in other character sets (latin1, sjis, utf8mb3, and so on) are converted by the server to UTF-8 (`utf8mb4` connection); a value that is not valid UTF-8 is repaired with U+FFFD and counted in the note (the servers sanitise on write, so this occurs only with data damaged outside SQL). A value longer than 262,144 characters is cut, counted in the note, and the read is marked incomplete.

`BINARY`, `VARBINARY` and `BLOB` columns: when the bytes are valid UTF-8 text without control characters other than tab and line breaks (applications often keep text, JSON and serialised documents in `BLOB`), they are read as text. Anything else is reported by its size only (`<binary 4 bytes>`) and never returned as content.

Columns the account cannot read (those with no `SELECT`, visible through some other privilege) are returned as nulls, marked in the table description and counted in the note, and the read is marked incomplete. Columns with no privilege at all are not visible to the account and do not appear.

### Access facts

Read with `ReadAccess`. How to read the facts:

- **Principals.** One per account, `user@host`; MariaDB roles have no host. Kind `user` can log in; kind `group` is a role. `PUBLIC` is kind `everyone`: the MariaDB role of that name, and in MySQL the holder of the mandatory roles. Attributes: `host`, `host_any` (host `%`), `anonymous`, `plugin`, `locked`, `password_expired`, `password_lifetime_days`, `password_last_changed`, `global_privileges`, `default_role` (MariaDB), `partial_revokes` (MySQL), `proxy_admin`. `Enabled` is false for a locked account, an account whose password has expired (including by `password_lifetime` or the default lifetime) and one using `mysql_no_login`; it is nil for roles and when the lock state is unreadable. MariaDB lets an account with an expired password connect and refuses every statement; MySQL refuses the login. In both it cannot read.
- **Roles.** MySQL does not mark roles: an account that is locked and has an expired password, or is named as a role in `mysql.role_edges`, is a role. A role that is neither granted nor used looks like a locked account only if it has been unlocked or had its password set.
- **Memberships** (role grants). `Inherits` is true when the role is active when the member connects: it is a default role of the member, the member is itself a role, or `activate_all_roles_on_login` is on. Otherwise the member must `SET ROLE`. `Attributes["admin_option"]`, `Attributes["default_role"]`. MySQL's `mandatory_roles` are memberships of `PUBLIC` with `Inherits` false, because a mandatory role is granted to everyone but is active only after `SET ROLE`, unless `activate_all_roles_on_login` is on (observed: `CURRENT_ROLE()` is `NONE` at login). **Proxy grants** are memberships with `Inherits` false: the account can act as the proxied one through an authentication plug-in that maps it. `PROXY ON ''@'' WITH GRANT OPTION`, which every default installation gives root, is reported as `proxy_admin` on the principal and not as a membership.
- **Grants.** Actions are normalised: `SELECT` is read; `INSERT`, `UPDATE` write; `DELETE` delete; `SHOW VIEW`, `SHOW DATABASES`, `EXECUTE` list; everything else admin. `Native` lists the privileges of the grant. `Attributes["level"]` is `global`, `database`, `table`, `column`, `routine` or `definer`. A grant on a database object with level `global` or `database` covers every table in it. Global grants are emitted on each database in scope. Column grants carry `Columns`. `Attributes["grant_option"]` marks `WITH GRANT OPTION`. `ChangeRef` is JSON naming the level, objects, privileges and account of exactly the entry to revoke.
- **Database patterns.** `GRANT ... ON `app_%`.*` is stored as a pattern; `_` and `%` are wildcards and `\_` and `\%` are literal. The connector expands each pattern to the databases it matches today (within the configured databases) and keeps the stored text in `Attributes["pattern"]`, whether it has wildcards in `Attributes["match"]` (`exact` or `wildcard`) and its rank in `Attributes["rank"]`. With MySQL's `partial_revokes` on, wildcards are not wildcards at all and the whole pattern, backslashes included, is a literal database name (observed, and the pattern is then not expanded).
- **The server does not add up database-level grants.** For one database the server looks at the entries that match, most specific first (an entry without wildcards, then wildcards by how late the first one appears: the stored `rank`, 128 for an exact entry, otherwise the position of the first unescaped wildcard), and takes the database-level privileges from the entries with the best rank. An exact `INSERT` entry therefore hides a wildcard `SELECT` entry for the same database. What counts as "the entries" differs, and the connector marks each grant with `Attributes["rank_scope"]`:
  - MariaDB, `principal`: each account and each active role is ranked on its own, and the results are added.
  - MySQL, `merged`, when the account has no active role: the entries of the account are ranked.
  - MySQL, `merged`, when the account has at least one active role: the entries of the account and of all active roles are pooled; if any is exact, only the exact ones count (added together); otherwise all matching wildcard entries are added together. Both of those were found by experiment, because the documentation does not describe them.
  Privileges at the global, table and column level are added on top. A consumer that adds up every matching entry will grant too much.
- **Partial revokes** (MySQL, `REVOKE SELECT ON db.* FROM account` while it holds a global grant): a grant with `Effect` `deny` on the database object, `Attributes["partial_revoke"]` true. It removes the global-level grants of that account for that database.
- **Routines.** `EXECUTE` on a routine is a grant on the database object with `Attributes["kind"] = "routine"`, the routine name and type, and for routines that run with their definer's rights (`SQL SECURITY DEFINER`, the default) `sql_security`, `definer` and `indirect`: whoever may run it acts with the definer's authority. The routine's definer is read from `information_schema.ROUTINES`, which shows only routines the account may see (`SHOW_ROUTINE` on MySQL, `SHOW CREATE ROUTINE` on MariaDB); without it the attributes are absent.
- **Views.** A view that runs with its definer's rights has an `admin` grant for its definer on the view object (`level` `definer`, `indirect`): readers of the view reach what the definer can read through it, which their own grants do not show. It is not a read grant: the definer also needs `SELECT` on the view. A view with `SQL SECURITY INVOKER` needs the reader's own privileges on the tables it uses; a read grant on it is necessary, not sufficient.
- **Not covered**: the host pattern of an account (`10.0.%`, a netmask) is kept as text and not evaluated; which of several accounts with the same user name matches a connection is decided by the server from the client address and is not modelled; `SET ROLE` to a role that is not active at login; dynamic privileges other than as text in `global_privileges`; privileges of the `mysql` schema itself.

A differential test generates random privilege graphs (deep role nesting, default and non-default roles, `activate_all_roles_on_login`, mandatory roles, `PUBLIC` grants, partial revokes, wildcard and escaped database patterns that overlap, table and column grants, write-only grants, locked and expired accounts), logs in as every generated account and runs a zero-row `SELECT` of every column of every table and view. A small evaluator that sees only the facts predicts each result. The default run compares 31,141 outcomes (17,810 on MySQL 8.4.13 and 13,331 on MariaDB 11.8.5); a run with `DATACTL_DIFF_SEEDS=6` adds twelve more random graphs and compared 56,707 outcomes. The last runs ended with no mismatch. Each of the rules above about database-level entries, the activation of mandatory roles and the literal patterns under partial revokes was a mismatch first, and was found by investigating it.

## Failures

Every failure is a typed connector error with a message that is safe to show: the driver's own text can quote values and addresses and is dropped. Errors unwrap to `connector.ErrDenied`, `connector.ErrNotFound`, `netx.ErrNotAllowed` or `context.DeadlineExceeded` where they mean that. The kind is available through `mysql.KindOf`.

| Kind | When | Retried |
|---|---|---|
| `auth_failed` | wrong user or password, no account for the worker's address, a host the account may not use, the server asks for a clear-text password, an unsupported authentication plug-in | no |
| `password_expired` | the account's password has expired (MySQL refuses the login, MariaDB the first statement) | no |
| `account_locked` | `ACCOUNT LOCK` | no |
| `unreachable` | nothing accepts at the address, no route, name does not resolve | yes |
| `tls` | the server has no TLS and `tls_mode` needs it, a certificate that is not trusted or not valid for the name, a failed handshake, a server that accepts only secure transport and `disable` | no |
| `too_many_connections` | server `max_connections` or the account's `MAX_USER_CONNECTIONS` | no: lower `MaxConcurrency` or raise the limit |
| `permission_denied` | a privilege is missing or was revoked, also midway through a scan | no |
| `connection_lost` | restart, failover, `KILL CONNECTION`, network | yes |
| `query_killed` | `KILL QUERY` | no |
| `timeout` | statement timeout; also a lock wait or deadlock, which are retried | only lock waits |
| `not_found` | the table no longer exists | no |
| `egress_refused` | the egress policy did not allow the destination | no |
| `no_suitable_host` | `replica_preference` names a kind of server none of the reachable hosts is | no |
| `read_only_unavailable` | the server did not accept a read-only session, so nothing is read | no |

Reads that can be repeated are repeated after `unreachable` and `connection_lost`, up to six attempts with a back-off of 0.5, 1, 2, 4 and 5 seconds: about twelve seconds in all. The connector forgets the host it chose, so the next attempt chooses again among `hosts` by the preference. Content reads resume from the last row delivered; discovery resumes from its cursor. A server that stays away longer leaves a typed error and, for a keyed full read, a resume token. In tests the connection is closed and refused through a proxy: a read that ends within the back-off completes with every row exactly once, one that does not returns the error and the token and completes after the server returns; a second host takes over when the first fails; `KILL CONNECTION` mid-read is replaced and the read continues; `REVOKE` midway ends the read with `permission_denied` and a token that continues after the grant is back.

## Replica preference

`replica_preference` chooses among `hosts`. The connector connects to each in order and classifies it: a replica is a server that is read-only (`@@global.read_only`) or has a replication source (`SHOW REPLICA STATUS` with the privilege). `any` takes the first that answers; `prefer-replica` the first replica, else the first that answers; `replica` the first replica or fails with `no_suitable_host`; `primary` the first writable host or fails. Check reports the replica state and warns when a replica is more than 300 seconds behind or its threads are not running. Reads from a replica are as old as the replica; IDs are the same on every host.

## Expected load

Per database: one count of table names; per page of 500 tables a names query (index range on the dictionary, names only), one range query for table statistics, one for columns and, when the page has views or partitioned tables, one for each. The statistics query is the expensive one: with `statistics=fresh` MySQL opens each table it reports on (about 8 ms per table on the tested server, whatever the engine), so listing 50,000 tables takes minutes of server time. `cached` lets MySQL answer from its statistics cache; row counts, sizes and update times may then be up to `information_schema_stats_expiry` (a day) old, and the revision is structure only. MariaDB computes the statistics itself and ignores the setting. The statistics are asked for only for the 500 names of a page: ordering and limiting over the statistics columns makes MySQL compute them for every table that follows, which was measured at 6 to 17 seconds for 20,000 tables.

Measured with fifty thousand tables in one database (`MEMORY` tables on MySQL, `MyISAM` on MariaDB, three columns each; the cheapest tables to create, not the cheapest to read), `statistics=fresh`: MySQL 8.4.13 listed all 50,000 in 4 minutes 18 seconds on a busy laptop in a container with 2 GiB, in 101 checkpoints with at most 500 tables between two of them, and the test process's heap grew by 4 MiB; resuming from a checkpoint listed exactly the tables after it. Check, which only counts names and reads one table, took 0.6 seconds. MariaDB 11.8.5 listed the same number of tables in 1 minute 49 seconds with the same 101 checkpoints (and 3.9 seconds for Check). Both of those runs were also repeated under the Go race detector, which slows them down and inflates memory: MySQL 6 minutes 26 seconds, MariaDB 1 minute 49 seconds, and the heap still grew by only 13 MiB. Creating the tables took MySQL 6 to 9 minutes (about 8 to 11 ms a table) and MariaDB 1.5 minutes, which is the same server cost that listing pays when it asks for statistics.

Permissions: one pass over each privilege table, streamed, plus three passes over the user table (roles, principals, global grants). Content reads: at most `MaxConcurrency` connections (default 2, at most 4), `MaxRows` rows per table in sample mode (about `MaxRows` index reads plus two dives per probe source), pages of 500 rows or 4 MiB in full mode, `RequestsPerSecond` spaces statements, `BytesPerSecond` spaces pages.

## Managed services

What follows comes from provider documentation and has not been verified against live services.

- **Amazon RDS and Aurora MySQL, RDS for MariaDB.** Use a dedicated account, not the admin user. Set `require_secure_transport=1` and use `verify-full` with the regional certificate bundle as `tls_ca`. Aurora readers are replicas; `replica_preference=prefer-replica` with the cluster reader endpoint keeps scans off the writer. `SHOW_ROUTINE` and `mysql.*` grants work as on community MySQL; RDS Proxy limits session settings, so connect directly.
- **Azure Database for MySQL (flexible server).** `require_secure_transport` is on by default; the certificate chain is published by Microsoft.
- **Google Cloud SQL for MySQL.** Server certificates carry the instance identity rather than a DNS name, so `verify-full` fails when connecting by address; use `verify-ca` with the instance CA or the Cloud SQL connector.
- **MariaDB SkySQL and other hosted MariaDB** may restrict `mysql.global_priv`; the connector falls back to the `mysql.user` view and reports lock state as unknown.

## Limits

- Routines, triggers, events, sequences and indexes are not inventoried; routines appear only as grants and definers.
- A table the account holds no privilege on is invisible: MySQL and MariaDB do not tell it from a table that does not exist. Databases are the exception when the account holds `SHOW DATABASES`.
- Tables of engines `FEDERATED`, `FEDERATEDX`, `CONNECT` and `SPIDER` (reads leave the server) and `BLACKHOLE` and MariaDB sequences (nothing stored) are listed as `unsupported` and never read.
- The `Created` and `Modified` times are the engine's `CREATE_TIME` and `UPDATE_TIME`, which may be empty.
- Invalid UTF-8 repair is covered by unit tests only: current servers sanitise on write, so a test cannot produce such a value through SQL.
- Real replication (a running replica fed from a source) was not exercised; the replica state parser and the lag warnings are written against the documented columns of `SHOW REPLICA STATUS`, and the replica preference was tested with `read_only`.
- The multi-host failover was tested with TCP proxies in front of one server, not with a real cluster.
- No unix sockets, no SSH tunnels, no IAM or token authentication, no `mysql_clear_password`, no LDAP or PAM plug-in with a clear-text exchange.
- Activity is read from audit logs only, see [Activity](#activity). Nothing is read from the server for it.

## Activity

Feeds `mariadb_audit` and `mysql_json`, described in [Activity](../activity.md). datactl needs **no right in the database**: it reads the audit log files from a folder of the host that runs datactl, which you fill by mounting or shipping them.

**MariaDB server_audit** (`mariadb_audit`):

```ini
plugin_load_add = server_audit
server_audit_logging = ON
server_audit_output_type = file
server_audit_events = CONNECT,QUERY,TABLE
```

`TABLE` gives the tables of each statement without its text being needed. The plugin writes local time; run the server in UTC or set `time_zone` of the feed to the zone of the server. Long statements are cut by `server_audit_query_log_limit`.

**MySQL Enterprise Audit and Percona** (`mysql_json`): `audit_log_format = JSON`. With MySQL Enterprise, turn on table access events so that tables do not have to be read from statements. Percona logs statements, not tables. Times are UTC in MySQL Enterprise; set `time_zone` if yours differ.

These logs hold statements with their values. datactl reads them for table names and drops them; protect the folder. An account is matched as MySQL does it: the user name and the most specific host pattern.

The layouts follow the vendors' documentation; none has been run against a live audit plugin in this repository.

## Troubleshooting

| Symptom | Cause and action |
|---|---|
| `auth_failed` | Wrong password, or the account exists for another address. `CREATE USER ... @'<worker address>'`; the server's address for the worker is in its error log. |
| `tls`: "does not support TLS" | The server has no TLS. Enable it, or choose `tls_mode=disable` deliberately. `verify-full` never falls back. |
| `tls`: "not valid for the configured host name" | The name in `hosts` is not in the server certificate. Use the certificate's name, or `verify-ca`. |
| `tls`: "not signed by a trusted authority" | Set `tls_ca` to the server's CA certificate. |
| `egress_refused` | The host is not in `hosts`, or the setting changed without the egress policy being rebuilt. |
| Check: `permissions: SELECT on mysql.db, ...` | The grants under "Permissions" are missing. |
| Databases are not reported as denied | The account lacks `SHOW DATABASES`. |
| Tables listed `denied` | The account holds a privilege on the table but not `SELECT` (for example `INSERT` or `SHOW VIEW` only). |
| A scan is `partial` with dangling access | A grant or role names an account or object that is not in the inventory: a dropped account or table with a leftover grant. Revoke it or ignore the database with an exclude pattern. |
| Samples have fewer rows than requested | A key with large gaps found too few distinct blocks, or the estimate was far off; run `ANALYZE TABLE`. The note gives the counts. |
| `timeout` | Raise the source budget's statement timeout, or lower `MaxRows`. |
| `too_many_connections` | Lower the source's concurrency or raise `MAX_USER_CONNECTIONS` of the account. |
| `read_only_unavailable` | A proxy or server refused `SET SESSION TRANSACTION READ ONLY`. Connect directly. |
