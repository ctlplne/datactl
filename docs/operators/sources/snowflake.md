# Snowflake

Connector kind: `snowflake`. It reads the databases, schemas, tables, views, stages, shares and streams of one Snowflake account, their columns, tags and policies, and who can read them. It samples rows. A scan sends only `SELECT`, `SHOW` and `LIST`. A reviewed change sends `REVOKE` or `GRANT` with a second user.

It speaks the Snowflake SQL API (`/api/v2/statements`) over the egress policy of the source. It uses no Snowflake driver.

## What has been tested

| What | Against | Result |
|---|---|---|
| Discovery, paging and resume, result partitions, statements that answer later and are cancelled, throttling, expired tokens, denied views and tables, sampling, masked columns, row access policies, changes since a position, activity, `Check`, both ways to sign in, revoking and granting again, a full scan in the product with findings and grants | A stand-in written here from the Snowflake reference pages (`internal/connector/snowflake/fake_test.go`) | passes |
| Who can read a table | 150 random accounts, compared with a second evaluator written from the access control pages | passes |

**Nothing has run against a real Snowflake account.** The stand-in does what the reference pages say. It cannot show where the service does something else. The list of open points is in [Limits](#limits).

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `account` | required | `orgname-account_name`, or an account locator with its region, such as `xy12345.eu-central-1`. |
| `host` | from `account` | Only when the host differs, for example `….privatelink.snowflakecomputing.com`. It must be below `snowflakecomputing.com` or `snowflakecomputing.cn`. |
| `user`, `role`, `warehouse` | required | The names exactly as `SHOW` prints them. Names without quotes are stored in capitals. |
| `auth_mode` | required | `key_pair` or `oauth_refresh_token`. There is no password mode. |
| `private_key` | secret | `key_pair`: the unencrypted RSA private key in PEM form. |
| `oauth_client_id`, `oauth_client_secret`, `oauth_refresh_token` | | `oauth_refresh_token`: a custom OAuth integration. The refresh token ends after `OAUTH_REFRESH_TOKEN_VALIDITY`; somebody has to renew it then. Key pairs avoid that. |
| `databases` | all | Comma separated database names, exactly as stored. |
| `statement_timeout_seconds` | `120` | Each statement is cancelled after this time. At most 3600. The load budget of the source can lower it. |
| `stage_files` | `false` | Also list the files of named stages with `LIST`. |
| `future_grants` | `true` | Show who will read new tables, with `SHOW FUTURE GRANTS` for every database and schema. |
| `streams` | `true` | List streams with `SHOW STREAMS IN ACCOUNT`. |
| `change_user`, `change_role`, `change_private_key` | | The user for reviewed changes. It must differ from `user` and `role`. It signs in with a key pair. |

## Network

The only destination is the account host on port 443, for statements and for the OAuth token request. Redirects are not followed. A link in an answer of the service is not followed either.

## Least-privilege setup

Make a key pair for the user:

```sh
openssl genrsa 2048 | openssl pkcs8 -topk8 -inform PEM -out rsa_key.p8 -nocrypt
openssl rsa -in rsa_key.p8 -pubout -out rsa_key.pub
```

Run this as `ACCOUNTADMIN`. Replace the names in angle brackets.

```sql
CREATE WAREHOUSE DATACTL_WH WAREHOUSE_SIZE = XSMALL AUTO_SUSPEND = 60 AUTO_RESUME = TRUE INITIALLY_SUSPENDED = TRUE
  STATEMENT_TIMEOUT_IN_SECONDS = 600;
-- A limit for the month, in credits. Choose the number.
CREATE RESOURCE MONITOR DATACTL_MONITOR WITH CREDIT_QUOTA = <credits> TRIGGERS ON 100 PERCENT DO SUSPEND;
ALTER WAREHOUSE DATACTL_WH SET RESOURCE_MONITOR = DATACTL_MONITOR;

CREATE ROLE DATACTL_SCAN;
GRANT USAGE ON WAREHOUSE DATACTL_WH TO ROLE DATACTL_SCAN;
GRANT DATABASE ROLE SNOWFLAKE.OBJECT_VIEWER TO ROLE DATACTL_SCAN;
GRANT DATABASE ROLE SNOWFLAKE.SECURITY_VIEWER TO ROLE DATACTL_SCAN;
GRANT DATABASE ROLE SNOWFLAKE.GOVERNANCE_VIEWER TO ROLE DATACTL_SCAN;

CREATE USER DATACTL_SCAN TYPE = SERVICE RSA_PUBLIC_KEY = '<public key without the header and footer lines>'
  DEFAULT_ROLE = DATACTL_SCAN DEFAULT_WAREHOUSE = DATACTL_WH DEFAULT_SECONDARY_ROLES = ();
GRANT ROLE DATACTL_SCAN TO USER DATACTL_SCAN;

-- Only for sampling, for each database whose rows datactl should read:
GRANT USAGE ON DATABASE <db> TO ROLE DATACTL_SCAN;
GRANT USAGE ON ALL SCHEMAS IN DATABASE <db> TO ROLE DATACTL_SCAN;
GRANT USAGE ON FUTURE SCHEMAS IN DATABASE <db> TO ROLE DATACTL_SCAN;
GRANT SELECT ON ALL TABLES IN DATABASE <db> TO ROLE DATACTL_SCAN;
GRANT SELECT ON FUTURE TABLES IN DATABASE <db> TO ROLE DATACTL_SCAN;
GRANT SELECT ON ALL VIEWS IN DATABASE <db> TO ROLE DATACTL_SCAN;
GRANT SELECT ON FUTURE VIEWS IN DATABASE <db> TO ROLE DATACTL_SCAN;
```

A schema with its own future grants ignores the future grants of its database. Give the future grants there too.

Restrict where the user may sign in from:

```sql
CREATE NETWORK RULE <database>.<schema>.DATACTL_RULE MODE = INGRESS TYPE = IPV4 VALUE_LIST = ('<address of datactl>/32');
CREATE NETWORK POLICY DATACTL_POLICY ALLOWED_NETWORK_RULE_LIST = ('<database>.<schema>.DATACTL_RULE');
ALTER USER DATACTL_SCAN SET NETWORK_POLICY = DATACTL_POLICY;
```

### What each operation needs

| Operation | Right | What is read |
|---|---|---|
| discover | `SNOWFLAKE.OBJECT_VIEWER`, warehouse | `DATABASES`, `SCHEMATA`, `TABLES`, `COLUMNS`, `STAGES`. Streams: a privilege on each stream. Stage files: `USAGE` (external) or `READ` (internal) on the stage. |
| permissions | `SNOWFLAKE.SECURITY_VIEWER`, `SNOWFLAKE.GOVERNANCE_VIEWER` | `USERS`, `ROLES`, `GRANTS_TO_USERS`, `GRANTS_TO_ROLES`, `GRANTS_TO_SHARES`, `SHARES`, `POLICY_REFERENCES`, `TAG_REFERENCES` |
| sample | `USAGE` on database and schema, `SELECT` on the table | The sampled rows |
| activity | `SNOWFLAKE.GOVERNANCE_VIEWER`, Enterprise Edition | `ACCESS_HISTORY` |

No operation needs `MANAGE GRANTS` for scanning. `Check` reads one row of each view and of one table, names each missing right with its operation, and lists what the role, the roles below it and the user hold beyond this.

## What is read

- Metadata comes from the views of `SNOWFLAKE.ACCOUNT_USAGE`. No table is scanned for metadata. These views are late: tables and columns up to 90 minutes, schemas and stages 2 hours, databases 3 hours, grants, users and policies 2 hours, shares 3 hours.
- A database created from a share, and an application, is reported as unsupported. Its objects are not listed. It never looks empty.
- A scan of changes lists what `LAST_ALTERED` and `DELETED` show as changed, and reads the grants of the account for those objects. A change of a tag, policy, role or grant alone is read by the next complete scan.
- Identifiers of objects are the numbers of the catalogue, so a renamed table stays the same object.
- A sample is one statement: `SAMPLE ROW (n ROWS)` for a table, `SAMPLE SYSTEM (p)` with a `LIMIT` for a table with more than 100,000 rows, `LIMIT n` for a view. Text values are cut at 65,536 characters.
- A column under a masking policy, direct or through a tag, is not selected. The table is then shown as "masked at the source, not looked at", never as clean. A table with a row access policy, a view, and any table while the policies cannot be read, are never reported as completely read.
- JSON in `VARIANT`, `OBJECT` and `ARRAY` columns is opened into paths. `BINARY` columns are not read.
- The content of files in stages is not read, because the SQL API does not download them.

## Who can read what

A user holds at sign-in `PUBLIC` and the default role with every role below it, or every granted role when `DEFAULT_SECONDARY_ROLES` is `ALL`. Another granted role counts as possible: it needs `USE ROLE`. A privilege granted to a user directly works only with all secondary roles active. Reading a table needs `SELECT` or ownership, and `USAGE` or ownership on its database and schema. A role with `MANAGE GRANTS` is shown with the right to administer and share every database, not to read it. An outbound share is shown as a reader outside the organisation whose members are unknown.

A future grant is shown on its database or schema as `SELECT on future table objects`, with the role that will read what is created there later. It gives no right to a table that exists; once a table is created, the grant appears as an ordinary grant. `SHOW` shows only what the scanning role may see: without `MANAGE GRANTS`, which datactl does not ask for, an empty answer does not prove that there are no future grants, and datactl does not say so. A refused command leaves the collection incomplete.

Not evaluated: secure views, procedures that run with their owner's rights, the logic of row access and masking policies, and session and network policies.

## Activity

`ACCESS_HISTORY` gives who read which table or stage, one event for each query and object. Add the [activity feed](../activity.md) `snowflake_access_history`. It needs Enterprise Edition and is up to 3 hours late. One reading covers at most 7 days and 100,000 rows; further history is read next. Query text, client addresses and writes are not read. The cost is one query on the warehouse for each reading.

## Reviewed changes

Set up a second user. `MANAGE GRANTS` is the only privilege that revokes what other roles granted. It also allows granting anything, so keep this key apart.

```sql
CREATE ROLE DATACTL_CHANGE;
GRANT MANAGE GRANTS ON ACCOUNT TO ROLE DATACTL_CHANGE;
CREATE USER DATACTL_CHANGE TYPE = SERVICE RSA_PUBLIC_KEY = '<public key>' DEFAULT_ROLE = DATACTL_CHANGE DEFAULT_SECONDARY_ROLES = ();
GRANT ROLE DATACTL_CHANGE TO USER DATACTL_CHANGE;
```

| Change | Statement | Way back |
|---|---|---|
| One privilege from a role or database role, on a database, schema, table, view or stage | `REVOKE <privilege> ON <kind> <name> FROM ROLE <role>` | `GRANT` with the same grant option |
| One role from a user or role; one database role from a role or database role | `REVOKE ROLE …`, `REVOKE DATABASE ROLE …` | `GRANT` |

- datactl reads the live grant with `SHOW` before it acts. A grant that changed since the review is left alone (`connector.ErrConflict`). Snowflake has no conditional `REVOKE`, so a change in the moment between the two requests is not noticed.
- `CASCADE` is never used. A privilege that the role passed on is refused by Snowflake (`connector.ErrImpossible`).
- Ownership, grants that Snowflake itself made, shares and `MANAGE GRANTS` cannot be revoked here.
- The plan says when a future grant in the schema or database will give the privilege again to new objects.
- A grant that is made again shows the role for changes as its grantor.
- Grants are named by name. An object that was dropped and created again under the same name has new grants, which the version check notices.
- The effect is looked at about two and a quarter hours later, because `ACCOUNT_USAGE` is late. Until then the change stays `applied`.
- A lost answer is `connector.ErrUncertain`. datactl looks before it sends anything again.

## Load and cost

Every statement runs on the configured warehouse with the query tag `datactl:<source id>`, so `QUERY_HISTORY` shows the cost. A warehouse bills at least a minute when it resumes. A scan runs about ten metadata queries, two for every 500 tables of a database, one for each sampled table and one for its column list. An XSMALL warehouse with a resource monitor bounds the cost. The load budget of the source bounds requests at the same time (default 4) and per second (default 10).

## Errors

| Error | Meaning |
|---|---|
| `ErrCredential` | The key, token or user was rejected. |
| `connector.ErrDenied` | A right is missing. Snowflake answers "does not exist or not authorized" for both, so a dropped table looks the same. |
| `connector.ErrNotFound` | The table is not one of this account, or has no columns in the catalogue. |
| `ErrThrottled` | The service kept refusing for load. |
| `ErrTimeout` | A statement ran longer than its timeout. |
| `ErrTooLarge`, `connector.ErrIncomplete` | A result was larger than the connector accepts, or a part of the permissions could not be read. Nothing is concluded from what is missing. |

No error repeats the message of the service, which can quote names and values.

## Limits

- Not listed: functions, procedures, pipes, tasks, sequences, listings that datactl did not see through a share, inbound shares other than the database they became, dropped objects that time travel still holds (tables say how long), and which tables are clones of others.
- Listings are known only as the listing name of a share.
- Behaviour that only a real account can show, because the reference pages do not say it: the error codes for denied and missing objects; how `SHOW` commands quote names; that `GRANTS_TO_ROLES` names the database of a database role as described above; the values of `POLICY_KIND` and how tag-based masking appears in `POLICY_REFERENCES`; that `TABLE_ID` stays the same after a rename and matches `objectId` in `ACCESS_HISTORY`; and whether `LIST` needs a warehouse.

## Removing access

The source page in datactl gives the exact statements. In short: drop the user and role for changes first, then the user and role that scan, the OAuth integration, the warehouse, its resource monitor and the network policy and rule.
