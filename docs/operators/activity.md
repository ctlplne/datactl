# Activity

datactl knows which data is sensitive and who can reach it. Activity says who did read, change, delete or share it, and tells you when that is unusual.

## Feeds

A feed is one place where the activity of one source is read. A source can have several.

| Kind (`kind`) | Source | Where the records come from |
|---|---|---|
| `postgres_csvlog`, `postgres_jsonlog` | PostgreSQL | Server log with [pgaudit](sources/postgresql.md#activity), from a folder |
| `postgres_statements` | PostgreSQL | Statement counters of `pg_stat_statements` |
| `mysql_json` | MySQL, MariaDB | [Audit log in JSON](sources/mysql.md#activity) (MySQL Enterprise Audit, Percona), from a folder |
| `mariadb_audit` | MariaDB | [`server_audit` log](sources/mysql.md#activity), from a folder |
| `snowflake_access_history` | Snowflake | [`ACCESS_HISTORY`](sources/snowflake.md#activity) |
| `bigquery_jobs` | BigQuery | [The job history](sources/bigquery.md#activity) of one region |
| `redshift_queries` | Redshift | [`SYS_QUERY_DETAIL`](sources/redshift.md#activity) |
| `databricks_audit` | Databricks Unity Catalog | [system tables](sources/databricks.md#activity) |
| `s3_access_log`, `cloudtrail` | S3 | [Files that the store writes to a bucket](sources/s3.md#activity) |
| `import_datactl`, `import_ocsf` | any | Files that you drop into a folder |
| `push_datactl`, `push_ocsf` | any | Events that an integration sends over HTTP |

Add one with `POST /api/v1/sources/{id}/activity-feeds`. datactl reads it every five minutes and when you ask (`POST /api/v1/activity-feeds/{id}/collect`). What a gateway decided is already in the timeline and needs no feed.

Folders follow the same rules as [other files of the server](secrets.md#files-folders-and-the-identity-of-the-server): the operator of the server decides which folders are lent, a link that leads out of the folder is refused, and datactl never reads its own files. A folder holds the logs of one server. Give each feed a folder of its own.

### Histories that a provider keeps

`snowflake_access_history`, `bigquery_jobs`, `redshift_queries` and `databricks_audit` ask the provider for the events of its own history. A first reading goes back 7 days. Later readings go on from where the last one ended, forward in spans of at most 7 days, and ask again for the last few hours, because a row can appear late. An event has the provider's identity (the query or job and the object), so one that is read twice is stored once. No query text is asked for. The feed is known through the end of what was read, which is behind the clock by the delay of the provider, up to 3 hours for Snowflake: that stretch shows as uncovered.

## Known through: "nothing happened" and "we cannot see"

Every feed shows a state and two times. `known_from` is the oldest record read, `known_through` the newest. Nothing is known after `known_through`.

| State | Meaning |
|---|---|
| `never` | Nothing has arrived yet |
| `ok` | The feed can be read and records are recent |
| `quiet` | It can be read and nothing newer than `quiet_after_hours` has arrived (24 hours for logs, 48 for bucket logs). A silent logger looks exactly like this |
| `blind` | It cannot be read: permission lost, folder gone, source unreachable, or the folder is not lent |

`quiet` and `blind` open a case "Activity in X cannot be seen" with the severity of the data behind it. It closes by itself when records arrive again. A source that is read normally writes something within a day; if yours does not, raise `quiet_after_hours`.

Stretches without evidence are recorded and listed (`GET /api/v1/activity-feeds/{id}/gaps`):

| Reason | What happened |
|---|---|
| `rotated_away` | A log file disappeared before all of it was read |
| `truncated` | A log file became shorter than what was read of it |
| `unreadable` | Lines or files that cannot be parsed, too large, too deeply nested or in the wrong encoding. They are skipped; the rest is read |
| `time_zone` | The log uses a zone name that names no single offset. Set `log_timezone = 'UTC'` |
| `clock_skew` | Records are dated ahead of the clock of datactl (information, nothing is lost) |
| `too_many_files` | A bucket or folder holds more files than one run lists. Use a lifecycle rule |

A rotation by rename is followed, not reported: files are recognised by how they begin. What datactl cannot know: records written to a file after the last read, if the file is deleted before the next one. Keep rotated files for at least a day.

Records older than the retention are counted as `expired` and not stored. Records that arrive late are stored at the time they happened and counted as `late`.

## The timeline

`GET /api/v1/activity` with one of `object_id` (who used this), `principal_id` (what did this account do), `identity_id` (what did this person, service or agent do, in every source and at gateways) or `source_id`, and `from`, `to`, `action`, `outcome`, `actor` (an actor the inventory does not know). Newest first by time at the source, with the time received and the reference of the provider. Follow `next` with `after`. A window is at most 400 days.

Every answer carries `coverage`: per source the feeds, how far they are known, what they cannot see (`limits`) and the parts of the window without evidence (`uncovered`). **An empty list means that nothing happened only where nothing is uncovered, and only within the limits of the feeds.**

`GET /api/v1/activity/gateway` lists what was released through the gateways, with destination and size.

Looking at the timeline is itself recorded in the audit log. The permission is `activity.read`: administrators, analysts, responders, auditors, privacy officers and data owners (for their sources) have it.

An actor or object that the inventory does not have stays visible as the source named it, marked unresolved. datactl does not guess. One exception: a table name that only appears in the text of a logged statement and that is not in the inventory is not kept, because a wrong reading of a statement could otherwise store a value.

## What datactl reads and drops

Database logs hold the statements people ran, with the values in them. datactl reads a statement to find the tables and drops the text. No value of a statement is stored, logged or shown. You can keep values out of your logs altogether, see the [PostgreSQL page](sources/postgresql.md#activity). Treat the log folders as sensitive: they are.

## Import and push

The datactl schema is one JSON object per event:

```json
{"id":"evt-1","time":"2026-03-02T08:00:00Z",
 "actor":{"id":"provider-id","name":"kim","email":"kim@example.test"},
 "action":"read","outcome":"success",
 "object":{"id":"provider-id","namespace":"crm","path":"contacts"},
 "rows":7,"bytes":0,"transferred":false,
 "source_address":"10.0.0.1","client":"export-tool","reference":"request 5"}
```

`id`, `time`, an actor, `action` (`read`, `write`, `delete`, `share`, `admin`, `list`) and `outcome` (`success`, `denied`, `unknown`) are required. Unknown fields are refused. The `id` is what deduplicates within a feed: send it again and nothing is stored again.

OCSF 1.x events of the classes API Activity (6003), Datastore Activity (6005) and File System Activity (1001) are read: `metadata.uid`, `time`, `activity_name` (or `activity_id`), `status_id`, `actor.user`, `resources[0]`, `table`, `database`, `file`, `src_endpoint.ip`, `traffic`. This mapping follows the published schema and has not been tried against a vendor's export.

A folder feed reads files of such events, one object per line or one array per file.

A push feed is for systems that can call. Create an integration (`services`), then a feed with `kind: push_datactl` or `push_ocsf` and `sender_id`. The answer holds the signing secret once. Send

```
POST /api/v1/activity/ingest/{feed}
Authorization: Bearer <token of the integration>
X-Datactl-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of "t.body" with the secret>

{"through":"2026-03-02T09:00:00Z","events":[ ... ]}
```

`through` says that everything up to that time has been sent, so that silence can be told from a broken sender. At most 4 MiB and 5000 events. A signature older than five minutes is refused. The answer counts stored, duplicate and rejected events (by position, without quoting them). Lost secret: delete the feed and make a new one.

## Unusual use

Rules open [cases](cases.md). Turn one off or set its severity with `PUT /api/v1/case-rules/{rule}`; that is recorded. Similar alerts of the same account join one case. A case about use that happened is closed by a person.

| Rule | Opens when |
|---|---|
| `activity.bulk_read` | Sensitive rows or bytes of one account on one day reach a fixed limit (100 000 rows, 1 GiB), or ten times its usual day and at least 1 000 rows / 100 MiB |
| `activity.first_access` | An account with enough history uses a sensitive object it never used |
| `activity.new_network` | It uses sensitive data from a new network (/24 or /48) |
| `activity.dormant_access` | It uses a sensitive object after 90 days without |
| `activity.outside_window` | A service account uses sensitive data outside every window set for it (no window, no rule) |
| `activity.denied` | 20 refused attempts in an hour |
| `activity.mass_sharing` | 20 changes of sharing or permissions in an hour |
| `activity.mass_delete` | 100 objects, or 100 000 rows, deleted or overwritten in an hour |
| `activity.exception_ended` | Access used after its approval or exception ended |
| `coverage.activity` | A feed is quiet, blind, unread, or lost records |

"Enough history" is 7 days with activity within the last 30. Without it, rules that compare say nothing; `GET /api/v1/principals/{id}/activity-baseline` shows which accounts have it. Events older than 14 days build history and raise nothing, so importing last year does not flood you.

Every alert states the numbers, what is normal for the account, what would make it quiet and what is unknown, and keeps apart three things: what the account **could** reach (from permissions), what it was **seen** using, and what is **known to have left** (an export or a download that the source recorded). Seen is not proof of leaving, and permission is not proof of use.

Thresholds and retention: `GET`/`PUT /api/v1/activity/settings` (permission `activity.manage`). Maintenance windows: `/api/v1/sources/{id}/activity-windows`. Every change is recorded with old and new values.

## How long it is kept

Activity 400 days by default, at least 90. Gateway decisions 400 days, at least 365. Per organisation. The tables are split by month; datactl makes and removes the monthly partitions itself. Baselines are kept for the days they describe.

## Limits

- A log is only as complete as its settings: a statement class pgaudit does not log, a data event a trail does not select, a filtered audit log are invisible and cannot be detected from the log.
- Server access logs of S3 are delivered late and on a best effort basis.
- The counters of `pg_stat_statements` say how often a role ran statements in a database, not when, not on what. They are not evidence about an object and never cover a window.
- Without `pgaudit.log_rows`, rows are unknown and bulk reads of PostgreSQL are not measured.
- Two feeds that read copies of the same log with different kinds would count events twice.
- A feed reads the files of one host. A cluster needs the logs of every member.
