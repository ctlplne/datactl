# Data flows

What each part of datactl reads, where it works on it, what it stores, what it sends and to whom. This page describes the source tree. A test (`internal/archtest`) fails when a package that can open a connection or start a program is missing from [the list at the end](#code-that-can-open-a-connection-or-start-a-program).

datactl has no telemetry, licence check, update check or model call of its own. It connects only to what an operator configured: the database, sources, gateway destinations, notification channels, and the control plane for a gateway. The one download it can make is the PostgreSQL archive, and only with `--download-postgres`.

*Source values* below means the content of files, rows, documents and keys. *Facts* means names, counts, classes, grants and other descriptions of that content.

## Summary

| Part | Sends to | On by default | How to turn it off |
|---|---|---|---|
| Server (console, API, jobs) | Its PostgreSQL | yes | It is the product |
| Scans and provider changes in the server | The sources you add, except those of sites that workers read | runs jobs; no source exists until you add one | `worker.enabled: false`, or pause or retire a source |
| Worker | The server; the sources of its site | no worker runs until you start one | Stop the process; suspend its identity |
| Gateway | Registered destinations; the control plane | built-in gateway listens on 127.0.0.1:8480 and refuses everything until a policy is deployed | `gateway.listen: ""` in the server configuration; do not run `datactl gateway` |
| Single sign-on | The identity provider that you configured | no provider exists | Disable or delete the provider |
| AI discovery | The MCP servers and model services that you named | no place is named | Disable or delete the discovery source |
| Notifications | The mail, webhook, chat and paging hosts of your channels | no channel exists | Disable or delete the channel |
| Event export | The SIEM or collector of each export stream; for Microsoft Sentinel also the sign-in service that gives its token | no stream exists | Pause or delete the stream |
| Metrics | Nothing is sent. A scraper reads from a listener of its own | no | Leave `metrics.listen` empty |
| Backups | A directory or an S3 bucket that you name | no | Do not pass `--backup-to`, do not enable the backup timer or job |
| Audit checkpoint copies | A directory you name | no (checkpoints are signed every 15 minutes and kept in the database) | Leave `checkpoints.dir` empty |
| PostgreSQL download | repo1.maven.org | no | Do not pass `--download-postgres` |

## Server

| | |
|---|---|
| Reads | Requests from browsers, API tokens and gateways. Its configuration file, `DATACTL_*` variables and the root key file. |
| Works on it | On the server host. |
| Stores | In PostgreSQL: accounts, roles and sessions; source settings; credentials sealed with a key per tenant; inventory, findings and grants; policies and approvals; decision records; cases; notification messages; the audit trail. In the data directory: the root key, the private database of `datactl start`, the setup code until it is used. |
| Sends | Answers to the caller. SQL to its database (`database.url`, and `database.owner_url` for migrations and host recovery). |
| Retention | Evidence bundles: deleted after 7 days (`evidence.retention`, at most 365 days). Idempotency answers expire. Stopped or lost gateway copies are forgotten after 30 or 90 days. Old policy bundles and backup run records are trimmed. Decision records of gateways are deleted after 400 days unless you set another time, at least 365. The code deletes no audit record and no finding by age. |
| Default | Listens on 127.0.0.1:8470. It refuses a non-loopback address without TLS or an HTTPS `public_url` (`internal/server/config.go`). |
| Turn off | Stop the process. |

The console is served from the binary. The server sets a content security policy (`internal/api/api.go`); the browser loads nothing from other hosts.

Downloads (evidence bundles, the complete export) go to the signed-in caller and nowhere else. A complete export holds everything of one tenant except secrets; see [the export format](../reference/export-format.md).

## Event export

| | |
|---|---|
| Reads | The events that wait in the database (`internal/export`), and names of objects, sources and people when the stream includes them. |
| Works on it | In memory on the server host. |
| Stores | Per stream: address, settings, the token sealed or as a reference, the position and counts. |
| Sends | Batches of events: identifiers, codes and counts; names only when an administrator turned them on. Over HTTPS (generic, Splunk HEC, Sentinel Logs Ingestion) or syslog over TLS, to the configured host only. |
| Retention | Events wait at most 30 days and 500,000 per organisation; delivered ones stay 7 days for a replay. |
| Default | No stream exists, and then no event is stored. |
| Turn off | Pause or delete the stream. |

## Scans and provider changes

| | |
|---|---|
| Reads | From each source: metadata, access rules and, within its scope and sample budget, content. |
| Works on it | In memory on the server host. Untrusted files are parsed in a child process without network access (`internal/parse/sandbox`); JSON held in a database value is read in the server process itself. |
| Stores | Facts: object names and paths, column and field names, sizes and times, classes, counts, confidence, fingerprints, principals and grants. Not source values. |
| Sends | Requests to the source. A reviewed change sends its approved statements to the source with a separate account (PostgreSQL only). |
| Retention | Inventory and findings stay. Retiring a source deletes its stored credentials. |
| Default | Nothing is scanned until a source is added, checked and activated. |
| Turn off | Pause or retire the source; set its schedule to manual; `worker.enabled: false` stops all jobs. |

### Worker

| | |
|---|---|
| Reads | The sources of its site: metadata, access rules and content within scope and budget. Files that hold its token and the credentials that sources name, from the places that its operator set aside. |
| Works on it | In memory on the worker's host, with the same parser child as the server; JSON held in a database value is read in the worker process. |
| Stores | Nothing on disk. |
| Sends | To the server, over HTTPS with its token: that it is there (host name, version, kinds of sources that it knows), and the results of the steps that it was given: facts, never source values. To the sources: the requests of their connectors. A reviewed change only with `--allow-changes`. |
| Receives | Steps with the settings of the source and the credentials that the step needs, and the rules that the organisation classifies with (lists of exact values as keyed digests). |
| Names | A worker with the key of its site sends seals instead of names ([operator page](../operators/workers.md#names-that-stay-at-the-site)). `--sent` keeps a copy of every message at the site. |
| Default | No worker runs. A site is read by the server until an administrator says otherwise. |
| Turn off | Stop the process. To refuse it, suspend or revoke its service identity. |

Between the two, steps and results pass through two tables of the server's database for seconds. They hold facts and no credentials.

Hosts that a source kind contacts (`Endpoints` in each `internal/connector/*` package; each connection goes through `internal/netx`):

| Kind | Hosts |
|---|---|
| `postgres`, `mysql`, `mariadb`, `redis`, `valkey` | The configured server or servers |
| `kafka` | The configured brokers and, when one is set, the schema registry |
| `dynamodb` | The AWS hosts of DynamoDB, its streams and the token service in the configured regions, and IAM |
| `opensearch` | The configured hosts of an OpenSearch or Elasticsearch cluster. The cluster is not asked for its nodes |
| `mongodb` | The configured hosts. With a DNS seed list, the SRV and TXT records are looked up with the host's resolver, and only targets in the same parent domain are allowed |
| `ldap`, `active_directory` | The configured servers. A referral is followed only to a configured target |
| `files` | None |
| `s3` | The configured endpoint. On AWS: S3 and S3 Control hosts of the chosen regions, `sts.<region>.amazonaws.com`, `iam.amazonaws.com` when `excess_check` is `simulate`, and 169.254.169.254 when the instance role is chosen. MinIO: its admin API when an admin key is set |
| `aws_account` | The AWS hosts of the listed services in the chosen regions, or in all regions of the commercial partition when none is named, `iam.amazonaws.com`, `organizations.us-east-1.amazonaws.com` for an organisation, and 169.254.169.254 when the instance role is chosen. Only metadata is read. See [the source page](../operators/sources/aws.md) |
| `azure_subscription` | `management.azure.com`, and `login.microsoftonline.com` or 169.254.169.254 for a managed identity. Only `GET` requests of the Resource Manager. See [the source page](../operators/sources/azure.md) |
| `azureblob` | The account's blob and dfs hosts, `login.microsoftonline.com` and `management.azure.com` for token credentials, 169.254.169.254 for managed identity. See [the source page](../operators/sources/azureblob.md) |
| `microsoft365` | The hosts of the chosen cloud: `login.microsoftonline.com` and `graph.microsoft.com` for the public one, for downloads the tenant's own `<name>.sharepoint.com` and `<name>-my.sharepoint.com`, and with `site_groups` SharePoint's REST interface on the first of those. See [the source page](../operators/sources/microsoft365.md) |
| `gcp_project` | The API hosts of the listed services below `googleapis.com`, the token hosts of the credential mode, or the metadata server. Only reads. See [the source page](../operators/sources/gcp.md) |
| `slack` | `slack.com` for the Web API, `files.slack.com` for file downloads, and `api.slack.com` when the audit log is read. See [the source page](../operators/sources/slack.md) |
| `confluence`, `jira` | `api.atlassian.com`; `auth.atlassian.com` for OAuth client credentials; `api.media.atlassian.com` for Confluence attachments; the site itself (`NAME.atlassian.net`) without any credential when `site_url` is set. See [the source page](../operators/sources/atlassian.md) |
| `github` | The API of the configured GitHub (`api.github.com`, `api.NAME.ghe.com` or the server itself), and for release assets of github.com and ghe.com `release-assets.githubusercontent.com` and `objects.githubusercontent.com`. See [the source page](../operators/sources/github.md) |
| `gitlab` | The configured GitLab only. See [the source page](../operators/sources/gitlab.md) |
| `okta` | The organisation's own address, for tokens and the management API. See [the source page](../operators/sources/okta.md) |
| `gcs` | `storage.googleapis.com` and, depending on the credential mode, Google's token, IAM and Resource Manager hosts or the metadata server. See [the source page](../operators/sources/gcs.md) |
| `googleworkspace` | `oauth2.googleapis.com`, `www.googleapis.com`, `admin.googleapis.com`, `gmail.googleapis.com` when mail is read, `drivelabels.googleapis.com` with labels, the STS and IAM Credentials hosts with federation. See [the source page](../operators/sources/googleworkspace.md) |
| `bigquery` | `bigquery.googleapis.com`, `cloudresourcemanager.googleapis.com`, `iam.googleapis.com`, `analyticshub.googleapis.com` when listings are read, and Google's token hosts or the metadata server. See [the source page](../operators/sources/bigquery.md) |
| `databricks` | The host of the configured workspace only. See [the source page](../operators/sources/databricks.md) |
| `redshift` | With the Data API: `redshift-data.<region>.amazonaws.com`, STS with `assume_role`, 169.254.169.254 with `instance_role`. With the PostgreSQL protocol: the configured host. See [the source page](../operators/sources/redshift.md) |
| `snowflake` | The account host below `snowflakecomputing.com` or `snowflakecomputing.cn`: statements and, with OAuth, the token request. See [the source page](../operators/sources/snowflake.md) |

## Privacy requests (run inside the server)

| | |
|---|---|
| Reads | For a request that somebody searches: rows and files of every active source that can hold the identifiers, with the reading account, and again when a record is shown, reviewed, packaged or checked after a deletion or a scan. Also what a stranger types into the public form, when you switched it on. |
| Works on it | In memory on the server host; files are parsed by the parser child. |
| Stores | What requesters said, notes, reasons and proofs, sealed; keyed hashes of identifiers and records; where records are; decisions. Not source values, except in a package that waits for its download, sealed with a key that only its link and code give. |
| Sends | Requests to the sources. A package to whoever has its link and code. It sends no mail. |
| Retention | Sealed values go `keep_days` after a request ends (30 unless set). Hashes go when the watch for returning data ends (`watch_days`, 180). Packages go after one download or `download_hours` (72). |
| Default | No request exists, and the public form is off. |
| Turn off | `intake_enabled: false` closes the form. Nothing is read without a request. |

## Parser child

| | |
|---|---|
| Reads | One file at a time, handed to it by the parent. |
| Stores | Nothing. |
| Sends | Text back to the parent. It has no network: at start it tries to send to the documentation address 192.0.2.1 to prove that it cannot (`internal/parse/sandbox/child.go`). |
| Turn off | It is not optional in the server and the gateway. |

`datactl scan` parses files and prints classes, counts and places. It opens no connection.

## Gateway

| | |
|---|---|
| Reads | Model requests and answers, MCP calls and results, file uploads and decision requests from agents and applications. |
| Works on it | In memory on the gateway host, with the signed policy bundle. It does not call the control plane to decide. |
| Stores | In its state directory: the signed bundle and the decision records not yet confirmed (at most 256 MiB). A record holds facts and digests, not content. |
| Sends | What the policy releases, to the registered destination of the route (model, MCP server or file receiver); released mail to the next hop of a mail route, notices about refused recipients to senders in your own domains, and signed callbacks of finished inspections to a registered destination. To a web proxy it only answers. To the control plane: record batches, a heartbeat every 15 seconds, and requests for bundles and trust keys (`internal/gateway/sync.go`). |
| Retention | Server confirmation removes records from the upload queue. Compaction reclaims their bytes as the queue drains. Once empty, the gateway compacts at 256 KiB or half the configured limit, whichever is smaller, on the first upload check after two idle seconds, or at clean shutdown. It keeps the last sequence and digest to continue the chain. |
| Default | Refuses every request until a policy is deployed. |
| Turn off | Stop the process. For the built-in gateway set `gateway.listen: ""`. |

Credentials that a route names are read from a directory that the host operator set aside and are sent only to that route's upstream.

## Observed activity

| | |
|---|---|
| Reads | Audit logs that you named for a source: files in folders that the operator of the host lent, objects in a log bucket of an S3 source, statement counters of a database, and signed messages that an integration sends in. |
| Works on it | In memory on the server host. |
| Stores | Who used which object, when, how (read, change, share, delete), how much, from which address, and whether it was denied. Not the text of a statement and no value in it. For detection: daily sums for each identity and which objects and networks it used. |
| Sends | Nothing. Reading a log bucket is a request to that source. |
| Retention | 400 days of events unless you set another time, at least 90; see [Activity](../operators/activity.md). |
| Default | No feed exists. |
| Turn off | Disable or delete the feed. |

This data is about what people do. Reading it needs the permission `activity.read`, and every reading is written to the audit trail.

## AI discovery

| | |
|---|---|
| Reads | The lists of tools, resources and prompts of an MCP server, the list of models of a model service, and files of a `files` source that show AI in use. It never calls a tool, reads a resource or renders a prompt. |
| Works on it | In memory on the server host. |
| Stores | Names, versions, digests, links and definitions of tools, from which secrets were removed. Definitions come from the other side and are treated as untrusted text. |
| Sends | List requests to the address that you named, with the credential that you named for it, and nowhere else. Redirects are not followed. |
| Default | Nothing is looked at until you name it. What gateways report is counted without any connection. |
| Turn off | Disable or delete the discovery source. |

## Single sign-on and provisioning

| | |
|---|---|
| Reads | What a browser brings back from the identity provider, back-channel logout messages, and SCIM requests of a directory with its own credential. |
| Stores | The provider's settings with the client secret sealed; for each person the issuer, the subject and the groups of the last sign-in; people and groups that a directory provisioned; hashes of answers that were used, until they would have expired. Not tokens or assertions. |
| Sends | To the provider's own addresses and nowhere else: the discovery document, the key set and the exchange of a sign-in code (OpenID Connect), the metadata (SAML, when an address is given). The browser of the person who signs in is sent to the provider. SCIM only answers. |
| Default | No provider and no provisioning credential exists. |
| Turn off | Disable or delete the provider; revoke the provisioning credential. |

A provider of an organisation that does not run the host cannot lead to the host itself, a private network or a cloud's metadata address: the address is checked after the name was resolved, at the moment of connecting (`internal/netx`).

## Notifications

| | |
|---|---|
| Reads | The message that a case, change or check produced, and the channel's settings. |
| Stores | Messages, delivery states, sealed channel secrets and sealed personal addresses. |
| Sends | To one host and port per channel (`internal/notify`): SMTP, or HTTPS for webhooks, Slack, Teams and PagerDuty. A message holds an event name, subject, short text, severity, a link into the console and a reference. A webhook to a person also holds the person's address. |
| Retention | Messages and delivery states are not deleted by age. |
| Default | No channel exists. The inbox is internal and sends nothing. |
| Turn off | Disable or delete the channel. |

The host name of a channel is looked up with the host's resolver. A private, loopback or link-local address is refused unless the channel allows it.

## Backups

| | |
|---|---|
| Reads | The whole database, with a role that can read everything and change nothing, the root key and the configuration file. |
| Stores | One encrypted, signed file for each backup in the directory or bucket you name. |
| Sends | To a directory: nothing over the network except the database connection. To a bucket: the encrypted file, to the S3 endpoint you name (`--s3-endpoint`) or to the S3 host of the region at AWS. Credentials come from a file or the environment; with `--s3-credentials instance` they are fetched from 169.254.169.254, with `web-identity` from `sts.<region>.amazonaws.com`. |
| Retention | `--keep` removes backups of this installation older than 30 days and always keeps the newest three. |
| Default | Off. |
| Turn off | Remove `--backup-to`, the timer or the job. |

A restore drill starts a copy of datactl with no outbound connections (`internal/server/rehearse.go`).

## Other programs and commands

| What | Flow |
|---|---|
| `datactl start` | Starts `initdb` and `postgres` from the bundled or chosen directory; the database listens on a Unix socket only. With `--download-postgres` and no local archive it fetches a pinned archive from `repo1.maven.org` and checks its digest (`internal/evalpg/evalpg.go`). |
| `datactl healthcheck` | One HTTP request to the address given, by default this host. |
| `datactl-verify` | Reads an evidence bundle. No connection. |
| `install.sh --url` | The installer script, not the product, downloads release files with `curl` or `wget`. With `--from` it uses local files only. |

## Code that can open a connection or start a program

Packages that are linked into a product binary or could be. Test helpers and the lab are left out. "Library only" means that no product command reaches the code today.

| Package | What it does with it |
|---|---|
| `internal/netx` | The allow list that the others dial through |
| `internal/connector` | Gives each connector its egress policy |
| `internal/connector/awsaccount` | Control plane reads of AWS accounts and token requests |
| `internal/connector/azureblob` | Source reads and token requests |
| `internal/connector/azuresubscription` | Resource Manager reads of Azure subscriptions and token requests |
| `internal/connector/bigquery` | Source reads and reviewed removals |
| `internal/connector/cloudhttp` | HTTP client and token requests of the cloud connectors |
| `internal/connector/files` | Holds the egress type; opens no connection |
| `internal/connector/gcpproject` | Reads of Google Cloud projects and token requests |
| `internal/connector/gcs` | Source reads and token requests |
| `internal/connector/googleworkspace` | Source reads, token requests and reviewed permission changes |
| `internal/connector/ldap` | Directory reads |
| `internal/connector/microsoft365` | Source reads, downloads, token requests and reviewed changes |
| `internal/connector/slack` | Source reads, file downloads, the audit log and reviewed changes |
| `internal/connector/atlassian` | Source reads, attachment downloads, token requests and reviewed changes |
| `internal/connector/github` | Source reads, asset downloads, installation token requests and reviewed changes |
| `internal/connector/gitlab` | Source reads and reviewed changes |
| `internal/connector/okta` | Source reads, token requests and reviewed changes |
| `internal/connector/mongodb` | Source reads and DNS lookups |
| `internal/connector/mysql` | Source reads |
| `internal/connector/postgres` | Source reads and reviewed changes |
| `internal/connector/kafka` | Source reads and reviewed changes |
| `internal/connector/dynamodb` | Source reads and reviewed changes |
| `internal/connector/opensearch` | Source reads and reviewed changes |
| `internal/connector/redis` | Source reads |
| `internal/connector/databricks` | Source reads and reviewed revocations |
| `internal/connector/redshift` | Source reads and reviewed revocations |
| `internal/connector/s3` | Source reads and account reads |
| `internal/connector/snowflake` | Source reads, token requests and reviewed revocations |
| `internal/reader` | Builds the egress policy of a source |
| `internal/remote` | Hands steps to workers and takes their results; opens no connection |
| `internal/scan` | Reads sources through their sessions |
| `internal/worker` | The server, from a worker |
| `internal/sources` | Checks the addresses of a source |
| `internal/gateway` | Destinations and the control plane |
| `internal/gatewayctl` | A listening database connection for policy changes |
| `internal/ai` | Lists of MCP servers and model services |
| `internal/identity` | Discovery, keys, code exchange and metadata of identity providers |
| `internal/oidc` | The requests to an OpenID Connect provider |
| `internal/export` | Export streams: HTTPS and syslog over TLS to the hosts of each stream |
| `internal/notify` | Channels |
| `internal/server` | Egress observer and the parts above |
| `internal/cli` | Healthcheck, certificate files, command wiring |
| `internal/db` | The product database |
| `internal/backup` | The database, for backups, and the bucket that keeps them |
| `internal/evalpg` | The private database and its pinned download |
| `internal/parse/sandbox` | Starts the parser child; its network self-check |
| `internal/mcp` | MCP clients over HTTP, and a launcher for stdio servers that no command uses |
| `internal/parse/recognize` | Starts a text recogniser program. Library only: no setting turns it on |
