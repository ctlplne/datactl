# OpenSearch and Elasticsearch sources

The `opensearch` connector reads an OpenSearch or an Elasticsearch cluster. The answer of `GET /` tells which of the two it is. It lists indices, data streams, aliases, field mappings and snapshot repositories, reads documents for classification inside datactl, and reports who can reach each index and why. A scan never writes.

## What has been tested

| Product | How |
|---|---|
| OpenSearch | A stand-in and a disposable OpenSearch 2.19.1 node pinned by digest. `TestAgainstARealNode` compares nine user and index combinations with live searches, including a personal index and an alias. It checks a removal and its reversal at the node. |
| Elasticsearch | A stand-in written from the vendor documentation only. No real cluster was ever used. |
| Amazon OpenSearch Service | Never run. Requests are signed with Signature Version 4 for the service `es`. |

The test node uses its demo security API role for setup and access inspection. The scan and change accounts are distinct. The test does not establish method restrictions on the security API. Configure those restrictions separately as described below.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `hosts` | required | Comma separated `host` or `host:port`, up to 16, port 9200 when none is given. Only these are contacted. The cluster is never asked for its nodes. |
| `tls` | `verify` | `verify` checks the chain and the host name. `disable` uses http: the credential and the documents travel in clear text, and every check warns about it. |
| `tls_ca` | system roots | PEM file of the authority that signed the server certificate, in a [directory set aside for such files](../secrets.md#files-folders-and-the-identity-of-the-server). |
| `auth` | `basic` | `basic` (`user`, `password`), `api_key` (`api_key`), `aws_sigv4` (`aws_region`, `access_key_id`, `secret_access_key`, `session_token`) or `none`. |
| `indices` | `*` | Names or patterns with `*` of the indices and data streams to read. |
| `audit_index` | none | An index that holds the audit log, such as `security-auditlog-*`. |
| `change_user`, `change_password` | none | The account for reviewed changes. It is not the account that scans. |

## What to set up

For OpenSearch, a role for the scan:

```json
{"cluster_permissions": ["cluster:monitor/main", "cluster:monitor/state", "cluster:monitor/health", "cluster:admin/repository/get"],
 "index_permissions": [{"index_patterns": ["*"], "allowed_actions": ["indices:data/read*", "indices:admin/mappings/get", "indices:admin/aliases/get", "indices:admin/data_stream/get", "indices:monitor/settings/get", "indices:monitor/stats"]}]}
```

To read users and roles, the role also has to be in `plugins.security.restapi.roles_enabled`. OpenSearch documents no read-only grant for this API, so deny that role the methods `PUT`, `PATCH`, `POST` and `DELETE` with `plugins.security.restapi.endpoints_disabled`.

For Elasticsearch: cluster privileges `monitor`, `monitor_snapshot` and `read_security`, and the index privileges `read`, `view_index_metadata` and `monitor` on `*`.

A check names what is missing and what is more than this.

## What is read

- **Objects.** The cluster, indices, data streams (their backing indices are not listed on their own), aliases and snapshot repositories with their type and address. Names that start with a dot are not read. A closed index is listed as unreadable.
- **Fields.** The mapping gives the columns, as paths such as `address.city`. Multi-fields are counted, not repeated. A column `_unmapped` holds what a document has beside the mapping, up to 4 KiB a document.
- **Documents.** A sample is a random sample with a fixed seed. A full read takes a point in time and pages with `search_after`. It cannot resume.
- **Binary fields.** Up to 100 values of an index are listed as files and go through the parser like any file. Vectors are not read as text.

## Who can read

| Source | What datactl reports |
|---|---|
| Internal and native users, backend roles, roles, role mappings | Identities and memberships. A user of LDAP, SAML or another outside realm is not listed; the group that such users map to says that its members are unknown. |
| Index patterns, also `?`, `*` and regular expressions | A grant on each index, data stream and alias that matches. An exact `${user_name}` or `${user.name}` pattern applies only to a role holder with that name. Unknown outside users leave a gap. A right on an alias reaches the indices behind it, shown as "only through the alias". A pattern that datactl cannot evaluate stays open as a condition. |
| Document level security, field level security, masked fields | A condition, and the columns that can be seen. The query itself is not stored, because it can quote values. |
| API keys (Elasticsearch) | What the key's own descriptors and the rights of its maker both allow. |
| Anonymous access | The identity "requests without a credential", found by sending one request without a credential. |
| A cluster without security | Everybody who reaches it can read, change and delete. |

What may not be read is a gap: what was known stays and is shown as unconfirmed. A role that is held but not described, such as an Elasticsearch role kept in a file, and a privilege that datactl does not understand, are gaps too.

## Activity

Only from an audit log that is kept in an index. OpenSearch can write it there itself. Elasticsearch writes audit events to a file, so they have to be shipped into an index with the field names of the audit event.

## Changes

| Product | Change | Identity for changes |
|---|---|---|
| OpenSearch | Take one user or backend role out of one role mapping. | A role with `cluster:monitor/main` to identify the cluster and `GET` and `PATCH` on `rolesmapping` only. |
| Elasticsearch | Take one index privilege out of one role of the native realm. The only privilege of an entry is not taken, because removing the entry would drop its query and field rules. | `manage_security`, which is as strong as an administrator. |

Neither product gives a security document a version, and there is no lock. datactl reads the document again just before the write, stops when it is not the reviewed one, and looks again after the write. An edit made in the same second as the change would be lost, and the text that the approver reads says so.

## Leaving

The source page of the product names what to delete: the scan user and role, and the user for changes.
