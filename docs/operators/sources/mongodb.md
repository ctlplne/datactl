# MongoDB sources

The `mongodb` connector reads MongoDB 6.0 and later: a standalone server, a replica set (secondaries included), a sharded cluster through `mongos`, and a deployment named by a DNS seed list (`mongodb+srv`). It lists databases, collections, views and time series collections, turns documents into rows of flat field paths for classification inside datactl, and reads users, roles, inherited roles and privileges so that the product can answer who can read what and why. It never writes.

## What has been tested

| Product | Version | How |
|---|---|---|
| MongoDB Community | 8.0.40 (`mongo:8.0`, digest `sha256:409c6c0c62512e19f2b24460e17d5114ed147d555ef4b782d72c902cb816c81c`) | Real servers in containers: the whole `connectors` suite of `internal/connector/mongodb`. Standalone with access control, standalone without it, a three-member replica set, a TLS-only server with and without required client certificates. |

Not run against a real server: a sharded cluster, `MONGODB-X509` and `PLAIN` sign-in, Atlas, Amazon DocumentDB and Azure Cosmos DB for MongoDB (the last two do not implement the commands this connector uses and are not supported), MongoDB 6.0 and 7.0 (the same code paths, no run), Queryable Encryption collections (their metadata collections are recognised and skipped; the encrypted fields are not decrypted).

The tests that compare the product's answers with the server run 8,100 comparisons (see "Access facts") and find no difference.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `hosts` | one of `hosts` and `srv` | Comma separated `host` or `host:port`, up to 16. For a replica set list every member that may be read from: the connector dials only the addresses named here, so a member that the set announces and you did not list is never contacted. A single host without `replica_set` is a direct connection to that member, whatever its role. |
| `srv` | | A DNS seed list name with at least three labels, as in `mongodb+srv://cluster0.example.net`. See "Network". |
| `port` | 27017 | Port for hosts without one. |
| `replica_set` | | Name of the replica set. With it the connector discovers the members among `hosts` and refuses servers that report another name. |
| `databases` | required | Comma separated database names, or `*` for every database the account can see. `admin`, `local` and `config` are never read and are refused in the list. |
| `user` | | The scanning account. Empty connects without authentication, which only works against a server that does not enforce access control; Check reports that as an excess. |
| `password` | secret | Resolved at the moment of use, never stored in settings. |
| `auth_source` | `admin` | The database that holds the user. `$external` for `MONGODB-X509` and `PLAIN`. |
| `auth_mechanism` | `SCRAM-SHA-256` | `SCRAM-SHA-1`, `MONGODB-X509` (needs `tls_cert` and `tls_key`) or `PLAIN` (LDAP). |
| `tls_mode` | `verify-full` | `verify-full`: certificate chain and host name. `verify-ca`: chain only. `require`: encrypted but the server is not verified. `disable`: clear text. Anything but `verify-full` is a warning in every check. Nothing falls back to a weaker mode. |
| `tls_ca` | system roots | PEM file with the authority that signed the server certificate, on the datactl server in a [directory set aside for such files](../secrets.md#files-folders-and-the-identity-of-the-server). |
| `tls_cert`, `tls_key` | none | PEM client certificate and key. Set together. |
| `read_preference` | `secondary-preferred` | `primary`, `primary-preferred`, `secondary`, `secondary-preferred` or `nearest`. See "Replica sets". |
| `read_concern` | `local` | `available` or `majority`. `majority` reads only data that cannot be rolled back. |
| `schema_documents` | 500 | Documents inspected per collection for its field list, 0 to 5000. 0 turns table reads off. |
| `statistics` | `full` | `counts` asks only for document counts, which is cheaper for tens of thousands of collections and leaves sizes unknown. |

The budget of a source applies as follows: `max_concurrency` is the size of the connection pool (default 2, at most 8), `statement_timeout_ms` is the deadline of every command and is sent to the server as `maxTimeMS` (default 60 seconds), `requests_per_second` and `bytes_per_second` pace commands and received bytes.

## Network

Every connection, including the driver's monitoring connections, is opened through the egress policy. The endpoints of a source are the addresses in `hosts`, or the targets of the seed list.

A replica set announces its members by name. A member that is not on the allow list is refused by the policy and recorded as a refused attempt; the driver carries on with the members it may reach. If every member that matches the read preference is refused the error is `egress_refused` and says to add the members to `hosts`.

A seed list is resolved by the connector itself, not by the driver. It accepts SRV targets only inside the parent domain of the seed name, takes `authSource` and `replicaSet` from the TXT record and refuses any other option in it (`tlsInsecure` in a TXT record is an error, not a setting), and allows exactly the resulting targets. The worker resolves again whenever a session opens; a target that appeared since the allow list was built is refused by the policy. The DNS queries themselves go through the worker's resolver, not through the egress policy.

## TLS

`verify-full` is the default and needs a certificate whose names include the host name or address that is configured. A certificate for another name is refused by `verify-full` and accepted by `verify-ca`, which checks the chain only. An expired certificate is refused by both; `require` verifies nothing. The mode, the CA and the client certificate are all tested against a server that requires TLS (see the table of errors). The minimum version is TLS 1.2.

## Least-privilege setup

Run this as an administrator on the deployment (for a replica set, on the primary), replacing `<worker address>` with the address the worker connects from.

```javascript
db.getSiblingDB("admin").createRole({role: "datactlScan", privileges: [{resource: {db: "", collection: ""}, actions: ["find", "listCollections", "collStats"]}, {resource: {cluster: true}, actions: ["listDatabases"]}], roles: []})
db.getSiblingDB("admin").grantPrivilegesToRole("datactlScan", [{resource: {db: "", collection: ""}, actions: ["viewRole"]}, {resource: {cluster: true}, actions: ["viewUser"]}])
db.getSiblingDB("admin").grantPrivilegesToRole("datactlScan", [{resource: {cluster: true}, actions: ["serverStatus"]}])
db.getSiblingDB("admin").createUser({user: "datactl_scan", pwd: passwordPrompt(), roles: ["datactlScan"], authenticationRestrictions: [{clientSource: ["<worker address>"]}]})
```

What each privilege is for:

| Privilege | Why |
|---|---|
| `find`, `listCollections`, `collStats` on every database | List collections, count documents, sample them and read them. `{db: "", collection: ""}` covers every collection except the server's `system.*` collections, so the account cannot read `admin.system.users` or the profiler. To limit a scan to some databases, give these three actions on `{db: "<db>", collection: ""}` for each. |
| `listDatabases` on the cluster | Shows databases that the account cannot read, so that they are reported as denied. Without it such a database is invisible and Check says so. |
| `viewRole` on every database | `rolesInfo` for roles that live in any database. |
| `viewUser` on the cluster | `usersInfo` for every user in one command. With only database-level `viewUser` the connector reads the users of `admin` and of the listed databases and reports that the list may be incomplete. The account never receives password hashes. A database whose collections the account may not list in full is reported as a gap: what was known about it stays and is shown as unconfirmed. |
| `serverStatus` on the cluster (optional) | The revision of a collection includes the server start time, so that write counters that restart from zero cannot hide a change. |

Nothing in this role can change data. Check lists every privilege the account has beyond reading (`insert`, `update`, `remove`, `drop*`, `createUser`, `anyAction` and the like) as an excess, and says when the server does not enforce access control at all.

Check names every missing privilege together with the exact `grantPrivilegesToRole` statement that gives it, and a test runs each of those statements and checks that the privilege is then there.

### Removing the account

```javascript
db.getSiblingDB("admin").dropUser("datactl_scan")
db.getSiblingDB("admin").dropRole("datactlScan")
```

## What is read

### Read-only

MongoDB has no read-only session, so the connector enforces it. Every command passes one function (`guard`) that accepts a fixed list: `hello`, `ping`, `buildInfo`, `connectionStatus`, `listDatabases`, `listCollections`, `usersInfo`, `rolesInfo`, `find`, `aggregate` with the stages `$collStats`, `$sample`, `$match`, `$limit`, `$sort` and `$project` only (never `$out`, `$merge`, `$function` or `$accumulator`), `serverStatus`, and the cursor commands the driver adds. A test records every command the driver sends during a complete scan, a sample, a check and an access read, and fails on any name outside the list. The account should still be read-only: the guard protects against a defect here, not against a configuration mistake there.

### Identity of objects

| Object | Identity | Survives |
|---|---|---|
| Database | `mdb:db:<name>` | |
| Collection | `mdb:col:<uuid>` (the collection UUID) | a rename; a drop and create gives a new identity, and a read through the old reference fails with `not_found` instead of reading the new collection |
| View | `mdb:view:<database>/<name>` | views have no UUID |
| Collection seen without `listCollections` | `mdb:named:<database>/<name>` | the account cannot see the UUID; the object says so in `identity` |
| User, role | `mdb:user:<database>.<name>`, `mdb:role:<database>.<name>` | |

### Discovery and states

Every collection the account may list is emitted with its state:

| State | Meaning |
|---|---|
| `present` | Readable. `rows` and `size` come from `$collStats` and are an estimate: `rows_basis` says it is the collection's metadata count. A collection without documents has the attribute `empty`. |
| `denied` | The account sees the collection (or the database) and holds no `find` on it, or a database named in `databases` is not visible: it does not exist or the account holds no privilege on it. MongoDB cannot tell these two apart for an account that cannot list databases; the note says so. A privilege revoked during a scan turns objects into `denied`, never into deleted. |
| `unsupported` | `system.*` collections, time series storage (`system.buckets.*`) and Queryable Encryption metadata (`enxcol_.*`). They are listed and never read. |
| `excluded` | Matched by an exclude pattern of the scope. |
| `deleted` | Dropped while it was being listed. |

Views, capped collections, clustered collections and time series collections are listed with attributes (`view_on`, `view_stages`, `view_fields` for a view with an inclusion `$project`, `capped`, `clustered`, `timeseries`). An empty database or collection is present with `empty`. A collection that could be sampled only in part has `schema: sampled` and `columns_dropped` when it has more than 1000 field paths.

Encrypted data is reported in `protection`: `queryable_encryption` lists the fields of a collection with `encryptedFields`, `client_side_field_level_encryption` is set when the validator marks fields with `encrypt`, and `field_level_encryption` lists the paths whose values are ciphertext (BSON binary subtype 6).

### Revision

MongoDB keeps no modification time per collection. The revision of a collection is a hash of its identity, its document count, its data size, the number of write operations the answering member has served since it started, and its start time (rounded to a minute, read with `serverStatus`). An insert, update or delete that the member served changes it; a collection that did not change keeps its revision, and a test shows both. What it cannot see: a change on another member of a replica set until replication has applied it to the member that answers; and, without the `serverStatus` privilege, a restart that resets the counters, followed by exactly as many writes as before with the same count and size (Check warns about the missing privilege and the object says `change_marker`). On a replica set read from secondaries, two members have different counters, so switching members only costs a rescan.

### Fields and rows

A collection is a table whose columns are the field paths of a sample of its documents:

| Path | Meaning |
|---|---|
| `customer.name` | key `name` of the document `customer` |
| `customer.addresses[].street` | key `street` of every element of the array `addresses` |
| `tags[]` | every element of an array of scalars |
| `matrix[][]` | arrays of arrays |
| `odd\.key\[0\]` | a key that contains `.`, `[`, `]` or `\` is written with a backslash before the character |

Several values at one path are joined with a newline in one cell. A path a document lacks, a null, and a value that is not read as text (binary, encrypted) are empty cells. The column type lists the BSON types seen (`int|string`), so a field that is sometimes a number and sometimes text is one column. Dates are RFC 3339 UTC, ObjectIds and UUIDs are text, decimals keep their digits.

The columns come from `schema_documents` random documents plus the newest 50 by `_id`; a collection with fewer documents is read completely (`schema: complete`). A document that has a field outside the columns is counted, the value is not read, and the read is reported as incomplete with a note, because a sampled schema cannot promise to have seen every field. Run discovery again after the schema changes. The scan passes the discovered columns to the read (`ReadPlan.Columns`), so rows and columns stay aligned between discovery and read.

Limits per document: 24 levels of nesting (the rest of a deeper subtree is kept as one text value), 20,000 values and 8 MiB of text (the document is read as far as that and counted as cut), 256 KiB per cell (cut and counted). A document of 14 MiB is read with a heap of about 43 MiB. Strings that are not valid UTF-8 are repaired with the replacement character and counted.

Binary values (any subtype but UUID) and encrypted values (subtype 6, from client-side field level encryption and Queryable Encryption) are never read as text. Their columns are typed `binary` or `encrypted` with a `Masked` note, the object lists the encrypted paths in `protection`, and every read reports how many such values it skipped. They are not reported as clean: the number is in the note of the read.

### Sampling

`mode: sample` with `MaxRows` reads a uniform random sample (`$sample`) of that size when the collection has more documents, otherwise the collection completely and says `complete`. A sample is not repeatable with a seed. Duplicates that `$sample` can return are removed. The method and the size are in the stats of the read.

### Complete reads

A complete read pages by `_id`: each batch is one `find` of 1000 documents that starts at the index bound `min` of the last `_id` emitted (this works across `_id` values of several BSON types, which a `$gt` filter would not) and sorts and hints by `_id`. The position is returned as a resume token in `ReadStats.Resume`; passing it as `ReadPlan.Since` continues after that document. A token of another collection or of a collection that was dropped and recreated is ignored with a note and the read starts at the beginning. The token contains the `_id` of the last document, which is a key of your data: treat it as you treat the keys of a relational read.

A batch that fails because the connection dropped, the member restarted, stepped down or shut down, no member could be selected, or the server asked for back-off is asked again from the last key, up to 8 times with a wait that grows to 4 seconds. A kill by an administrator, a revoked privilege and a timeout are not retried; the read returns the error together with the position.

What this guarantees and what it cannot: a document that exists from the start to the end of the read and whose `_id` is after the start position is emitted exactly once. Documents deleted before the read reaches them are not emitted. Documents inserted ahead of the position are emitted. A document inserted with an `_id` below the current position is missed, which for ObjectId keys and other increasing keys means documents written with an old key. A document that is deleted and reinserted under another `_id` may be emitted twice or never. MongoDB offers no stable view across batches without an open cursor, and a cursor does not survive a restart or a failover, so a resumable read cannot have one. Views, time series collections and collections without a usable `_id` index are read in natural order with one cursor, cannot resume, and are restarted by the caller when the connection drops.

### Check

Check connects, reports the product and topology (`standalone`, `replica_set` or `sharded`), the set name and the member that answered, and the identity the server sees (`connectionStatus`). It reports:

- missing privileges, each with the statement that grants it;
- excess privileges, as `actions on resource`, data-changing actions first, and whether the server enforces access control at all (a second connection without credentials asks for `listDatabases`);
- the TLS mode, with a warning for anything weaker than `verify-full`;
- a warning when reads may come from a secondary;
- the estimated number of collections and bytes, and the load;
- the proof of an authorised read: a `find` with `limit 1` and only `_id` projected on the first collection the account may read, whose document is discarded.

### Access facts

`ReadAccess` emits users (`usersInfo`, with their mechanisms, user id and network restrictions as attributes), roles including the built-in ones with their privileges (`rolesInfo`), memberships (a user holds roles, a role inherits roles), and grants. A role is the pair database and name, and a built-in role such as `read` in database `app` is the role named `read` of database `app`, whose privileges apply to `app`. Roles that point at each other end the walk (a real server refuses cycles, so a test feeds a made-up reply).

Privileges are expanded onto the objects that exist: a privilege on `{db: "", collection: ""}` becomes a grant on every database object (level `any_database`), on `{db: "x", collection: ""}` on that database (the evaluator applies it to its collections), on `{db: "x", collection: "c"}` on that collection, on `{db: "", collection: "c"}` on every collection of that name, and `anyResource` on every database. Server actions are normalised: `find` is `read`; `insert` and `update` are `write`; `remove` is `delete`; `listCollections` is `list`; everything else that changes something (`drop*`, `createIndex`, `createUser`, `grantRole`, ...) is `admin`; `anyAction` is all of them. System collections are not objects and no grant reaches them, as on the server. Cluster privileges are not about data and are not expanded.

A server that does not enforce access control gives every right to every client: the facts contain the principal `anonymous` with all rights on every database, and Check reports it. MongoDB has no deny rules, no row-level policy and no field-level policy; a view that exposes part of a collection is a collection of its own with its own grants and carries `view_fields`.

Rules for the kind `mongodb` are in `internal/access/rules.go`. The differential test creates random roles (in `admin` and in application databases, with inherited roles and privileges at every resource level), builds users with custom and built-in roles, reads the facts, asks the evaluator for `read`, `write` and `delete` on 4 databases times 5 collections and views, and then logs in as each user and runs a `find`, an `insert` or `update`, and a `delete`; a refusal with code 13 means no. Four scenarios made 8,100 comparisons with no mismatch; the server allowed 926 reads and 765 writes, so both outcomes were exercised. `DATACTL_MONGO_DIFF_SCENARIOS=20` runs more.

Not read: users and roles that the server learns from LDAP authorization or x509 role mapping (they are not stored in it); network restrictions are listed and not evaluated; the localhost exception of a server without users is not modelled.

## Replica sets

List every member in `hosts` and set `replica_set`. With `secondary` or `secondary-preferred` reads go to secondaries (a test records the member of every `find` and sees none on the primary). A secondary may be behind the primary; Check warns. A step-down in the middle of a read (`replSetStepDown`) is survived: the batch that meets the election is asked again until a member serves it, and every document is read once. A member that stops in the middle of a read is replaced by another. A wrong `replica_set` is `replica_set_mismatch` or `no_suitable_member`.

A sharded cluster is read through `mongos`: `$collStats` returns one document per shard and the counts are added up (orphaned documents of an unfinished migration can inflate them, which is why counts are marked as estimates), and `read_concern: available` can return orphans. This has not been run against a sharded cluster.

## Failures

Every failure is a typed error whose text never contains a value, a password or a connection string; the driver's own message is dropped.

| Kind | When | Next step |
|---|---|---|
| `auth_failed` | Wrong user, password, mechanism or authentication database | Check `user`, the secret, `auth_source`, `auth_mechanism`. |
| `unreachable` | Nothing answers at the addresses | Check `hosts`, the port and the network path. |
| `tls` | Handshake failed or the certificate was not accepted | Check `tls_mode`, `tls_ca`, the names and validity of the server certificate, and `tls_cert` and `tls_key` when the server wants a client certificate. |
| `replica_set_mismatch` | The servers belong to another set | Fix `replica_set`. |
| `no_suitable_member` | No member matches the read preference within 6 seconds | Check that the members are up, listed in `hosts`, and the read preference. |
| `permission_denied` | A privilege is missing or was revoked | Run the statement that Check prints. The read returns its position first. |
| `connection_lost` | The connection ended, the cursor is gone | Retried automatically for complete reads; otherwise run again. |
| `primary_changed` | Election, step-down or shutdown interrupted the command | Retried automatically. |
| `operation_killed` | `killOp` | Not retried. Continue with the resume token. |
| `timeout` | `maxTimeMS` or the statement deadline | Raise `statement_timeout_ms` or read less. |
| `not_found` | The database or collection is gone, or has a new identity | Run discovery again. |
| `egress_refused` | The egress policy refused a member or a seed list target | Add every member to `hosts`; check the seed list. |
| `throttled` | The server asked clients to back off | Lower `max_concurrency` and `requests_per_second`. Retried with a wait. |
| `seed_list` | The SRV or TXT records are missing or not acceptable | Check the name, the resolver, and that targets lie inside the parent domain. |
| `response_too_large` | A reply exceeded the server's limit | Report it; no document is ever this large. |
| `server_error` | Anything else; the code and the symbolic name are shown | Look the code up. |

Faults are produced on the real server with `failCommand` (closed connection, `PrimarySteppedDown`, `ShutdownInProgress`, an overloaded server, a kill, `maxTimeMS` and a stalled command), by revoking a privilege during a read, by restarting the container during a read, by pausing it, and by stepping down a replica set; each test reads a collection that nobody else touches and checks that every document is read exactly once or that the error is typed and the resume token completes the read.

## Expected load

Discovery sends, per database, one `listCollections`, and per collection one `$collStats` (about 1 ms on the server, or less with `statistics: counts`) and a sample of `schema_documents` documents plus 50, which is one `$sample` and one `find`. A scan of ten thousand collections sends about thirty thousand commands. A complete read sends one `find` per 1000 documents and uses the `_id` index. A sample sends one `$sample`; for a collection that is not much larger than the sample MongoDB sorts it, with `allowDiskUse`. Memory is bounded by the largest reply the server sends (16 MiB per batch) and one document.

Measured on an Apple M1 Max with 10 cores and 64 GB, Docker Desktop 29.10 (the server runs in its Linux VM), the server in a Docker Desktop container limited to 2 GB with its data on tmpfs, client and server on the same machine, `max_concurrency` 2, over a collection of one million documents of about 180 bytes with nested documents and arrays, access control on:

| Step | Result |
|---|---|
| Load of 1,000,000 documents (4 writers, batches of 10,000) | 17 s |
| Discovery of the collection: count, sizes, a schema from 550 documents | 0.62 s |
| Sample of 1000 documents with `$sample` | 0.22 s |
| Complete read, 1,000,000 documents (160 MB of BSON) | 53.2 s: 18,800 documents per second, 3.0 MB/s of BSON, 1.2 MB/s of text |
| Complete read of the last two thirds after a resume token | 42.3 s |
| Go heap in use at its peak during the complete read | 7 MiB |
| Server container after the read | 616 MiB of its 2 GiB limit |

The speed of a complete read is set by the server and the driver, not by flattening: building the row of one such document takes 3.8 microseconds (`BenchmarkBuildRow`), about 4 s of the 53. A bare driver reading 200,000 documents of three small fields, one `find` of 1000 per batch with the same `min` bound, got 45,000 documents per second; one single cursor got the same, a `$gt` filter 30,000. The `min` bound is the fastest of the three, which is why it is used.

These numbers say what the connector costs on a fast local link. They are not a promise for a remote server: a complete read is one request per 1000 documents, so a round trip of 10 ms limits it to about 100,000 documents per second whatever the network bandwidth.

## Managed services

MongoDB Atlas works through its `mongodb+srv` seed list with `tls_mode: verify-full`; give the worker's address in the project's access list and create the user with a custom role built from the privileges above. `$collStats` and `serverStatus` are not available to the shared tiers (M0, M2 and M5), so counts and the start time are unknown there and the objects say so. Amazon DocumentDB and Azure Cosmos DB implement a part of the protocol and are not supported; they are not tested.

## Limits

- The columns of a collection are a sample; fields that appear only in documents outside it are counted, not read.
- Documents inserted behind the read position of a complete read are missed; see "Complete reads".
- Counts are estimates; sizes are the uncompressed data size.
- The revision does not see changes that another member of a replica set has not yet replicated, nor a restart that resets the counters when `serverStatus` is not granted.
- Indexes, Atlas Search indexes, GridFS buckets as such, change streams and the oplog are not read. A GridFS bucket is two collections (`fs.files` and `fs.chunks`); the chunks are binary and are reported as such.
- Access control through LDAP authorization and x509 role mapping is not read.
- Sharded clusters and the X.509 and LDAP sign-in mechanisms are implemented and not verified against a real server.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Discovery shows a database as `denied` that exists | The account holds neither `find` nor `listCollections` on it, or the database is named in `databases` and the account cannot see it. |
| A collection is `present` with no columns | `schema_documents` is 0 or the collection is empty. |
| A read is `sampled` with the reason `row_sample` although it read everything | A document has a field that was not in the sample that made the columns; the note says how many documents. |
| `no_suitable_member` against a replica set reached by one address | Set `replica_set` and list every member, or leave `replica_set` empty to connect to that one member directly. |
| `egress_refused` on a replica set | A member that the set announces is not in `hosts`. |
| Every collection has the identity `mdb:named:` | The account lacks `listCollections` on the database, so UUIDs are invisible. |
