# Redis and Valkey sources

The `redis` and `valkey` connectors read Redis 6.2 and later and Valkey 7.2 and later. One implementation serves both kinds. They list the databases that hold keys, group keys into logical collections by key pattern and type, read the values of strings, hashes, lists, sets, sorted sets, streams and JSON documents (with the JSON module) with bounded commands, and report ACL users and what they may do to each collection. They never write, and they never send a command whose cost grows with the size of the data in one step: `KEYS`, `SMEMBERS`, `HGETALL`, `SORT` and unbounded `LRANGE`, `ZRANGE` and `XRANGE` are refused by the connector itself.

## What has been tested

| Product | Version | How |
|---|---|---|
| Valkey | 8.1.13 (`valkey/valkey:8-alpine`, digest `sha256:082126f460d612af52b7266ca1b20e870a2f03487c680fabd1d6c053f6d2d6b1`) | A real server in a container with a password on the default user: discovery of patterns and types, reads of every key type, resume, the command guard, Check, typed failures including a killed connection in the middle of a read, and a differential test of access answers. |

Not run against a real server: Redis itself (same protocol and the same commands; Redis before 7.0 has no `ACL DRYRUN`, so access facts need 7.0 or later), a cluster, Sentinel, TLS, the JSON module, and replicas. The code for them exists where stated and was not verified; this page says so below.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `hosts` | required | Comma separated `host` or `host:port`, up to 8. The first host that answers is read; the others are alternatives. |
| `port` | 6379 | Port for hosts without one. |
| `databases` | required | Database numbers, or `*` for every database that holds keys (from `INFO keyspace`). A cluster has only database 0. |
| `user` | | The ACL user. Empty authenticates the default user with the password. |
| `password` | secret | Resolved at the moment of use. |
| `tls_mode` | `verify-full` | `verify-full`, `verify-ca`, `require` or `disable`, as for the other connectors; a handshake that fails or does not answer is `tls`. |
| `tls_ca`, `tls_cert`, `tls_key` | | PEM files on the datactl server, in a [directory set aside for such files](../secrets.md#files-folders-and-the-identity-of-the-server). Only an administrator can name `tls_key`. |
| `key_delimiters` | `:` | Characters that split a key into segments. |
| `discovery_keys` | 20000 | Keys inspected per database for the patterns, 100 to 1,000,000. |
| `value_bytes` | 65536 | Bytes read of one value, 1024 to 8,388,608. |
| `elements` | 100 | Hash fields, list, set and sorted set elements and stream entries read per key, 1 to 1000. |

`statement_timeout_ms` is the deadline of every command (default 30 s).

## Least-privilege setup

Run as an administrator. Redis 7 and Valkey understand `%R~*`, read access to every key; on Redis 6.2 use `~*`, where the list of commands alone keeps the account from writing.

```
ACL SETUSER datactl_scan on >'<secret>' resetkeys resetchannels -@all %R~* +scan +type +ttl +pttl +strlen +getrange +hlen +hscan +llen +lrange +scard +sscan +zcard +zrange +xlen +xrange +info +dbsize +select +ping +client|setname +client|setinfo +acl|whoami +acl|list +acl|dryrun +config|get +memory|usage +object|encoding
```

For servers with the JSON module, additionally:

```
ACL SETUSER datactl_scan +json.type +json.get +json.debug|memory
```

Redis refuses a rule for a command that is not loaded, which is why the JSON commands are separate. Remove the account with `ACL DELUSER datactl_scan`.

None of these commands blocks the server or grows with the size of a key in one step. The account cannot read `ACL` secrets: `ACL LIST` returns password hashes to an account that may run it, and the connector drops them as it parses (`#hash` and `>password` tokens are never stored or logged).

## What is read

### Read-only

Every command passes `guard`: `AUTH`, `PING`, `SELECT`, `INFO`, `DBSIZE`, `SCAN`, `TYPE`, `TTL`, `PTTL`, `STRLEN`, `GETRANGE`, `HLEN`, `HSCAN`, `LLEN`, `LRANGE`, `SCARD`, `SSCAN`, `ZCARD`, `ZRANGE`, `XLEN`, `XRANGE`, `JSON.TYPE`, `JSON.GET`, `JSON.DEBUG MEMORY`, `QUIT`, `ROLE`, `CLIENT SETNAME`, `CLIENT SETINFO`, `ACL WHOAMI`, `ACL LIST`, `ACL DRYRUN`, `ACL GETUSER`, `CONFIG GET`, `CLUSTER INFO`, `CLUSTER NODES`, `MEMORY USAGE` and `OBJECT ENCODING`. `SCAN`, `HSCAN` and `SSCAN` must carry a `COUNT`; `LRANGE`, `ZRANGE` and `XRANGE` a bound of fewer than 1000 elements. A test sends a workload of 600 keys through Check, discovery, reads and an access read and fails on any command outside the list; the commands seen are `ACL`, `DBSIZE`, `HSCAN`, `INFO`, `PING`, `PTTL`, `SCAN`, `SSCAN` and `TYPE` for that workload.

### Key patterns and collections

A key is split at the delimiters. A segment that is a plain word (letters, underscore, hyphen) stays; any other segment (digits, hex, e-mail addresses, anything with another character) becomes `*`. A word that takes more than 12 different values at one position becomes `*` as well, so that tenants named by word do not become one collection each. `user:1000:profile` and `user:1001:profile` are `user:*:profile`; `session:<32 hex>` is `session:*`. Each pattern and type is one collection: its path is `db0/user:*:profile#hash`, its identity `rds:0:hash:user:*:profile`. Literal words of a pattern are visible in object paths, and key names are data: a key space that puts personal names in keys as words that vary little keeps them in paths.

Keys are found by `SCAN` in a sample of `discovery_keys` keys per database. `SCAN` returns keys in hash order, which is close to random with respect to their names, but the sample is not random and patterns that appear only later in that order are not listed (the object says `discovery: partial`). Row counts are exact when the whole database was scanned and otherwise estimated from the sample.

Columns by type: every collection has `key` (the key name, so that personal data in key names is found). Strings have `value`; hashes `field:<name>` for the field names of up to 20 sample keys (200 fields at most); lists `element[]`; sets and sorted sets `member[]`; streams `field:<name>`; JSON documents `json`, which the scan parses as nested JSON. Values that are not UTF-8 are not read and are counted. A value longer than `value_bytes` is cut and counted; a key with more than `elements` elements is cut at that number and counted. A hash field that was not in the discovered columns is counted and makes the read incomplete.

TTL is reported per collection (`keys_with_ttl`). Redis keeps no modification time, so objects have no revision and every scan reads them again.

### Complete reads and sampling

A read is `SCAN <cursor> MATCH <pattern> TYPE <type> COUNT 500`, the keys filtered again locally to the exact pattern, de-duplicated, and read with bounded commands in one pipeline per batch. `SCAN` guarantees that a key that exists during the whole scan is returned at least once; a key added or removed meanwhile may or may not be, and a key may be returned twice (the connector removes repeats it has seen in this run). A key that expires between the scan and the read is counted. The read stops at the row or byte limit, which is how a sample is taken (the first keys in hash order); the resume token carries the cursor of the batch in progress and how many of its keys were delivered, so a resumed read starts inside that batch again. A resumed read can repeat keys if the server resized its table in between.

A connection that is lost is reopened and the batch asked again, up to 6 times.

### Check

Check reports the product, version, mode (`standalone`, `cluster`, `sentinel`) and role, the identity (`ACL WHOAMI`), a warning for a replica, a cluster node or a weak TLS mode, the commands the account is missing with the `ACL SETUSER` rule that adds them, excess rights (`SET`, `DEL`, `FLUSHALL`, `CONFIG SET`, `ACL SETUSER`, `SHUTDOWN`, `EVAL`, `KEYS`, `DEBUG`, `SMEMBERS`, `HGETALL`, `MONITOR`) found with `ACL DRYRUN` without running them, whether a password was used, the number of keys and the load, and the proof of a read (`SCAN 0 COUNT 100` and `TYPE` of the first key; the key itself is not read further).

### Access facts

Users come from `ACL LIST`: enabled or not, `nopass`, key permissions and rules (password hashes dropped). Rights come from `ACL DRYRUN`, which asks the server whether a user could run a command on a key without running it, so ordered rules, categories, selectors and key permissions are the server's own. For every user and collection the connector asks about up to three representative keys and several commands per action (reading: `GET`, `MGET`, `GETRANGE` for strings, `HGETALL`, `HGET`, `HSCAN` for hashes, and so on; writing: `SET`, `APPEND`, `HSET`, `LPUSH`, ...; deleting: `DEL`, `UNLINK`); a user that may run any of them on all representative keys has the right; on some of them, the right with a condition naming the user's key permissions; on none, no grant. `FLUSHDB` gives `admin` on the database. The default user without a password is reported as the principal `anonymous`: everybody who can reach the server. Redis has no groups, so there are no memberships.

The differential test creates 40 random ACL users (key patterns with and without `%R` and `%W`, command categories and single commands, in different orders), logs in as each, tries the commands for reading, writing and deleting on keys of the hash and string collections, and compares with the evaluator: 468 comparisons, no mismatch; the server allowed 132 of them.

Not read: ACL selectors are evaluated by the server through `ACL DRYRUN` only for the representative keys; pub/sub channel permissions are not part of the facts; on Redis before 7.0 and Valkey before 7.2 `ACL DRYRUN` does not exist, as when the scan user may not call it: the users are read and each database is reported as a gap, so that answers about it say that the rights could not be read.

## Failures

Error text never contains a key, a value, a password or an address.

| Kind | When | Next step |
|---|---|---|
| `auth_failed` | `WRONGPASS` | Check `user` and the password. |
| `auth_required` | `NOAUTH` | The server wants a password; configure one. |
| `permission_denied` | `NOPERM` | Run the rule that Check prints. |
| `unreachable` | Connection refused, no route, no such host | Check `hosts` and the network. |
| `tls` | The handshake failed or did not answer, or the certificate was refused | Check `tls_mode`, `tls_ca` and the certificate; a server without TLS never answers a handshake. |
| `connection_lost` | The connection ended | Retried automatically; the read continues from the batch. |
| `timeout` | A command exceeded `statement_timeout_ms` | Raise it or read less. |
| `egress_refused` | The egress policy refused the destination | Add it to `hosts`. |
| `loading` | The server is loading its data set | Retried. |
| `busy` | A script, a save or a failover blocks the server | Retried. |
| `cluster_redirect` | `MOVED`, `ASK`, `CROSSSLOT`, `CLUSTERDOWN` | List every master in `hosts`; a cluster is read node by node. |
| `unsupported` | A key type or module that the connector does not read | Not read; the object says so. |
| `not_found` | The collection reference is not one of this connector | Run discovery again. |
| `server_error` | Anything else; the error code is shown | Look the code up. |

A killed client connection in the middle of a read of 3000 keys is reopened and the read completes with all keys (tested with `CLIENT KILL`).

## Limits

- Cluster mode is detected, and only the node that is connected to is read; there is no routing to the other masters, which would need every master in the allow list. Not run against a cluster.
- Sentinel and replicas are not discovered; a replica is read as it is.
- Not run with TLS or against Redis itself.
- Keys with more than 12 segments are grouped by their first 11 and the rest.
- A pattern that appears only late in `SCAN` order is not found when `discovery_keys` is smaller than the number of keys.
- No revision: every scan reads every collection.
