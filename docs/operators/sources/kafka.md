# Apache Kafka sources

The `kafka` connector reads topics, partitions, consumer groups and a bounded set of records, and reports who can reach them. **It joins no consumer group, creates none and commits no offset.** It fetches from partitions that it assigns to itself, so it has no effect on the consumers of a topic. A check says so as well.

## What has been tested

| Product | How |
|---|---|
| The in-memory broker `kfake` of the franz-go project | The unit tests: SCRAM, TLS, ACLs, records. |
| Apache Kafka | `TestAgainstARealBrokerWithACLs` (SASL/PLAIN, standard authorizer) and `TestAgainstARealBrokerWithoutAnAuthorizer`, run by the CI job `connectors` on `apache/kafka:4.0.0`, pinned by digest. |

Schema registries, OAUTHBEARER, mutual TLS and delegation tokens were never tried against a real service.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `brokers` | required | Every broker by the address that it advertises, as `host:port`. Only these are dialled. |
| `tls`, `tls_ca`, `tls_cert`, `tls_key` | `verify` | TLS with the chain and host name verified, and a client certificate for mutual TLS. `disable` sends everything in clear text. |
| `mechanism`, `user`, `password`, `token` | `SCRAM-SHA-512` | SASL: `SCRAM-SHA-512`, `SCRAM-SHA-256`, `PLAIN`, `OAUTHBEARER` (`token`) or `none`. |
| `topics` | `*` | Names or patterns with `*`. Internal topics are never read. |
| `schema_records` | 50 | Records looked at per topic for the field list. |
| `schema_registry_url`, `_user`, `_password` | none | Needed to decode Avro and Protobuf records. |
| `super_users`, `allow_if_no_acl` | none, `false` | The values of `super.users` and `allow.everyone.if.no.acl.found`. Brokers may not reveal them. |
| `change_user`, `change_password` | none | The identity for reviewed changes. |

## Permissions

```sh
kafka-acls.sh --bootstrap-server <broker> --add --allow-principal User:datactl --operation Read --operation DescribeConfigs --topic '*'
kafka-acls.sh --bootstrap-server <broker> --add --allow-principal User:datactl --operation Describe --group '*'
kafka-acls.sh --bootstrap-server <broker> --add --allow-principal User:datactl --operation Describe --operation DescribeConfigs --cluster
```

No `Read` on a group is needed. A check reports rights that change things.

## What is read

- **Topics** with their partitions, replicas, retention, compaction and the number of records between the oldest and the end offset.
- **Records.** A sample takes the oldest and the newest records of every partition. A full read goes up to the end that each partition had at the start and can resume. Records that compaction or retention removed are gone. Only committed records of transactions are read.
- **Formats.** JSON is read as fields such as `customer.email`; text as it is. Records framed for a schema registry are decoded: Avro and JSON Schema, and Protobuf with the field numbers as names (`f1`). Other binary values are not read. Keys and headers are columns.
- **Consumer groups** with their state and the topics that they have offsets of.

## Who can read

| Source | What datactl reports |
|---|---|
| ACLs with literal, prefixed and `*` patterns | A grant or denial on each topic that they cover, with the host as a condition. Read, write, delete and alter imply describe. |
| `User:*` | Every client, signed in or not. |
| SCRAM users, super users | Identities; super users can do everything. Where the brokers do not reveal them and the setting is empty, "the super users" are shown with unknown members. |
| `Alter` on the cluster | Administration of everything, because it writes ACLs. |
| Delegation tokens | Programs that act as their owner. The secret of a token is wiped and never stored. |
| No authorizer | Everybody who reaches the brokers can read, write and delete. |

ACLs, broker settings or tokens that may not be read are a gap.

## Changes

One change: remove one ACL. Kafka has no condition on a write of ACLs, so datactl compares the ACLs of the resource with those that were reviewed just before, deletes exactly that ACL, and looks again. A change by somebody else in the same second is not noticed before it, and the text that the approver reads says so. A broker applies ACL changes with a short delay; a look that comes too early reports the outcome as uncertain, and the next observation settles it.

## Leaving

Remove the ACLs and the credential of the datactl user, and of the user for changes.
