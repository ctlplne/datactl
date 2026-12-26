// Package kafka reads Apache Kafka clusters without changing them.
//
// No consumer group is joined or created and no offset is ever committed: the
// records are fetched from partitions that the connector assigns to itself.
// Only the configured brokers are dialled.
//
// Vendor pages, read on 2026-12-26:
//
//	https://kafka.apache.org/41/security/authorization-and-acls/   the standard authorizer, ACLs, super.users
//	https://kafka.apache.org/41/javadoc/org/apache/kafka/common/acl/AclOperation.html   implied operations
//	https://kafka.apache.org/41/security/authentication-using-sasl/   SCRAM, delegation tokens
//	https://kafka.apache.org/41/design/protocol/                   the requests
//	https://kafka.apache.org/41/configuration/topic-configs/       retention.ms, cleanup.policy
//	https://docs.confluent.io/platform/current/schema-registry/develop/api.html
//	https://docs.confluent.io/platform/current/schema-registry/fundamentals/serdes-develop/index.html   the wire format
//
// The pages do not say in words that a denial wins over a permission; it is how
// the standard authorizer works and is treated so here.
package kafka
