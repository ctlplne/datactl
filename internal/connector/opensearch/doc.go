// Package opensearch reads OpenSearch and Elasticsearch clusters without
// changing them. Both speak the same HTTP API for data; the root answer tells
// which of the two it is, and their security models are read separately.
//
// Every request of a scan passes one function that accepts only a fixed list of
// reads (see client.go). Only the configured hosts are contacted: the cluster is
// never asked for its nodes. TLS is verified unless an operator turns it off.
//
// Vendor pages, read on 2026-12-26. OpenSearch, below
// https://docs.opensearch.org/latest/:
//
//	api-reference/cluster-api/info/                      GET /
//	api-reference/cat/cat-indices/                       GET /_cat/indices
//	api-reference/data-stream/data-stream-info/          GET /_data_stream
//	api-reference/alias/get-alias/                       GET /_alias
//	api-reference/index-apis/get-mapping/                GET /{index}/_mapping
//	mappings/supported-field-types/index/                field types
//	api-reference/search-apis/point-in-time-api/         point in time
//	search-plugins/searching-data/point-in-time/         search_after
//	api-reference/snapshots/get-snapshot-repository/     GET /_snapshot
//	security/access-control/default-action-groups/       action groups
//	security/api/...                                     users, roles, mappings, action groups
//	security/audit-logs/index/ and field-reference/      the audit index
//
// Elasticsearch, below https://www.elastic.co/docs/:
//
//	api/doc/elasticsearch/operation/operation-info
//	.../operation-cat-indices, -indices-get-data-stream, -indices-get-alias
//	.../operation-indices-get-mapping, -open-point-in-time, -search
//	.../operation-security-get-user, -get-role, -get-role-mapping,
//	    -get-api-key, -authenticate, -has-privileges, -put-role
//	reference/elasticsearch/security-privileges
//	deploy-manage/security/logging-configuration/enabling-audit-logs
//
// Neither product documents a version on a security document, so a change is
// conditioned on a digest of the document read just before the write. An edit by
// somebody else between that read and the write is not detected.
package opensearch
