// Package gcpproject reads which data stores a Google Cloud project, or every
// project below a folder or an organisation, holds, what protects them and who
// can reach them through IAM. It reads resource metadata and IAM policies
// only: no object, row or message is ever asked for.
//
// The pages that the requests and fields were taken from, read on 2026-12-25
// and 2026-12-26, all below https://docs.cloud.google.com/:
//
//	resource-manager/reference/rest/v3/projects/list, projects/get, folders/list, folders/get, projects/getIamPolicy, folders/getIamPolicy, organizations/getIamPolicy
//	iam/docs/reference/rest/v1/roles/get, iam/docs/reference/rest/v2/policies/listPolicies, iam/docs/policies, iam/docs/deny-access
//	storage/docs/json_api/v1/buckets/list, buckets/getIamPolicy
//	sql/docs/mysql/admin-api/rest/v1/instances/list
//	bigquery/docs/reference/rest/v2/datasets/list, datasets/get
//	spanner/docs/reference/rest/v1/projects.instances/list, projects.instances.databases/list
//	firestore/docs/reference/rest/v1/projects.databases/list
//	bigtable/docs/reference/admin/rest/v2/projects.instances/list, projects.instances.clusters/list
//	pubsub/docs/reference/rest/v1/projects.topics/list, projects.subscriptions/list, projects.topics/getIamPolicy
//	filestore/docs/reference/rest/v1/projects.locations.instances/list
//	compute/docs/reference/rest/v1/disks/aggregatedList, snapshots/list, snapshots/getIamPolicy
//	vertex-ai/docs/reference/rest/v1/projects.locations.datasets/list
//	spanner/docs/reference/rest/v1/projects.instances/getIamPolicy, projects.instances.databases/getIamPolicy
//	bigtable/docs/reference/admin/rest/v2/projects.instances/getIamPolicy
//	memorystore/docs/redis/reference/rest/v1/projects.locations.instances/list
//	memorystore/docs/cluster/reference/rest/v1/projects.locations.clusters/list
//	memorystore/docs/valkey/reference/rest/v1/projects.locations.instances/list
//	alloydb/docs/reference/rest/v1/projects.locations.clusters/list, projects.locations.clusters.instances/list
//	security/encryption/default-encryption
//
// Where the documentation is silent:
//   - how a BigQuery access entry names allUsers. Both iamMember and
//     specialGroup are looked at.
//   - whether an AlloyDB instance with a public address and no authorized
//     network can be reached by anybody else; it is reported as not public.
//   - which permission the getIamPolicy methods of Bigtable need; the access
//     control page names it.
//   - whether Google sends Retry-After. It is honoured when it does.
//   - whether projects.get takes a project ID. The pages show the number only;
//     the ID is sent. If Google refuses it, what is above the project is
//     reported as not read.
//
// Cloud Asset Inventory is not used. Its data can be hours old, IAM data days
// old, and it has to be enabled; the lists of each service are read instead.
package gcpproject
