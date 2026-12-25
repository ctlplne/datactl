package gcpproject

import (
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

type need struct {
	operation, why string
	optional       bool
	permissions    []string
}

// needs is the manifest: every IAM permission that a request of this connector
// needs, and nothing else.
var needs = []need{
	{operation: "discover", why: "Find the projects and the folders above them.",
		permissions: []string{"resourcemanager.projects.get", "resourcemanager.projects.list", "resourcemanager.folders.get", "resourcemanager.folders.list"}},
	{operation: "discover", why: "List the data stores, their settings and whether their policy lets anyone in. No content is read.",
		permissions: []string{"storage.buckets.list", "storage.buckets.getIamPolicy", "cloudsql.instances.list", "bigquery.datasets.get",
			"spanner.instances.list", "spanner.databases.list", "datastore.databases.list", "bigtable.instances.list", "pubsub.topics.list",
			"pubsub.topics.getIamPolicy", "pubsub.subscriptions.list", "file.instances.list", "compute.disks.list", "compute.snapshots.list",
			"compute.snapshots.getIamPolicy", "aiplatform.datasets.list",
			"spanner.instances.getIamPolicy", "spanner.databases.getIamPolicy", "bigtable.instances.getIamPolicy",
			"redis.instances.list", "redis.clusters.list", "memorystore.instances.list", "alloydb.clusters.list", "alloydb.instances.list"}},
	{operation: "permissions", why: "Read who has which role above the stores.", optional: true,
		permissions: []string{"resourcemanager.projects.getIamPolicy", "resourcemanager.folders.getIamPolicy", "resourcemanager.organizations.getIamPolicy",
			"iam.roles.get", "iam.denypolicies.list"}},
}

func manifest() []connector.Permission {
	var out []connector.Permission
	for _, n := range needs {
		out = append(out, connector.Permission{Operation: n.operation, Grant: strings.Join(n.permissions, ", "), Why: n.why, Optional: n.optional,
			Revoke: "Remove the binding of the custom role and delete the role."})
	}
	return out
}

func allPermissions() []string {
	var out []string
	for _, n := range needs {
		out = append(out, n.permissions...)
	}
	return out
}

func inManifest(p string) bool { return slices.Contains(allPermissions(), p) }
