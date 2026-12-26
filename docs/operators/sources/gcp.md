# Google Cloud projects, folders and organisations

Connector kind: `gcp_project`. It finds the data stores of one Google Cloud project, or of every project below a folder or an organisation. It says what protects them and who can reach them, and it shows which of them datactl reads through a source of its own. It reads resource metadata and IAM policies only. It never reads an object, a row or a message, and it changes nothing.

## What is found

| Service | Stores | `public` is `yes` when |
|---|---|---|
| Cloud Storage | Buckets | The IAM policy gives anyone a role and public access prevention is not enforced. With access control lists in use the answer is `unknown`, because they are not read |
| Cloud SQL | Instances | A public address accepts 0.0.0.0/0 or a network as large as a /8 |
| BigQuery | Datasets | The access list lets anyone in |
| Pub/Sub | Topics, subscriptions | The topic's policy gives anyone a role |
| Compute Engine | Persistent disks of all zones, snapshots | A snapshot's policy gives anyone a role |
| Spanner, Bigtable | Databases, instances | An IAM policy gives anyone a role |
| Memorystore for Redis, Redis Cluster and Valkey | Instances, clusters | Never |
| AlloyDB | Clusters with the addresses of their instances | A public address accepts 0.0.0.0/0 or a network as large as a /8 |
| Firestore, Filestore, Vertex AI | Databases, instances, datasets | Never |

Google encrypts all stored customer content, so `encrypted` is `yes`. `backup` is `yes` for a Cloud SQL instance with automated backups, a Firestore database with point-in-time recovery and a disk with a snapshot; it is `no` for an instance without backups and a disk without a snapshot, and `unknown` elsewhere.

An API that is refused is kept as `denied`, one that is not enabled as `off`, a throttled one as `throttled`, another failure, or a location that did not answer, as `unreadable`. None of them counts as empty.

Vertex AI has no list over all regions. Name the regions in `vertex_regions`; without them Vertex AI is shown as not read.

## What is not found

- Databases on virtual machines or Kubernetes.
- Services that the table does not name, for example Secret Manager, Artifact Registry, Looker and Dataproc.
- Cloud SQL backups and Spanner, Firestore and Bigtable backups.
- Cloud Asset Inventory is not used: its data can be hours old, IAM data days old, and its API has to be enabled. The list of each service is what counts.

## Who can reach a store

datactl reads the IAM policies of the organisation, the folders above each project and the project, the policies of buckets, topics and snapshots, and the access lists of datasets. It looks up the permissions of each role that they name. A binding on a project or above is recorded on the project for the kinds of store it has.

When a part cannot be read (a refused service or region, a policy, the policy of a project), the collection records a gap there. What was known under it stays, every answer that rests on it says since when it could not be confirmed, and permissions that were removed anywhere else end as usual.

What is turned off at the provider (an API that is not enabled in the project) is kept apart from a refusal: it does not make a scan partial, and the summary of the coverage names it. Stores left behind by a service that was turned off cannot be seen; where datactl saw a store there before, the gap counts like a refusal.

Not evaluated, and named with every answer: the members of groups and domains, organisation policies, VPC Service Controls, bucket and object access control lists, Cloud SQL users, resource policies of Bigtable tables and of disks. IAM conditions are kept as text and keep the answer open. **Deny policies are not evaluated**: where one is attached to a project or above it, every permission under it is kept open.

## Set it up

datactl needs a service account with one custom role that holds only read permissions. Save the role as `datactl-role.yaml`. You may leave out the five permissions for the policies and roles (`...getIamPolicy` of projects, folders and organisations, `iam.roles.get`, `iam.denypolicies.list`); then datactl does not say who can reach the stores.

```yaml
title: datactl inventory reader
stage: GA
includedPermissions:
- resourcemanager.projects.get
- resourcemanager.projects.list
- resourcemanager.folders.get
- resourcemanager.folders.list
- storage.buckets.list
- storage.buckets.getIamPolicy
- cloudsql.instances.list
- bigquery.datasets.get
- spanner.instances.list
- spanner.databases.list
- datastore.databases.list
- bigtable.instances.list
- pubsub.topics.list
- pubsub.topics.getIamPolicy
- pubsub.subscriptions.list
- file.instances.list
- compute.disks.list
- compute.snapshots.list
- compute.snapshots.getIamPolicy
- aiplatform.datasets.list
- spanner.instances.getIamPolicy
- spanner.databases.getIamPolicy
- bigtable.instances.getIamPolicy
- redis.instances.list
- redis.clusters.list
- memorystore.instances.list
- alloydb.clusters.list
- alloydb.instances.list
- resourcemanager.projects.getIamPolicy
- resourcemanager.folders.getIamPolicy
- resourcemanager.organizations.getIamPolicy
- iam.roles.get
- iam.denypolicies.list
```

Google has no read-only scope for some of these APIs, so the token has the scope `cloud-platform`. The role is what limits it. Google does not allow every permission in every custom role; `gcloud iam list-testable-permissions` shows what a resource accepts.

### With gcloud, for one project

```sh
PROJECT=YOUR-PROJECT
gcloud iam roles create datactlInventory --project="$PROJECT" --file=datactl-role.yaml
gcloud iam service-accounts create datactl-inventory --project="$PROJECT"
gcloud projects add-iam-policy-binding "$PROJECT" \
  --member="serviceAccount:datactl-inventory@$PROJECT.iam.gserviceaccount.com" --role="projects/$PROJECT/roles/datactlInventory"
gcloud services enable cloudresourcemanager.googleapis.com iam.googleapis.com --project="$PROJECT"
```

For a folder or an organisation, create the role in the organisation (`--organization=ID`) and bind it there with `gcloud resource-manager folders add-iam-policy-binding` or `gcloud organizations add-iam-policy-binding`. Folders and organisations cannot hold custom roles of their own.

### With Terraform

```hcl
resource "google_project_iam_custom_role" "datactl" {
  project     = var.project_id
  role_id     = "datactlInventory"
  title       = "datactl inventory reader"
  permissions = [
    "resourcemanager.projects.get",
    "resourcemanager.projects.list",
    "resourcemanager.folders.get",
    "resourcemanager.folders.list",
    "storage.buckets.list",
    "storage.buckets.getIamPolicy",
    "cloudsql.instances.list",
    "bigquery.datasets.get",
    "spanner.instances.list",
    "spanner.databases.list",
    "datastore.databases.list",
    "bigtable.instances.list",
    "pubsub.topics.list",
    "pubsub.topics.getIamPolicy",
    "pubsub.subscriptions.list",
    "file.instances.list",
    "compute.disks.list",
    "compute.snapshots.list",
    "compute.snapshots.getIamPolicy",
    "aiplatform.datasets.list",
    "spanner.instances.getIamPolicy",
    "spanner.databases.getIamPolicy",
    "bigtable.instances.getIamPolicy",
    "redis.instances.list",
    "redis.clusters.list",
    "memorystore.instances.list",
    "alloydb.clusters.list",
    "alloydb.instances.list",
    "resourcemanager.projects.getIamPolicy",
    "resourcemanager.folders.getIamPolicy",
    "resourcemanager.organizations.getIamPolicy",
    "iam.roles.get",
    "iam.denypolicies.list",
  ]
}

resource "google_service_account" "datactl" {
  project    = var.project_id
  account_id = "datactl-inventory"
}

resource "google_project_iam_member" "datactl" {
  project = var.project_id
  role    = google_project_iam_custom_role.datactl.id
  member  = "serviceAccount:${google_service_account.datactl.email}"
}
```

### The source

Add a source of kind `gcp_project` with `scope` and `project_id`, `folder_id` or `organization_id`, and a `credential_mode`: `workload_identity_federation` (preferred), `metadata_server` where datactl runs in Google Cloud, or `service_account_key`. Then check it. The check asks Google which permissions of the manifest are missing and whether the identity holds some that change or read content. Google cannot list everything an identity holds, so the second part asks about a chosen list.

## Coverage, proposals and changes

The same as for AWS: see [the AWS page](aws.md#coverage-proposals-and-changes).

## Cost and load

The list and policy calls are not charged, except Cloud Storage requests (bucket list and bucket policy are Class A and B operations; see the price list). One scan sends about eleven lists per project and one or two requests per bucket, dataset, topic and snapshot. Google limits requests per minute; a refused request is tried again. The budget of the source defaults to 20 requests per second.

## Network

The API hosts below `googleapis.com` of the services above, the token hosts of the credential mode, and `metadata.google.internal` for `metadata_server`.

## Removal

`GET /api/v1/sources/{id}/leaving` lists the steps.

```sh
gcloud projects remove-iam-policy-binding "$PROJECT" \
  --member="serviceAccount:datactl-inventory@$PROJECT.iam.gserviceaccount.com" --role="projects/$PROJECT/roles/datactlInventory"
gcloud iam roles delete datactlInventory --project="$PROJECT"
gcloud iam service-accounts delete "datactl-inventory@$PROJECT.iam.gserviceaccount.com"
```

## Not proven

Nothing here was tried against a real Google Cloud project. The connector was built from the Google Cloud documentation, whose pages and dates are named in the documentation of `internal/connector/gcpproject`, and tested against a stand-in written from it.
