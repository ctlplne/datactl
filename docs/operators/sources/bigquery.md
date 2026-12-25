# Google BigQuery

Connector kind: `bigquery`. It reads the datasets, tables, views, materialised views, snapshots, external and BigLake tables and Analytics Hub listings of one Google Cloud project, who can read them, and samples of rows. A scan changes nothing. A reviewed change removes one member from one IAM binding, or one entry from the access list of a dataset, with a second service account.

It speaks the public REST APIs over the egress policy of the source, with no Google client library.

## What has been tested

| What | Against | Result |
|---|---|---|
| Discovery with paging and resume, denied datasets, throttling, `tabledata.list`, nested records and JSON, policy tags, row access policies, queries for views with the byte cap, job history, `Check`, access facts, listings, the three changes and their reversal | A stand-in written here from the reference pages (`internal/connector/bigquery/fake_test.go`) | passes |
| Who can read a table | 120 random accounts, compared with a second evaluator written from the access control pages | passes |

**Nothing has run against a real Google account.** The stand-in does what the reference pages say. See [Limits](#limits) for what only a real project can show.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `project` | required | The project ID. |
| `datasets` | all | Comma separated dataset IDs. |
| `credential_mode` | required | `service_account_key`, `workload_identity_federation` or `metadata_server`. |
| `service_account_key` | secret | The JSON key file. |
| `audience`, `service_account_email`, `subject_token_file`, `subject_token_type` | | Workload identity federation. The token file is read at every sign-in. |
| `query_views` | `false` | Sample views, materialised and external tables with a query. Without it they are reported as unsupported. |
| `max_bytes_billed` | `1073741824` | The most bytes that one query may bill. A query above it fails without charge. |
| `activity_region` | | For example `region-eu`. Empty reads no activity. |
| `listing_location` | | The location of Analytics Hub exchanges, such as `eu`. Empty reads no listings. |
| `api_endpoint`, `resource_manager_endpoint`, `iam_endpoint`, `listing_endpoint`, `token_endpoint`, `sts_endpoint`, `iam_credentials_endpoint` | Google's hosts | Only `https` hosts below `googleapis.com`, for example private endpoints. |
| `change_user`, `change_service_account_key` | | The service account for reviewed changes and its key. |

## Network

The endpoints above, the token service of the chosen credential mode, and `metadata.google.internal` with `metadata_server`. Redirects are not followed.

## OAuth scopes

A scan asks for `cloud-platform.read-only`. Two reads do not accept it: what a role allows (`roles.get`) asks for the `iam` scope, and the Analytics Hub listings ask for the `bigquery` scope. Each uses a token of its own, only for that read. Only the service account for changes asks for `cloud-platform`. With workload identity federation and impersonation, the exchanged token needs the broad scope before the narrow one is asked for. A scope never adds a permission: the IAM roles below are the limit.

With `metadata_server`, the scopes of the machine must include the ones above.

## Least-privilege setup

```sh
gcloud iam service-accounts create datactl-scan --project PROJECT
SA=serviceAccount:datactl-scan@PROJECT.iam.gserviceaccount.com

# discover
gcloud projects add-iam-policy-binding PROJECT --member=$SA --role=roles/bigquery.metadataViewer

# permissions
gcloud iam roles create datactlReadAccess --project PROJECT --permissions=bigquery.datasets.getIamPolicy,bigquery.tables.getIamPolicy,bigquery.rowAccessPolicies.list,resourcemanager.projects.getIamPolicy,iam.roles.get,analyticshub.dataExchanges.list,analyticshub.listings.list
gcloud projects add-iam-policy-binding PROJECT --member=$SA --role=projects/PROJECT/roles/datactlReadAccess

# inherited rights: the same two read permissions on the folders and the organisation
# (resourcemanager.folders.get, resourcemanager.folders.getIamPolicy, resourcemanager.organizations.getIamPolicy)

# sample: on each dataset whose rows datactl should read
bq add-iam-policy-binding --member=$SA --role=roles/bigquery.dataViewer PROJECT:DATASET
# only with query_views or activity_region
gcloud projects add-iam-policy-binding PROJECT --member=$SA --role=roles/bigquery.jobUser
# only with activity_region
gcloud projects add-iam-policy-binding PROJECT --member=$SA --role=roles/bigquery.resourceViewer
```

`roles/bigquery.dataViewer` also shows rows to views and queries; give it only where rows should be sampled.

## What is read

- Metadata comes from `datasets.list`, `datasets.get`, `tables.list` and `tables.get`. None of them runs a query.
- Rows of tables and snapshots come from `tabledata.list`, which runs no query. A sample starts at a place that the object decides, so it is not always the first rows.
- A view, a materialised view and an external table are read with a query only with `query_views`. `LIMIT` does not lower the bytes billed; `max_bytes_billed` bounds them.
- `RECORD`, repeated and `JSON` values are opened into paths.
- A column with a policy tag is not asked for. The table is then shown as "masked at the source, not looked at", never as clean. A table with a row access policy, or whose policies cannot be listed, and a view, are never reported as completely read.

## Who can read what

datactl reads the IAM policy of the project and of its folders and organisation, the access list of every dataset, the IAM policy of every table, and the listings. What a role allows is read with `roles.get`, for predefined and custom roles; a role that cannot be read leaves the answer open. A role reads data when it holds `bigquery.tables.getData`. A condition leaves the answer open. `projectReaders`, `projectWriters` and `projectOwners` hold whoever has `roles/viewer`, `roles/editor` and `roles/owner`. Whoever may read an authorised view, or a view of an authorised dataset, can see through it what the view selects. Members of groups and domains are not read. The subscribers of a listing are an unknown reader outside.

A right that comes from a folder or the organisation is shown with its place and cannot be removed here.

Not evaluated: IAM deny policies, principal access boundaries, VPC Service Controls, who holds Fine-Grained Reader on a policy tag, the grantees of row access policies, routines, and the settings of data masking.

## Activity

With `activity_region`, add the [activity feed](../activity.md) `bigquery_jobs`. A query on `INFORMATION_SCHEMA.JOBS_BY_PROJECT` lists who queried which table, one event for each job and table, at most 7 days and 50,000 rows for each reading. It sees queries of this project only; a query of another project on these tables is in that project's history. Answers from the cache name no table. An hour is kept back.

## Reviewed changes

```sh
gcloud iam service-accounts create datactl-change --project PROJECT
gcloud iam roles create datactlChange --project PROJECT --permissions=resourcemanager.projects.getIamPolicy,resourcemanager.projects.setIamPolicy,bigquery.datasets.get,bigquery.datasets.getIamPolicy,bigquery.datasets.update,bigquery.datasets.setIamPolicy,bigquery.tables.getIamPolicy,bigquery.tables.setIamPolicy
gcloud projects add-iam-policy-binding PROJECT --member=serviceAccount:datactl-change@PROJECT.iam.gserviceaccount.com --role=projects/PROJECT/roles/datactlChange
```

| Change | How |
|---|---|
| One member from one binding of the project or of a table | `getIamPolicy`, `setIamPolicy` with the etag of what was read, `getIamPolicy` again |
| One entry of the access list of a dataset | `datasets.get`, `datasets.patch` with `If-Match`, `datasets.get` again |

The rest of the policy is written back as it was read. If anything changed in between, the service refuses (`connector.ErrConflict`). The way back adds the same member, role and condition, or the same entry. A lost answer is `connector.ErrUncertain`, and datactl looks before it sends anything again. Grants of folders, the organisation, authorised views and listings are not changed here.

## Load and cost

Metadata and `tabledata.list` bill no query bytes. A scan makes a few requests for each dataset and, for each table, one to discover it, one for its IAM policy, and one to three to sample it. Queries happen only with `query_views` and `activity_region`, each capped by `max_bytes_billed`. The load budget bounds requests at the same time (default 4) and per second (default 20).

## Errors

| Error | Meaning |
|---|---|
| `ErrCredential` | The key or token was rejected. |
| `connector.ErrDenied` | A permission is missing. |
| `connector.ErrNotFound` | The object is gone. |
| `ErrThrottled` | The service kept refusing for load. |
| `ErrBytesBilled` | A query would bill more than `max_bytes_billed`. |
| `connector.ErrIncomplete` | A part of the permissions could not be read. |

No error repeats the message of the service.

## Limits

- No delta: BigQuery has no change feed of its catalogue, so every scan lists again.
- One project for each source. Time travel is noted on the dataset; earlier versions are not listed.
- Only a real project can show: whether the field names of an authorised dataset entry are those that are read here; how `tabledata.list` behaves with row access policies and policy tags; the reasons of error answers; that `datasets.patch` honours `If-Match` with `412`; and whether `roles.get` answers for every role that appears in a policy.

## Removing access

The source page in datactl gives the exact commands: the change account first, then the key, the roles and the service account that scanned.
