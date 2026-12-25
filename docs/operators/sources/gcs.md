# Google Cloud Storage

Connector kind: `gcs`. It reads Google Cloud Storage buckets, folders, managed folders, objects and their generations, the protection settings of each bucket and who can reach them. It only reads. Nothing is written, deleted or reconfigured, and the connector never changes an IAM policy, ACL or setting.

It speaks the public JSON API over the egress policy of the source, with no Google client library and no gRPC. Nothing is read from the environment, from application default credentials, from `~/.config/gcloud` or from the metadata server unless the operator chose that mode.

## What has been tested

| What | Against | Result |
|---|---|---|
| Listing, bucket settings, ranged reads, a generation that was overwritten, a deleted object, the service account key flow with a token endpoint | fake-gcs-server 1.52.2 in a container (`fsouza/fake-gcs-server`, pinned by digest), build tag `connectors` | passes |
| Everything else in this page: paging and resume, errors, throttling with `Retry-After` (including 403 `rateLimitExceeded`), expired tokens, permission loss, cut reads, customer-supplied keys, versions, soft delete, folders, managed folders, IAM with conditions, ACLs, project IAM, HMAC keys, `testIamPermissions`, workload identity federation with and without impersonation, the metadata server | `httptest` servers written from the public JSON API reference | passes |

**Nothing has run against a real Google account.** What the emulator cannot prove, and what is documented behaviour only: IAM and ACL enforcement and reads (fake-gcs-server answers 404 for bucket IAM and does not evaluate policies), conditions, public access prevention, managed folders, hierarchical namespace folders, soft delete, `testIamPermissions`, throttling, the shape of Google's error reasons for customer-supplied and Cloud KMS key problems, and the token services (STS, IAM Credentials and the metadata server are exercised against fakes). fake-gcs-server also cuts a listing at `maxResults` without a `nextPageToken`, so paging is proven only against the `httptest` fake.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `project` | | Project ID. Needed to list buckets, HMAC keys and project IAM; not needed when `buckets` is set. |
| `buckets` | all of the project | Comma separated bucket names. |
| `endpoint` | `https://storage.googleapis.com` | Set it for a private endpoint, `restricted.googleapis.com` or an emulator. |
| `allow_plaintext_endpoint` | `false` | `true` declares that the endpoints are an emulator or private store on a trusted network and permits `http`. Without it, any `http` URL in the settings is refused, so no credential is ever sent in clear text. |
| `ca_file` | system roots | PEM bundle on the server, in a directory set aside for secrets. Refused with `metadata_server` and `workload_identity_federation`. |
| `credential_mode` | required | `service_account_key`, `workload_identity_federation` or `metadata_server`. There is no default chain. |
| `service_account_key` | secret | The JSON key file. Only `client_email`, `private_key_id` and `private_key` are used, resolved at each token fetch and not kept. |
| `token_endpoint` | `https://oauth2.googleapis.com/token` | The `token_uri` inside a key file is ignored so that the allowed destinations are known before the key is opened. |
| `audience` | | Federation: the full resource name of the pool provider, `//iam.googleapis.com/projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER`. |
| `service_account_email` | | Federation, optional: the service account to impersonate. Without it the federated token is used directly. |
| `subject_token_file` | | Federation: absolute path on the server of the projected token, in a directory set aside for secrets. Read at every token fetch. |
| `subject_token_format` | `text` | `text`: the file is the token. `json`: the token is a field of a JSON document. |
| `subject_token_field` | | The field that holds the token, for `json`. |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt` | Type that STS is told. |
| `sts_endpoint` | `https://sts.googleapis.com/v1/token` | A host outside `googleapis.com` must be allowed by the operator of the server (`secrets.token_services`). |
| `iam_credentials_endpoint` | `https://iamcredentials.googleapis.com` | Used for impersonation. The same rule applies. |
| `project_iam` | `false` | Read the IAM policy of the project through Cloud Resource Manager. |
| `resource_manager_endpoint` | `https://cloudresourcemanager.googleapis.com` | |
| `hmac_keys` | `false` | List the HMAC keys of the project as identities. |
| `list_versions`, `list_soft_deleted` | `false` | Also list noncurrent generations and soft-deleted objects. |
| `folder_depth` | `0` | Report name prefixes down to this depth as folders on buckets without a hierarchical namespace. |
| `owner_metadata_key` | | Custom metadata key that names the data owner. Read from the listing at no request of its own. |
| `max_acl_objects` | `100000` | Per bucket, how many objects have their ACL read while uniform bucket-level access is off. |
| `page_size` | `1000` | Objects per listing page, at most 1000. |

## Network

`Endpoints()` returns exactly these destinations, and the worker allows nothing else for the source:

| Case | Destinations |
|---|---|
| Storage | host and port of `endpoint` |
| Service account key | host of `token_endpoint` (`oauth2.googleapis.com`) |
| Federation | `sts_endpoint`, and `iam_credentials_endpoint` when a service account is named |
| Metadata server | `metadata.google.internal:80` |
| Project IAM | `cloudresourcemanager.googleapis.com` |

Redirects are not followed. A destination that is not listed fails before a connection is made, and every attempt reaches the egress record.

`Endpoints()` reads no file and no environment variable: what it lists is what the settings say.

## What the source uses of the server

See [secrets](../secrets.md#files-folders-and-the-identity-of-the-server).

| Setting | Who decides |
|---|---|
| `credential_mode` = `metadata_server` | The identity of the server. Administrators (`settings.manage`) of the organisation that runs it, and nobody else. |
| `subject_token_file` | A file that signs datactl in: administrators, within the directories for secrets. |
| `ca_file` | Everybody who may configure the source, within the directories for secrets. |
| `sts_endpoint`, `iam_credentials_endpoint` outside `googleapis.com` | The operator of the server, by listing `host:port` under `secrets.token_services` (or `DATACTL_SECRETS_TOKEN_SERVICES`). |

With `metadata_server` and `workload_identity_federation`, `endpoint` and `resource_manager_endpoint` must be `https` hosts below `googleapis.com` on port 443 (`storage.googleapis.com`, `restricted.googleapis.com`, `private.googleapis.com`, regional endpoints). A custom endpoint, plain `http`, another port or a `ca_file` is refused when the source is saved and when it is opened, before any token is asked for, so a token of the server's identity cannot be sent anywhere else. Google Cloud is one cloud here: other universe domains are not supported.

## Least-privilege setup

Replace the names in capitals.

```sh
gcloud iam service-accounts create datactl-scan --project PROJECT --display-name "datactl scan"
SA=datactl-scan@PROJECT.iam.gserviceaccount.com

# What the scan reads about each bucket: settings, listing, folders and who can reach them.
gcloud iam roles create datactlBucketReader --project PROJECT --title "datactl bucket reader" \
  --permissions storage.buckets.get,storage.objects.list,storage.folders.list,storage.managedFolders.list
gcloud storage buckets add-iam-policy-binding gs://BUCKET --member="serviceAccount:$SA" --role="projects/PROJECT/roles/datactlBucketReader"

# Content, for sampling. Leave it out for a metadata-only source.
gcloud storage buckets add-iam-policy-binding gs://BUCKET --member="serviceAccount:$SA" --role=roles/storage.objectViewer

# Listing the buckets of the project. Skip it and name the buckets instead.
gcloud iam roles create datactlProjectLister --project PROJECT --title "datactl bucket lister" --permissions storage.buckets.list,storage.hmacKeys.list
gcloud projects add-iam-policy-binding PROJECT --member="serviceAccount:$SA" --role="projects/PROJECT/roles/datactlProjectLister"
```

Who can reach the data (optional): add `storage.buckets.getIamPolicy`, `storage.managedFolders.getIamPolicy` and, for buckets that still use ACLs, `storage.objects.getIamPolicy` to the custom role:

```sh
gcloud iam roles update datactlBucketReader --project PROJECT \
  --add-permissions storage.buckets.getIamPolicy,storage.managedFolders.getIamPolicy,storage.objects.getIamPolicy
```

Project IAM (optional, with `project_iam`): `resourcemanager.projects.getIamPolicy`, for example the role `roles/browser` is too wide; use a custom role with that one permission.

### Credentials

Service account key (stored as the secret `service_account_key`):

```sh
gcloud iam service-accounts keys create key.json --iam-account "$SA"
```

Workload identity federation (nothing secret is stored):

```sh
gcloud iam workload-identity-pools create ci-pool --location=global --project PROJECT
gcloud iam workload-identity-pools providers create-oidc gh --workload-identity-pool=ci-pool --location=global --project PROJECT \
  --issuer-uri=ISSUER --attribute-mapping="google.subject=assertion.sub"
gcloud iam service-accounts add-iam-policy-binding "$SA" --role=roles/iam.workloadIdentityUser \
  --member="principal://iam.googleapis.com/projects/NUMBER/locations/global/workloadIdentityPools/ci-pool/subject/SUBJECT"
```

The credential configuration file that `gcloud iam workload-identity-pools create-cred-config` writes is not accepted: it is a program in disguise, since it can name any URL, file or executable for datactl to use. Put its parts into the settings:

| Field of the credential configuration | Setting |
|---|---|
| `audience` | `audience` |
| `subject_token_type` | `subject_token_type` |
| `token_url` | `sts_endpoint` (leave the default for Google) |
| `service_account_impersonation_url` | `service_account_email`: the address between `serviceAccounts/` and `:generateAccessToken` |
| `credential_source.file` | `subject_token_file`: copy or mount the token into a directory for secrets |
| `credential_source.format.type`, `.subject_token_field_name` | `subject_token_format`, `subject_token_field` |
| `credential_source.url`, `.executable`, `.environment_id` | not supported: have the platform write the token to a file |

The token is exchanged at STS and, when a service account is named, impersonated with the read-only storage scope. Without impersonation the federated token carries the broad `cloud-platform` scope that STS issues. The connector still only reads.

Metadata server (a machine or GKE node that runs as the service account): attach the service account with `gcloud compute instances set-service-account`; set `credential_mode` to `metadata_server`. The token request asks for the read-only storage scope.

Scopes: the token asks for `devstorage.read_only`, and for `cloud-platform.read-only` only to read project IAM.

## What is read

| Operation | Requests |
|---|---|
| Check | token, list buckets or get named buckets (at most 20 are probed), list five objects and read one byte of the first readable object of each, `testIamPermissions` once per bucket |
| Discover | list buckets (1000 per page); per bucket: managed folders (1000 per page), folders on a hierarchical namespace bucket, objects (`page_size` per page), and soft-deleted objects when asked |
| Read | one ranged `GET`, pinned to the listed generation: `ifGenerationMatch` for the live object, `generation` for a noncurrent or soft-deleted one. The request asks for the stored bytes (`Accept-Encoding: gzip`), so transcoding never changes ranges. |
| Access | per bucket: IAM policy (version 3), managed folder policies (one each), and with uniform bucket-level access off the bucket ACL and a listing with object ACLs inline; project IAM and HMAC keys when asked |

Object states: `present`; `encrypted` for objects with a customer-supplied key (a read returns `ErrKeyUnavailable`, which also matches `connector.ErrDenied`; a Cloud KMS key that the credential cannot use is the same); `deleted` for soft-deleted objects; `denied` for a bucket whose listing is refused; `throttled`. The `ARCHIVE` storage class is readable at once, so it is `present` with the class as an attribute. A rejected credential is `ErrCredential` and is never a missing permission; a refused read is never a missing object, and a 403 whose reason is a rate limit is throttling.

Protection facts of a bucket: default encryption (Google-managed or the Cloud KMS key), versioning, retention policy and whether it is locked, lifecycle rule count, soft delete window, uniform bucket-level access, public access prevention, location and location type with replication (dual-region, multi-region and RPO), hierarchical namespace, access logging, IP filter, autoclass, and the number of managed folders. Object facts: encryption, retention, holds and storage class. A fact the API did not return is `unknown: ...` or `unsupported: ...`, never off. VPC Service Controls and organisation policies are set above the bucket and are not read; the facts say so.

Stable IDs are `gs://bucket/name`, with `?generation=N` for noncurrent and soft-deleted generations. Folders of hierarchical namespace buckets and managed folders end in `/`. `%`, `?`, `#` and control characters in names are percent-escaped in the ID. Revisions are `generation:N` for the live object and `version:N` for another generation.

### Who can reach the data

| Source | Reported as |
|---|---|
| Bucket IAM | one grant per role and member, with the actions of the role, on the bucket and everything in it. |
| Managed folder IAM | grants on the bucket limited to the folder's prefix. |
| Project IAM (`project_iam`) | the same grants on every bucket of the project, and memberships for `projectOwner:`, `projectEditor:` and `projectViewer:` from the project's owner, editor and viewer bindings, which legacy bucket roles refer to. |
| Bucket and object ACLs | only while uniform bucket-level access is off; a bucket ACL gives list, write and delete (owner also admin), an object ACL gives read (owner also admin). The default object ACL is reported conditionally, because it applies to objects created from now on. |
| Public access | `allUsers` is anonymous, `allAuthenticatedUsers` is "everyone with a Google account". Not reported when public access prevention is `enforced`; conditional when it is `inherited` because the organisation policy is not read. |
| HMAC keys (`hmac_keys`) | an identity per key with a membership in its service account; an inactive key is a disabled identity. |

IAM conditions are kept as text and leave the answer open; a role that the connector does not know (custom roles, unlisted predefined roles) is reported with every action and an open condition, because unknown is never clean. The evaluator knows what remains (`gcsRules` in `internal/access`): bucket and managed folder bindings cover the objects they name, an object ACL covers its own object only, and an explicit denial wins. Google group membership is not expanded.

### Readers that cannot be named

A Google group, a Cloud Identity domain, a `principalSet://` and a `projectOwner:`, `projectEditor:` or `projectViewer:` group (unless `project_iam` is on) are shown as groups with `members=unknown`: they count as somebody who reads. `allUsers` is marked `outside`, `allAuthenticatedUsers` `outside` and `members=unknown`, and a `principalSet://` `outside`. Whether a Google group or a domain has people of another organisation cannot be told from here, so they are not marked `outside`.

A read of an object that is no longer live makes one more request (`objects.get` with `softDeleted=true`) to tell an object that the soft-delete policy holds from one that is gone.

## Load and cost

Counts per run: one list request per 1000 objects (a Class A operation), one request per bucket for settings and for IAM, one per managed folder, and about two for a whole check. Object ACLs come with the listing at no request of their own and are bounded by `max_acl_objects`; each object that remains is reported as not read (a gap). Reads are ranged and bounded by the plan. The connector does not estimate prices.

Throttling: 429, 503 and 403 `rateLimitExceeded` are retried up to six times with exponential backoff, jitter and `Retry-After` (at most 60 seconds). If the service keeps refusing, the bucket is `throttled` and the run ends with `ErrThrottled`; the resume point stays valid. The budget sets concurrency (default 4), request rate (default 50 per second) and the byte rate of reads. Memory is bounded by the page size, and by 20,000 managed folders per bucket.

## Limits

- Organisation and folder IAM, deny policies (IAM v2), VPC Service Controls, organisation policies and Google group membership are not read.
- Custom role permissions are not resolved; such roles are reported with every action under an open condition.
- Basic roles (`roles/owner`, `editor`, `viewer`) are mapped to the actions they give on storage, which Google may change.
- The hierarchical namespace listing returns folders first; managed folders are not listed for those buckets.
- Requester pays buckets need a billing project, which the connector does not send; their requests fail with an unexpected-answer error that names the service's reason.
- Soft-deleted objects are listed per bucket only when `list_soft_deleted` is on and the bucket has the policy.
- Object ACLs are read only for live objects.

## Failures

| What Check or a run says | Meaning |
|---|---|
| `ErrCredential` (401, `invalid_grant`) | The credential was rejected: wrong, expired, revoked or a clock that is off. A rejected token is renewed once first. |
| `connector.ErrDenied` | The identity lacks a permission, or VPC Service Controls refuse the worker. Check lists what is missing by operation from `testIamPermissions`. |
| `ErrThrottled` | The service kept refusing for load after the retries. |
| `ErrKeyUnavailable` | The object uses a customer-supplied key, or a Cloud KMS key that the credential cannot use. |
| `ErrChanged` | The object is no longer the listed generation. |
| `ErrSoftDeleted` | There is no live object and a soft-delete policy still holds the generation. It also matches `connector.ErrNotFound`. |
| `connector.ErrNotFound` | The service reports no such object or bucket. If the identity may not look up soft-deleted objects, the message says that whether one is held could not be read. |
| `connector.ErrIncomplete` | Something that concerns the whole project could not be read: the project IAM policy or the HMAC keys. Nothing is ended. A single bucket or object that cannot be read, including a managed folder name with a pattern character and objects past `max_acl_objects`, is a gap instead: what was known about it stays and is shown as unconfirmed. |

Errors name the operation and the service's error reason only. Tokens, keys, signed assertions and response messages never appear in errors, reports or logs; a test provokes failures in every path and searches the output for them.

## Removing access

The connector never changes anything, so removing it means removing what you created. The leaving report of the source lists the exact steps for the credential mode in use: deleting the key, removing the bindings of the service account on each bucket, managed folder and project, deleting the workload identity provider, and stopping a machine from running as the service account.
