# Azure Blob Storage and Data Lake Storage Gen2

Connector kind: `azureblob`. It reads storage accounts of Azure Blob Storage, with or without the hierarchical namespace (Data Lake Storage Gen2). It only reads. Nothing is written, deleted or reconfigured, and the connector never changes a role assignment, ACL, policy or setting.

It speaks the public REST protocols itself over the egress policy of the source. No Azure SDK is linked, and nothing is read from the environment, from `~/.azure`, from managed identity environment variables or from any default credential chain: the operator chooses one credential mode.

## What has been tested

| What | Against | Result |
|---|---|---|
| Wire format of the Blob service, paging, resume, ranged reads pinned to an ETag, a replaced blob, a deleted blob, SharedKey signing, account SAS, public access level, stored access policies, service properties | Azurite 3.35.0 in a container (`mcr.microsoft.com/azure-storage/azurite`, pinned by digest), build tag `connectors` | passes |
| Everything else in this page: errors, throttling with `Retry-After`, expired tokens, permission loss, changed and cut reads, archived blobs, customer-provided keys, soft delete, versions, role and deny assignments, Data Lake ACLs, token services (secret, certificate, federated token file, managed identity) | `httptest` servers written from the public REST documentation | passes |

**Nothing has run against a real Azure account.** What the emulator cannot prove, and what is therefore documented behaviour only: authorisation with Microsoft Entra ID (Azurite accepts the request shape but does not evaluate roles), role assignments, deny assignments, the Resource Manager reads, the Data Lake (dfs) endpoint, hierarchical namespace folders, archive tier, customer-provided keys, soft delete, versioning, firewall and private endpoint behaviour, throttling, and how Azure answers a missing blob to a conditional read. Azurite also answers an invalid SAS on a public container with the blob (Azure rejects it), which the tests work around.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `account` | from endpoint | Storage account name, 3 to 24 lower-case letters and digits. Optional when the endpoint host starts with it. |
| `endpoint` | `https://<account>.blob.core.windows.net` | Blob endpoint. Set it for a private endpoint, a custom domain or an emulator; a path (`/devstoreaccount1`) is kept. |
| `dfs_endpoint` | derived | Data Lake endpoint for file and folder ACLs. Derived from `account` unless `endpoint` is custom. |
| `cloud` | `public` | `public`, `usgov` or `china`: host suffixes, token authority and Resource Manager host. |
| `allow_plaintext_endpoint` | `false` | `true` declares that the endpoints are an emulator or private store on a trusted network and permits `http`. Without it, any `http` URL in the settings is refused, so no credential is ever sent in clear text. |
| `ca_file` | system roots | PEM bundle on the server, in a directory set aside for secrets. Refused with `managed_identity` and `workload_identity`. |
| `credential_mode` | required | `account_key`, `sas`, `service_principal_secret`, `service_principal_certificate`, `workload_identity` or `managed_identity`. There is no default chain. |
| `account_key` | secret | Base64 key. Resolved for each request signature and never kept. |
| `sas_token` | secret | Query string of an account, service or user delegation SAS. Resolved for each request. |
| `tenant_id`, `client_id` | | Directory and application IDs of a service principal or workload identity; `client_id` also names a user-assigned managed identity. |
| `client_secret` | secret | Secret of the service principal. |
| `client_certificate` | secret | PEM text with the private key (PKCS#8 or PKCS#1, no passphrase) and the certificate. The assertion is signed in process; the key is never written anywhere. |
| `federated_token_file` | | Absolute path on the server of the projected service account token, in a directory set aside for secrets (on AKS add `/var/run/secrets/azure/tokens` to `secrets.dirs`). Read again at every token refresh. |
| `authority_host` | cloud default | Token service. |
| `containers` | all | Comma separated names. Empty lists every container that the credential can list. |
| `subscription_id`, `resource_group` | off | Together they turn on the Resource Manager reads: account settings, role assignments, deny assignments and the caller's own permissions. They need a token credential. |
| `management_endpoint` | cloud default | Resource Manager host. |
| `list_versions`, `list_deleted`, `list_snapshots` | `false` | Also list versions, soft-deleted blobs and snapshots. |
| `folder_depth` | `0` | Report name prefixes down to this depth as folders on accounts without a hierarchical namespace. |
| `owner_metadata_key` | | Blob metadata key that names the data owner. Read from the listing, at no request of its own. |
| `max_acl_reads` | `1000` | Upper bound of Data Lake ACL reads (one request each) per access read. |
| `page_size` | `1000` | Blobs per listing page, at most 5000. |

## Network

`Endpoints()` returns exactly these destinations, and the worker allows nothing else for the source:

| Case | Destinations |
|---|---|
| Blob service | host and port of the blob endpoint |
| Hierarchical namespace ACLs | host and port of the Data Lake endpoint, derived or `dfs_endpoint` |
| Service principal, workload identity | the authority host (`login.microsoftonline.com`, `.us` or `login.chinacloudapi.cn`) |
| Managed identity | `169.254.169.254:80` (the instance metadata service; the App Service identity endpoint is not supported) |
| Management plane | `management.azure.com`, or the host of the cloud, only with `subscription_id` |

Redirects are not followed. A destination that is not listed fails before a connection is made. Every attempt, allowed or refused, reaches the egress record. Check reports the TLS version it saw, and warns when a source runs over `http`.

`Endpoints()` reads no file and no environment variable.

## What the source uses of the server

See [secrets](../secrets.md#files-folders-and-the-identity-of-the-server).

| Setting | Who decides |
|---|---|
| `credential_mode` = `managed_identity` or `workload_identity` | The identity of the server. Administrators (`settings.manage`) of the organisation that runs it, and nobody else. |
| `federated_token_file` | A file that signs datactl in: administrators, within the directories for secrets. |
| `ca_file` | Everybody who may configure the source, within the directories for secrets. |

In the two identity modes a token goes only to the hosts of the chosen `cloud`: `<account>.blob.<suffix>`, `<account>.dfs.<suffix>`, the login host and the Resource Manager host, all `https` on port 443. A custom endpoint, Data Lake or management URL, another authority, plain `http` or a `ca_file` is refused when the source is saved and when it is opened, before a token is asked for. Private endpoints work through private DNS of the standard names.

## Least-privilege setup

All commands run with an account that may create applications and role assignments. Replace the names in capitals.

### Reading data: a service principal with a secret

```sh
az ad app create --display-name datactl-scan --query appId -o tsv        # APPID
az ad sp create --id APPID
az ad app credential reset --id APPID --display-name datactl --years 1   # prints the secret once
SCOPE=$(az storage account show --name ACCOUNT --resource-group RG --query id -o tsv)
az role assignment create --assignee APPID --role "Storage Blob Data Reader" --scope "$SCOPE"
```

To read one container only, use `--scope "$SCOPE/blobServices/default/containers/CONTAINER"` and list that container in `containers`. A credential that cannot list containers needs `containers` anyway.

`Storage Blob Data Reader` carries the data actions `Microsoft.Storage/storageAccounts/blobServices/containers/read` and `.../containers/blobs/read`. They cover listing, reading ranges and the container properties and ACL. Leave the role out for a metadata-only source; Check then reports `sample` as missing.

### Reading who can reach the data (optional)

```sh
az role assignment create --assignee APPID --role "Reader" --scope "$SCOPE"
```

Set `subscription_id` and `resource_group`. `Reader` carries `Microsoft.Storage/storageAccounts/read`, `Microsoft.Authorization/roleAssignments/read`, `.../denyAssignments/read`, `.../roleDefinitions/read` and `.../permissions/read`. Without it, account settings are reported as `unknown: management plane not configured` and Check says that excess privileges are unknown.

### Other credentials

Certificate instead of a secret:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -subj "/CN=datactl-scan" -days 365
az ad app credential reset --id APPID --cert @cert.pem --append
cat key.pem cert.pem                      # the value of the client_certificate secret
```

Workload identity (a Kubernetes service account token or an OIDC runner):

```sh
az ad app federated-credential create --id APPID --parameters '{"name":"datactl","issuer":"ISSUER","subject":"SUBJECT","audiences":["api://AzureADTokenExchange"]}'
```

Set `federated_token_file` to the projected token. No secret is stored.

Managed identity of the machine that runs the worker:

```sh
az identity create --name datactl-scan --resource-group RG --query principalId -o tsv   # PRINCIPAL
az vm identity assign --name VM --resource-group RG --identities datactl-scan
az role assignment create --assignee-object-id PRINCIPAL --assignee-principal-type ServicePrincipal --role "Storage Blob Data Reader" --scope "$SCOPE"
```

Set `client_id` to the client ID of a user-assigned identity.

Shared access signature, read and list only (a user delegation SAS needs the role above to make; it ends when the delegation keys are revoked):

```sh
az storage container generate-sas --account-name ACCOUNT --name CONTAINER --permissions rl --expiry 2027-01-01T00:00Z --https-only --auth-mode login --as-user
```

Azurite refuses to let a SAS read container ACLs, and the Blob service reference authorises that call for shared key and Microsoft Entra ID; expect stored access policies to be reported as a gap with a SAS. Check shows the permission letters, the expiry and every letter beyond `r`, `l` and `t`.

Account key: `az storage account keys list --account-name ACCOUNT --resource-group RG`. It gives full control over the account and bypasses roles, deny assignments and ACLs. Check always reports it as beyond the manifest. Prefer a token credential.

## What is read

| Operation | Requests |
|---|---|
| Check | account properties, list containers or list blobs per named container (at most 20), a one-byte read of the first readable blob of each, and with management: the caller's permissions |
| Discover | list containers (5000 per page); per container the listing in pages of `page_size`; once per run: service properties and, with management, account, blob service, lifecycle policy and replication |
| Read | one ranged `GET`, pinned to the listed ETag (`If-Match`), version ID or snapshot |
| Access | per container: container ACL (stored access policies); with management: role assignments (two listings), deny assignments and one role definition per distinct role; on hierarchical accounts: list paths (5000 per page) and one ACL read per path up to `max_acl_reads` |

Object states: `present`; `unsupported` for blobs in the archive tier (rehydrate first; the note names the rehydration state); `encrypted` for blobs encrypted with a customer-provided key (`ErrKeyUnavailable`, which also matches `connector.ErrDenied`, when a read is tried); `deleted` for soft-deleted blobs when `list_deleted` is on; `denied` for a container whose listing is refused; `throttled` when the service kept refusing for load. A credential that the service rejects is `ErrCredential` and is never reported as a missing permission, and a refused read is never reported as a missing blob.

Protection settings, for the container and the account: public access level, immutability policy, legal hold, immutable storage with versioning, default encryption scope, soft delete of blobs and containers, versioning, change feed, lifecycle policy, object replication, encryption key source (platform or customer-managed key with its Key Vault reference), infrastructure encryption, public network access, network default action, whether public access and shared key authorisation are allowed, minimum TLS version, and the hierarchical namespace. Blobs carry their encryption, immutability policy and legal hold. Everything that needs the management plane is `unknown: ...` without it, with the reason; a value is never guessed to be off.

Stable IDs are `azblob://account/container/name`, with `?versionid=` or `?snapshot=` for noncurrent versions and snapshots. Folders of hierarchical namespace accounts are the real folder blobs and carry no trailing slash; folders made by `folder_depth` end in `/`. `%`, `?`, `#` and control characters in names are percent-escaped in the ID. Revisions are `etag:`, `version:` or `snapshot:` followed by the value.

### Who can reach the data

| Source | Reported as |
|---|---|
| Public access level of a container | grant to `azure:anonymous`: `blob` gives read, `container` gives list and read. Switched off when the account forbids public access; open (`unknown:`) when that setting was not read. |
| Stored access policies | a principal per policy ("SAS tokens bound to ...") with the permission letters, expiry and the condition that a SAS must name the policy |
| Account key | grant to `azure:shared-key`, all actions, bypassing roles and ACLs; not reported when the account forbids shared key authorisation |
| SAS tokens | one grant to `azure:sas`, always conditional: issued tokens cannot be listed |
| Role assignments (management) | grants per container from assignments at the account, above it or on a container, with the data actions of the role (including wildcards and `notDataActions`). Roles that can list the account keys also give the key bypass, conditional on shared key being allowed. ABAC conditions are kept as text and leave the answer open. |
| Deny assignments (management) | grants with effect `deny`; exclusions are kept (the principal is "everyone except ..."). |
| Data Lake ACLs | per entry of each file and folder: owner, owning group, named users and groups, other, the mask applied to the entries it limits, default ACLs as an attribute, and whether the execute right exists on every folder above (`traverse`: `ok`, `missing` or `unknown` where group membership decides). |

The evaluator knows the rules that Azure applies on top of these facts (`azureRules` in `internal/access`): an ACL grants on its own object only, the owner is judged by the owner entry alone, other never applies to the owner, to named entries or to members of the owning group, and an explicit denial wins. Identities are Microsoft Entra object IDs. Group membership comes from Microsoft Graph, which the connector does not read; it says so.

### Readers that cannot be named

The account key (while shared key authorisation is allowed) is shown as a group "anyone who holds an account key", SAS tokens and stored access policies likewise, all with `members=unknown` and `outside`: whoever holds them reads, and they need not belong to the organisation. Shared key that is allowed carries no condition. An account on which `allowSharedKeyAccess` was never set allows it. Entra groups (Microsoft Graph is not read) are groups with `members=unknown`; a group of another tenant (`ForeignGroup`) is also `outside`, as is anonymous access.

## Load and cost

Azure bills storage transactions. A listing page is one "list and create container" operation per call; reads are read operations. Counts per run: about one request per 5000 names per container for listing, 1 per container for ACLs and about ten for the account with the management plane. Content reads are ranged and bounded by the plan, so the bytes follow the sampling plan and not the blob sizes. Data Lake ACL reads cost one request per file or folder and are capped by `max_acl_reads`; each path that remains is reported as not read (a gap). The connector does not estimate prices.

Throttling: answers 429 and 503, `ServerBusy` and connection failures are retried up to six times with exponential backoff, jitter and the server's `Retry-After` (at most 60 seconds). If the service keeps refusing, the container is reported as `throttled`, the run ends with `ErrThrottled` and the resume point stays valid. The budget sets concurrency (default 4), request rate (default 50 per second) and the byte rate of content reads. Memory is bounded by the page size.

## Limits

- Role assignments are read for the storage account and the scopes above it. Assignments at other scopes (for example a blob prefix with ABAC) are reached only through their conditions.
- Group membership (Microsoft Graph), Azure Policy, ABAC conditions, firewall rules and private endpoint rules are not evaluated.
- An ACL entry that names a group applies to its members; the answer for a person depends on Graph membership and is reported as open where it matters.
- Default ACLs are recorded, not applied: they affect new children only.
- Excess detection for token credentials needs the management plane. For an account key it is always reported; for a SAS the permission letters are the answer.
- Soft-deleted containers are not listed. The change feed and storage analytics logs are not read.
- Blobs named with characters that XML 1.0 cannot carry come back percent-encoded and are decoded.
- The Data Lake listing is recursive and sorted by name; a very deep tree costs one request per path for ACLs.

## Failures

| What Check or a run says | Meaning |
|---|---|
| `ErrCredential` (`AuthenticationFailed`, 401) | The credential was rejected: wrong, expired or revoked. A rejected bearer token is renewed once first. |
| `connector.ErrDenied` (`AuthorizationPermissionMismatch`, `AuthorizationFailure`) | The identity lacks a role, or a firewall refuses the worker. Check lists what is missing by operation. |
| `ErrThrottled` | The service kept refusing for load after the retries. |
| `ErrArchived` | The blob is archived. Rehydrate it. |
| `ErrKeyUnavailable` | The blob uses a customer-provided key. |
| `ErrChanged` | The blob is no longer the listed revision (a failed `If-Match`, or another ETag in the answer). |
| `connector.ErrNotFound` | The blob or container is gone. |
| `connector.ErrIncomplete` | Something that concerns the whole account could not be read, such as the role assignments. Nothing is ended. A single container or path that refuses, or lies past the ACL budget, is a gap instead: what was known about it stays and is shown as unconfirmed. |

Errors name the operation and the service's error code only. Query strings, SAS tokens, signatures, keys, tokens and response messages never appear in errors, reports or logs; a test provokes failures in every mode and searches the output for them.

## Removing access

The connector never changes anything, so removing it means removing what you created. The leaving report of the source lists the exact steps for the credential mode in use: deleting the role assignments of the service principal, its secret or certificate or federated credential, the managed identity, rotating the account key or ending a SAS (delete its stored access policy, revoke the user delegation keys, or rotate the key it was signed with).
