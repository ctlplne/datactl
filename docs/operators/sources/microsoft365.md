# Microsoft 365: SharePoint, OneDrive, Teams and Exchange Online

Connector kind: `microsoft365`. It reads sites, libraries, files, lists, team channels and mailboxes through Microsoft Graph v1.0, works out who can read them and why, and can remove one sharing link or one direct grant through a reviewed change. Scanning writes nothing. No Microsoft SDK is linked, and no credential is taken from the environment.

## What has been tested

| What | Against | Result |
|---|---|---|
| Listing, paging, resume, delta tokens and their expiry, throttling, permission checks per application right, content reads, permissions, labels, reviewed changes and their observation through the product | a stand-in for Graph, the token service and the download host that is written from Microsoft's public documentation | passes |

**Nothing has run against a real Microsoft 365 tenant.** A stand-in proves that datactl does what the documentation says, not that Microsoft does. Before you rely on it, check on a pilot site:

- that the scanning application is shown **all** sharing permissions of an item, links and their recipients included (Microsoft documents that a caller who is not the owner may see only the permissions that apply to it);
- that a permission inherited from a folder has the same ID on the items below it;
- that "Everyone" and "Everyone except external users" are recognised (datactl looks for the claim names `c:0(.s|true` and `spo-grid-all-users`, which the Graph reference does not document; anything unrecognised is shown as a group with unknown members);
- that file downloads come from your `-my` and main SharePoint hosts and from no other host;
- that a removed link stops working and that the item's eTag in `If-Match` is accepted.

## Set up

Create one application that scans. Create a second one only if you want changes.

### In the Entra admin centre

1. **Identity > Applications > App registrations > New registration.** Name it `datactl-scan`, single tenant, no redirect address. Copy the **Application (client) ID** and the **Directory (tenant) ID**.
2. **Certificates & secrets.** Upload a certificate (preferred), add a federated credential for a workload, or add a client secret.
3. **API permissions > Add a permission > Microsoft Graph > Application permissions.** Add the permissions of the table below for what you turn on. Remove the delegated `User.Read` that is added by default.
4. **Grant admin consent** (Global Administrator or Privileged Role Administrator).

### By Azure CLI

```sh
az cloud set --name AzureCloud          # AzureUSGovernment or AzureChinaCloud for the other clouds
appId=$(az ad app create --display-name datactl-scan --sign-in-audience AzureADMyOrg --query appId -o tsv)
az ad sp create --id $appId
graph=00000003-0000-0000-c000-000000000000
# Sites.Read.All, Files.Read.All, User.Read.All, GroupMember.Read.All
az ad app permission add --id $appId --api $graph --api-permissions \
  332a536c-c7ef-4017-ab91-336970924f0d=Role 01d4889c-1287-42c6-ac1f-5d1e02578ef6=Role \
  df021288-bdef-4463-88db-98f22de89214=Role 98830695-27a2-44f7-8c18-0c3ebc9698f6=Role
az ad app permission admin-consent --id $appId
# certificate (the text of both files is the client_certificate secret)
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -subj /CN=datactl-scan -days 365
az ad app credential reset --id $appId --cert @cert.pem --append
```

Look up the current IDs with `az ad sp show --id $graph --query "appRoles[].{id:id,value:value}" -o table` before you add them. The other ones used here: `Sites.Selected` 883ea226-0bf2-4a8f-9f9d-92c9162a727d, `Team.ReadBasic.All` 2280dda6-0bfd-44ee-a2f4-cb867cfc4c1e, `Channel.ReadBasic.All` 59a6b24b-4225-4393-8165-ebaec5f55d7a, `ChannelMember.Read.All` 3b55498e-47ec-484f-8136-9013221c06a9, `ChannelMessage.Read.All` 7b2449af-6ccd-4f4d-9f78-e550c193f0d1, `Mail.Read` 810c84a8-4a9e-49e6-bf7d-12d183f40d01.

### A pilot with `Sites.Selected`

Give the application `Sites.Selected`, `User.Read.All` and `GroupMember.Read.All` instead of `Sites.Read.All` and `Files.Read.All`, then grant it `read` on each site (the person doing this needs `Sites.FullControl.All`):

```powershell
Connect-MgGraph -Scopes Sites.FullControl.All
New-MgSitePermission -SiteId '<site id>' -BodyParameter @{ roles = @('read'); grantedToIdentities = @(@{ application = @{ id = '<client id>'; displayName = 'datactl-scan' } }) }
```

Name the same sites in `sites`, one per line, preferably by site ID (`Get-MgSite -Search <name>`). `Sites.Selected` cannot enumerate sites. Microsoft does not document which Graph calls a `read` grant covers for permissions and delta; run **Check** and believe it.

### Mail

`Mail.Read` covers every mailbox of the tenant. Restrict it with RBAC for Applications in Exchange Online, which replaces application access policies. Then **remove** `Mail.Read` from the application in Entra ID: the two grants add up, and the Entra one is not restricted.

```powershell
Connect-ExchangeOnline
New-ServicePrincipal -AppId <client id> -ObjectId <service principal object id> -DisplayName datactl-scan
New-ManagementScope -Name "datactl mailboxes" -RecipientRestrictionFilter "CustomAttribute1 -eq 'datactl'"
New-ManagementRoleAssignment -App <client id> -Role "Application Mail.Read" -CustomResourceScope "datactl mailboxes"
Test-ServicePrincipalAuthorization -Identity <client id> -Resource someone@example.com
```

With RBAC the token carries no `Mail.Read` role. Changes take 30 minutes to 2 hours.

### Site groups and site collection administrators (`site_groups`)

Much SharePoint access goes through the site's own groups (Owners, Members, Visitors and others), which Graph does not list. With `site_groups` on, datactl reads them, and the site collection administrators, through SharePoint's REST interface.

- `credential_mode` must be `client_certificate`: SharePoint accepts applications with a certificate only.
- Add an application permission under **API permissions > Add a permission > SharePoint** (not Microsoft Graph) and grant admin consent. Microsoft does not document which permission these two reads need. Its app-only example uses `Sites.FullControl.All`, and that is what datactl names when **Check** is refused. It can change and delete every site. datactl sends only `GET`, but the certificate could do more in other hands: decide whether that is worth it.
- Without the setting, those groups are shown with unknown members and administrators are not listed.

### The application for changes

A second registration, `datactl-change`, with `Files.ReadWrite.All` and admin consent. Set `change_user` to its client ID and store its secret or certificate as `change_client_secret` or `change_client_certificate`. The one that scans is refused. `Files.ReadWrite.All` is the least permission Microsoft documents for deleting a permission; it can write every file, so give it to nothing else.

## Rights per operation

| Operation | Application permission |
|---|---|
| List all sites, lists and list items | `Sites.Read.All` (or `Sites.Selected` for named sites) |
| Libraries, files, delta, permissions, content, labels, OneDrive | `Files.Read.All` |
| Guests, people, `users` | `User.Read.All` |
| Members of groups and teams | `GroupMember.Read.All` (hidden memberships also need `Member.Read.Hidden`, which datactl does not ask for; such groups are shown with unknown members) |
| Teams, channels, channel members | `Team.ReadBasic.All`, `Channel.ReadBasic.All`, `ChannelMember.Read.All` |
| Channel messages | `ChannelMessage.Read.All`. Microsoft may require an approval request before an application can call this (protected APIs); the page about it could not be read when this was written. |
| Mail | `Mail.Read`, restricted as above |
| Site groups and administrators (`site_groups`) | `Sites.FullControl.All` of the **SharePoint** API, certificate sign-in |
| Changes | `Files.ReadWrite.All` on the second application |

`Sites.ReadWrite.All`, `Sites.FullControl.All` and `Files.ReadWrite.All` on the scanning application are more than needed; **Check** says so for every permission beyond the settings. It reads the names from the access token, which Microsoft asks clients to treat as opaque, and uses them for that report only: what works is proven by reading.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `tenant_id` | required | Directory ID. |
| `cloud` | `public` | `public` (also GCC), `gcchigh`, `dod` or `china`. |
| `sharepoint_hostname` | required | `contoso` for `contoso.sharepoint.com`. |
| `credential_mode` | required | `client_secret`, `client_certificate` or `workload_identity`. |
| `client_id` | required | The application that scans. |
| `client_secret` | secret | |
| `client_certificate` | secret | PEM private key (no passphrase) and certificate. Assertions are signed with PS256 in the process. |
| `federated_token_file` | | Projected service account token, in a directory set aside for secrets. |
| `sites` | all | Site ID or `host:/sites/name`, one per line or separated by spaces. Subsites are not followed. |
| `sharepoint`, `lists` | `true` | |
| `site_groups` | `false` | Read the members of SharePoint site groups and the site collection administrators through SharePoint REST. |
| `onedrive`, `teams`, `teams_messages`, `mail` | `false` | |
| `users` | all members | Whose OneDrive and mailbox are read. Guests only when named. |
| `labels` | `none` | `sensitivity`, `retention` or `all`. |
| `max_permission_reads` | `100000` | Items past it are reported with unknown readers. |
| `max_items_per_drive` | `500000` | A larger drive fails the listing. |
| `max_file_bytes` | `104857600` | Larger files are `unsupported`. |
| `change_user`, `change_client_secret`, `change_client_certificate` | | The application for changes. |

## What is read, and what leaves the tenant

Metadata, permissions and, unless the source reads metadata only, content go from Microsoft 365 to the datactl worker and nowhere else. The worker classifies them locally; content, matched values, link addresses, share IDs and download addresses are not stored. File names, paths, site and group names and people's names and addresses are stored as inventory. Mail is named by its date, not its subject. datactl sends to Microsoft only its sign-in, these requests and, in a change, the removal or the grant.

| Operation | Requests |
|---|---|
| Sites | `getAllSites` or `sites/{id}`, `sites/{id}/drives`, `sites/{id}/lists`, list columns and items |
| Files | `drives/{id}/root/delta`, `drives/{id}/items/{id}`, the preauthenticated download address (no token is sent to it), checked again after the download |
| Permissions | `drives/{id}/items/{id}/permissions` for every file and folder, `users`, `groups/{id}`, `groups/{id}/members` |
| Labels | `POST .../extractSensitivityLabels` (reads; not a metered API at the time of writing), `.../retentionLabel` |
| Site groups | `<site>/_api/web/sitegroups(<id>)/users` and `<site>/_api/web/siteusers` on your SharePoint host, with a token for that host |
| Teams | `teams`, `allChannels`, `allMembers`, `filesFolder`, `messages` with replies. Reactions are not decoded. |
| Mail | `users/{id}/mailFolders`, `messages` with immutable IDs, `messages/{id}/$value` (the message with its attachments) |

Destinations: the Graph host and the token host of the cloud, and `<name>.sharepoint.com` and `<name>-my.sharepoint.com` (or the cloud's suffix). Nothing else is allowed.

## Who can reach the data

| Source | Reported as |
|---|---|
| A sharing link or direct grant | a group named after it, on the place that holds it, whose holders are people, groups, guests, invited addresses, "anyone", everyone in the organisation or everyone except external users |
| Organisation links | readers only with the link (`possible`). Guests are included. |
| Password, expiry, download blocked | kept; a password leaves the answer open, an expired permission grants nothing |
| Groups | members, nested groups included; unreadable or hidden ones have unknown members |
| SharePoint site groups (Owners, Members, Visitors and others) | with `site_groups`: their members, including Entra groups, owners of Microsoft 365 groups and the audiences; otherwise unknown members |
| Site collection administrators | with `site_groups`: a group that has every right on everything in the site, whatever single items say; otherwise not listed |
| Lists and sites | unknown: Graph v1.0 has no permissions of lists |
| Standard channels | the members of the team |
| Private and shared channels | their own members, those of other organisations marked outside |
| Mailboxes | the owner. Full access, send-as and folder delegation are not available through Graph. |

SharePoint does not return where a permission is inherited from. An item whose permissions equal those of its folder in every way is taken to inherit them. An item that differs has its own; a permission it shares with its folder is shown with its origin and is not offered for removal there. Conditional access, sharing settings of the tenant or site and sensitivity label policies are not evaluated.

### When something cannot be read

A site, drive, item, mailbox or OneDrive that refuses, a group whose members cannot be listed, and items past `max_permission_reads` are recorded as **gaps**. What was known under a gap stays and every answer that rests on it says since when it could not be confirmed; what was removed elsewhere is still noticed. A change whose effect lies in a gap ends as `unverified`. The gap goes when the thing can be read again. Only a failure that concerns the whole tenant (the user list) makes a permission read incomplete, which ends nothing.

### Scans of changes

A scan of the kind `changes` follows the delta query of the drives: changed, moved and deleted files and folders, and the permissions set on those items. For a changed folder everything inside it is read again. It does not cover lists, Teams messages, mail, membership of groups and site groups, or permissions set on the root of a library or on a site: those wait for the next complete scan. A new drive or an expired token makes the scan list everything.

## Changes

A plan removes one sharing link or one direct grant, shows everybody who loses access through it on every item that inherits it, and the exact request. Before removing, datactl reads the permission again, refuses if it changed, checks the folders above, and sends `DELETE` with the item's eTag in `If-Match`; then it reads again. Refused, with the place to change it: inherited permissions, permissions of the library's root, site groups and owners.

**A removed link cannot be restored.** Its address never works again; a new link has another address that somebody has to send out. A removed direct grant to people and groups can be given back (`invite`, without mail; new guests cannot be invited by an application). Setting an expiry on an existing link is **not offered**: Graph v1.0 changes only the roles of a permission.

## Load and cost

SharePoint limits are in resource units: a permission request costs 5, a delta page with a token 1, most others 1 or 2. An application gets 1,250 to 6,250 units a minute and 1.2 to 6 million a day, by the number of licences. Permissions are read for every item, so plan about 5 units per file and folder for each permission read, which is at most about 240,000 items a day for a tenant under 1,000 licences. Exchange allows an application 4 concurrent requests and 10,000 in 10 minutes per mailbox.

datactl starts at 4 requests a second and 4 at a time; change the budget of the source. It honours `Retry-After` on 429 and 503 (at most 60 seconds, six tries), then reports the container as `throttled`. Requests carry the `ISV|ctlplne|datactl/<version>` user agent that SharePoint asks for.

## Limits

- A listing that resumes continues inside a drive or folder at its last page; other containers start again.
- Subsites of named sites, OneNote notebooks, chats, meeting recordings outside libraries, list item attachments, file versions and recycle bins are not read.
- Deleted items disappear from the inventory after two listings without them.
- A container that refuses is `denied` and what was known below it is kept.
- Label display names are not read.

## Failures

| What Check or a run says | Meaning |
|---|---|
| `ErrCredential` | The sign-in was refused: wrong or expired secret or certificate. |
| `connector.ErrDenied` | A permission is missing, the site grant is missing, or Exchange restricts the mailbox. Check names what is missing. |
| `connector.ErrNotFound` | Gone, or not visible to the application. |
| `ErrThrottled` | Graph kept refusing for load. |
| `ErrChanged` | The item is no longer the listed version; the next scan reads it. |
| `ErrEncrypted` | SharePoint cannot open the file (423), for example double key encryption. |
| `connector.ErrCursorExpired` | A delta token is too old (410); a full listing reconciles. |
| `connector.ErrIncomplete` | The users of the directory could not be listed, so nothing was ended. Smaller refusals are gaps. |

Errors carry the operation, the HTTP status and Graph's error code. Messages of the provider, secrets, tokens and addresses are not repeated.

## Removing access

The leaving report of the source lists the steps: delete the application for changes, remove site grants and Exchange assignments, then the scanning application (with its consent and credentials).

## Documentation used

<https://learn.microsoft.com/en-us/graph/api/driveitem-delta>, <https://learn.microsoft.com/en-us/graph/api/driveitem-list-permissions>, <https://learn.microsoft.com/en-us/graph/api/permission-delete>, <https://learn.microsoft.com/en-us/graph/api/driveitem-invite>, <https://learn.microsoft.com/en-us/graph/permissions-reference>, <https://learn.microsoft.com/en-us/sharepoint/dev/general-development/how-to-avoid-getting-throttled-or-blocked-in-sharepoint-online>. The package documentation of the connector lists the page of every request.
