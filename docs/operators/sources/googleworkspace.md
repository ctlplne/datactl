# Google Workspace

Connector kind: `googleworkspace`. It reads shared drives, the My Drive of each person in scope, Gmail mailboxes and labels, who can reach each item, and the directory of users, groups and domains. A scan only reads. Approved changes are made by a second service account.

It speaks the public REST APIs over the egress policy of the source, with no Google client library. The reference pages of its requests are listed in the package documentation (`internal/connector/googleworkspace/doc.go`).

## What has been tested

| What | Against |
|---|---|
| Everything on this page | A stand-in written after Google's reference pages, listed with each request in the package documentation, which records every request, verifies each signed assertion and lets a token do only what its scope and person allow |

**Nothing has run against a real Google Workspace tenant.** There is no emulator of these APIs. What only a tenant can show is listed at the end.

## Domain-wide delegation

Read this before you set it up. Domain-wide delegation lets whoever holds the service account's key act as **any person of your domain**, super administrators included, within the delegated scopes: read their files and mail. It cannot be limited to some people on Google's side. datactl limits itself: a token is requested only for a person in the configured scope (`users`, `org_units`, `exclude_users`), or for the administrator in `admin_email` with the directory and drive administration scopes. A request that names anybody else ends in `ErrOutOfScope` before a token is asked for. Google cannot enforce this for you, so guard the key like a super administrator password, delegate only the scopes you use, and review Google's audit log of token grants.

1. In a Google Cloud project, enable the Admin SDK API, Google Drive API, Gmail API and, for labels, the Drive Labels API.

```sh
gcloud services enable admin.googleapis.com drive.googleapis.com gmail.googleapis.com drivelabels.googleapis.com --project PROJECT
gcloud iam service-accounts create datactl-scan --project PROJECT --display-name "datactl scan"
gcloud iam service-accounts keys create key.json --iam-account datactl-scan@PROJECT.iam.gserviceaccount.com
gcloud iam service-accounts describe datactl-scan@PROJECT.iam.gserviceaccount.com --format='value(oauth2ClientId)'
```

2. In the Admin console as a super administrator: Security > Access and data control > API controls > Domain-wide delegation > Add new. Enter the client ID and the scopes, comma separated.

| For | Scope |
|---|---|
| People in scope (required) | `https://www.googleapis.com/auth/admin.directory.user.readonly` |
| File metadata, without content (`drive_content=false`) | `https://www.googleapis.com/auth/drive.metadata.readonly` |
| Listing shared drives (`shared_drives`), also with `drive_content=false`: `drives.list` takes no narrower scope | `https://www.googleapis.com/auth/drive.readonly` |
| File content and exports (default) | `https://www.googleapis.com/auth/drive.readonly` |
| Mail metadata (`mail=metadata`) | `https://www.googleapis.com/auth/gmail.metadata` |
| Mail content (`mail=content`) | `https://www.googleapis.com/auth/gmail.readonly` |
| Groups, members and domains | `https://www.googleapis.com/auth/admin.directory.group.readonly`, `https://www.googleapis.com/auth/admin.directory.group.member.readonly`, `https://www.googleapis.com/auth/admin.directory.domain.readonly` |
| Drive label names (`drive_labels`) | `https://www.googleapis.com/auth/drive.labels.readonly` |

3. `admin_email` names an administrator whose role can read users, groups and domains. Use an account made for this with a read-only admin role, not a person's super administrator account.

4. Run Check. It proves each right with a harmless read and names the scope that is missing per operation. It also asks for the `https://www.googleapis.com/auth/drive` and `https://mail.google.com/` scopes and discards any token: if delegation grants them to the scanning account, that is reported as excess. Delegation changes can take up to 24 hours.

### Without a key

`credential_mode=workload_identity_federation` uses a token that the platform projects into a file. datactl exchanges it at the Security Token Service and has IAM Credentials sign the delegation assertion (`signJwt`). The federated identity needs `roles/iam.serviceAccountTokenCreator` on the service account, which is as powerful as its key. Set `audience`, `service_account_email`, `subject_token_file` and, if needed, `subject_token_format`, `subject_token_field`, `subject_token_type`, `sts_endpoint`, `iam_credentials_endpoint`. The token file is a file of the server that signs datactl in: only administrators may set it, within the directories for secrets. STS and IAM hosts outside `googleapis.com` must be allowed by the operator (`secrets.token_services`). Google's credential configuration file is not accepted.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `customer_id` | required | From Account settings in the Admin console. |
| `admin_email` | required | Administrator acted for in directory reads and shared drive administration. |
| `users` | required | Addresses, or `*`. |
| `org_units` | | With `users=*`, only these organisational units and those below. |
| `exclude_users` | | Never acted for. |
| `shared_drives`, `my_drive` | `true` | What of Drive is read. |
| `mail` | `off` | `off`, `metadata` or `content`. |
| `mail_subjects` | `false` | Off: a message is named by its date and Gmail identifier, a label that a person made by its identifier, and neither subject nor sender is asked for or stored. On: the subject becomes the name of the message, and the `From` header (name and address) and the label names are stored. |
| `drive_content` | `true` | `false` keeps to the metadata scope. |
| `drive_labels` | `false` | Read Drive labels. |
| `credential_mode` | required | `service_account_key` or `workload_identity_federation`. |
| `service_account_key` | secret | The JSON key file. |
| `service_account_email`, `audience`, `subject_token_file`, `subject_token_format`, `subject_token_field`, `subject_token_type`, `sts_endpoint`, `iam_credentials_endpoint` | | Federation, above. |
| `page_size` | `100` | Items per listing page. |
| `max_permission_reads` | `100000` | Shared drive items whose permissions are read, one request each. The permissions of the rest are reported as not read. |
| `change_user` | | Administrator for changes. Empty keeps the source read-only. |
| `change_service_account_key` | secret | Key of the second service account. |

Destinations: `oauth2.googleapis.com`, `www.googleapis.com`, `admin.googleapis.com`, `gmail.googleapis.com` when mail is read, `drivelabels.googleapis.com` with labels, and the STS and IAM hosts with federation. There is no endpoint setting: a delegated token goes to Google only.

## What is read

A suspended or archived account cannot be acted for. It is reported `denied`, and what it owns is not called missing. A shared drive is listed as one of its members who is in scope; if no member is in scope it is reported `denied` and nobody else is used. A file appears once, in its shared drive or in its owner's My Drive; files of owners outside the scope are not listed. Folders are listed before files. Shortcuts are `link` items of no size and are never read. Trashed files, and mail in spam and trash, are listed.

IDs are `gws://CUSTOMER/file/ID`, `drive/ID`, `mydrive/ADDRESS`, `mail/ADDRESS/MESSAGE` and rest on Google's identifiers, so renames and moves keep them. Paths begin `users/ADDRESS`, `mail/ADDRESS` or `shared/DRIVE NAME`: the address says whose data it is, as the owner does, and is what `users` and scope patterns name. Nobody's display name is put into a name or a path. Errors carry no addresses.

Mail: with `mail_subjects=false`, the default, a message is named by its date and Gmail identifier, a label that a person made by its identifier, and subject and sender are not asked for. Size and label identifiers are kept. No snippet is ever requested.

Reads are pinned: the file's head revision (version for Google documents) is compared before and after the download, and a change is `ErrChanged`. Google documents are exported (Docs and Slides as text, Sheets as xlsx, Drawings as PDF) up to Google's 10 MB export limit (`ErrExportTooLarge`, a state of the file). A file whose download is disabled is reported `unsupported` (`ErrDownloadBlocked`). A message with its attachments is read only with `mail=content`.

## Changes between listings

A listing first takes a position in every feed; later scans of the kind `changes` go on from there: one Drive change feed per shared drive, one per person for their My Drive (`restrictToMyDrive`), and Gmail history per mailbox. The permissions of every item that a feed names are read again, inherited ones included, and a permission that is no longer there is ended.

A complete listing is made instead, and said so on the scan, when a position is no longer accepted, when a person is new to the scope, and when a shared drive itself changed (its members decide who reads everything in it).

What the feeds do not tell, and therefore waits for the weekly complete listing:

- A file that the feed calls removed, without the file: Google does not say whether it was deleted or the account lost access. The item is marked missing and keeps its name and readers until the next complete listing does not find it either.
- Changes of group membership, users and domains: these are read by the complete access collection.
- Items of a My Drive that somebody else owns, and items of owners outside the scope.
- Changes that Google documents for shared drives (a separate entry for each item that inherits a permission change) are relied on; whether a My Drive behaves the same is not documented.

## Who can reach the data

Google computes the permissions of each item, including what it inherits, and they are recorded on the item. Roles map as: owner and organizer (manager) to all actions; content manager without administration; writer to read, list, share and write; commenter and viewer to read and list. Expiry is kept. Shared drive members are also recorded on the drive.

| Who | Reported as |
|---|---|
| A user | a user; `outside` when the address is not in a domain of the customer; disabled when suspended or deleted |
| A group of the customer | a group with its members, nested groups included |
| A group of another domain, or one whose members cannot be read | `members=unknown`, and `outside` for another domain |
| A domain of the customer | everyone in it |
| Another domain | `members=unknown`, `outside` |
| A target audience (`ID.audience.googledomains.com`) | a group with `members=unknown` |
| Anyone with the link, or anyone who can search | anonymous, `outside`; `link_only` tells which |

Only a permission set on the item itself, and not an owner's, carries a change reference.

## Reviewed changes

The second service account is delegated `https://www.googleapis.com/auth/drive` only, which is the narrowest scope that removes a permission. A file is changed as the person in scope who sees it, a shared drive membership by `change_user` with administrative access. Removing a permission, including anyone-with-link and domain sharing, is compared with the reviewed state right before (Drive has no conditional delete, so an edit in that instant is not noticed), observed afterwards and can be put back with the same type, role and expiry. Putting back sends no notification; whoever lost access in between has lost it. A lost answer is reported as uncertain and looked at before anything else is sent. Setting an expiry on a user or group permission is implemented in the changer, but the change contract has no item that asks for it yet.

## Failures

| Error | Meaning |
|---|---|
| `ErrOutOfScope` | Somebody outside the scope was named; no token was requested. |
| `ErrDelegation` | A scope is not delegated. Check names it. |
| `ErrCredential` | The key, the clock or the person was refused. |
| `ErrThrottled` | 429, or 403 `rateLimitExceeded` / `userRateLimitExceeded`, still after six tries. |
| `ErrChanged`, `ErrExportTooLarge`, `ErrDownloadBlocked` | States of a file, above. |
| `connector.ErrDenied`, `connector.ErrNotFound`, `connector.ErrIncomplete`, `connector.ErrCursorExpired` | As everywhere. |

Errors carry Google's error reason only. Keys, tokens, message text and response messages never appear in errors or reports.

## Load and cost

The APIs have no charge and have quotas per project and per user. Requests: one per listing page; one per message for its metadata; one per shared drive item for its permissions; one per group for its members. The default budget is 10 requests a second and 4 at once. A read takes the whole bounded content (100 MB at most without a plan limit) into memory to check the revision.

## Limits

- Calendar, Chat, Sites, Forms content, Vault and Google Groups messages are not read.
- Gmail delegation, forwarding and filters are not read.
- Members of target audiences, Cloud Identity dynamic group rules, trust rules and data loss rules are not read.
- Files owned by people outside the scope are listed only through shared drives.
- At most 100 Drive labels are asked about per listing.
- While a named account is suspended, archived or unknown to the directory, what is its own cannot be read. Its permissions stay as last known and every answer about them says since when they could not be confirmed; what was removed elsewhere is still noticed. The same holds for a shared drive without a member in scope, a file whose permissions are refused and a group whose members cannot be listed. List an account in `exclude_users` to accept that it is not covered.
- A changed revision is detected by comparing before and after; a change that is reverted within the download is not.

## Removing access

The leaving report lists: delete the domain-wide delegation entry first, then the key and the service account (or the federation binding), then the account for changes and administrators made for datactl.

## What only a real tenant can show

Run these on a test tenant and record the result.

1. Delegate each scope alone and run Check: every other operation is named as missing, and none passes that should not.
2. Ask for a token for a suspended user and for a deleted one; record the error code (the stand-in answers `invalid_grant`).
3. List drives with `useDomainAdminAccess` as a read-only administrator, and read the members of a drive the administrator is not in.
4. `files.list` with `q='me' in owners` for a user with owned, shared and shortcut items: compare the count with the Drive interface.
5. Check which items return `permissions` inline, and the `permissionDetails` of an inherited shared drive permission and of a limited-access folder.
6. Export a document above 10 MB and record the error reason; try to download a file whose owner disabled downloads.
7. Save a change position, rename, move to a shared drive, trash, delete and unshare files, then read the changes; repeat with a position older than a month and record the status of an expired token.
8. Gmail history after deleting and relabelling messages, and with a history ID of more than a week before.
9. Drive rate limits under load: record status, reason and `Retry-After`.
10. Share with a target audience and record how the permission appears.
11. Remove and restore a user, group, domain and anyone permission; restore one with an expiry.
12. `signJwt` with a federated identity, including the role needed.
