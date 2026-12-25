# Slack

Connector kind: `slack`. It reads channels, messages, threads and files of one Slack workspace or an Enterprise Grid organisation, works out who can read them, and can revoke a public file link or remove one guest from one channel through a reviewed change. Scanning writes nothing. No Slack SDK is linked.

## What has been tested

| What | Against | Result |
|---|---|---|
| Listing, paging and resume, message days with replies, file downloads, scopes per method, rate limits, readers against an independent evaluator, changes and their observation through the product | a stand-in for the Web API, the file host and the Audit Logs API, written from Slack's reference pages | passes |

**Nothing has run against a real Slack workspace.** Before you rely on it, check on a test workspace:

- that message objects in `conversations.history` carry `reply_count` (the reference shows it on the replies page only; without it, thread replies are not read);
- which hosts file downloads come from (datactl fetches from `files.slack.com` and refuses anything else);
- whether canvases appear in `files.list`;
- whether your token may list the members of a public channel that its account is not in.

## Set up

Create the app **inside your own organisation**. Slack limits apps installed outside their own organisation and not listed in the Marketplace to one history request a minute, which would make a scan take weeks.

1. Go to <https://api.slack.com/apps>, **Create New App**, **From scratch**, and pick your workspace.
2. **OAuth & Permissions**. Under **User Token Scopes** (recommended) add the scopes below for what you switch on.
3. **Install to Workspace** and copy the **User OAuth Token** (starts with `xoxp-`). Store it as the `token` secret.

A **bot token** (`xoxb-`, scopes under Bot Token Scopes) is the smaller alternative: it reads messages and files only of channels that the app was added to. Everything else is listed and shown as denied. A **user token** reads every public channel and the private channels that its owner is in, so use a dedicated account and add it to the private channels that matter.

For **Enterprise Grid** set `enterprise` to `true`, have an organisation admin install the app on the organisation, and add the `admin.` scopes. For the audit log, an Organisation Owner installs a token with `auditlogs:read` and you store it as `audit_token`.

| Scope | Needed for |
|---|---|
| `channels:read`, `groups:read` | public and private channels and their members |
| `channels:history`, `groups:history` | messages |
| `im:read`, `mpim:read`, `im:history`, `mpim:history` | only with `direct_messages` |
| `users:read`, `users:read.email` | people, guests and people of other organisations; e-mail addresses |
| `usergroups:read` | user groups |
| `files:read` | files |
| `team:read` | the workspace's name |
| `admin.teams:read`, `admin.conversations:read` | Enterprise Grid: every workspace and every channel |
| `admin.apps:read` | Enterprise Grid: approved apps with their scopes |
| `auditlogs:read` | activity (Enterprise Grid only) |
| `files:write`, `groups:write` (and `channels:write`) | the account for changes only |

### The account for changes

A second member account, added to the channels that guests may be removed from. Install the same or a second app for it with the user scopes `files:read`, `files:write`, `channels:read`, `channels:write`, `groups:read`, `groups:write` and `users:read`. Set `change_user` to its member ID (profile, **Copy member ID**) and store its token as `change_token`. The account that scans is refused.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `token` | secret | User token (`xoxp-`) or bot token (`xoxb-`). |
| `enterprise` | `false` | Read an Enterprise Grid organisation. |
| `messages` | `true` | Read messages. |
| `history_days` | `365` | Older messages are not read. |
| `edit_days` | `7` | How far back a scan of changes looks again for edits and deletions. |
| `direct_messages` | `false` | Direct and group messages of the token's account. Check what your law and your staff agreements allow first. |
| `files` | `true` | Read files. |
| `max_file_bytes` | `104857600` | Larger files are `unsupported`. |
| `activity`, `audit_token` | `false` | Audit Logs API, Enterprise Grid only. |
| `change_user`, `change_token` | | The account for changes. |

## What is read, and what leaves Slack

Messages and files go from Slack to the datactl worker and nowhere else. The worker classifies them locally; message text, matched values, public link addresses and reactions are not stored. Channel names, file names and people's names and e-mail addresses are stored as inventory. Direct messages are named by their ID, not by who is in them.

| Operation | Requests |
|---|---|
| Listing | `auth.test`, `team.info`, `conversations.list`, `conversations.history`, `files.list`; on Grid `admin.teams.list`, `admin.conversations.search` |
| Content | `conversations.history`, `conversations.replies`, `files.info`, the file's `url_private` on `files.slack.com` |
| Permissions | `users.list`, `admin.apps.approved.list`, `usergroups.list`, `usergroups.users.list`, `conversations.members`, `files.list` |
| Activity | `https://api.slack.com/audit/v1/logs` |

Destinations: `slack.com`, `files.slack.com` when files are read, `api.slack.com` when activity is read. Nothing else is allowed.

Messages are grouped: one object per channel and day (UTC), holding the messages posted that day and their replies.

## Who can read

| Source | Reported as |
|---|---|
| Channel members | a group per channel, on the channel and its messages |
| Public channels | also every full member of the workspace, who can find, read and join them. Guests cannot. |
| People of other organisations (Slack Connect) | `outside` |
| Guests | marked `single channel` or `multi channel` |
| Deactivated accounts | disabled |
| File shares | the members of each conversation it is shared in, and the uploader; every full member if one of them is public |
| Public file link | `Anyone with the public link`. Accounts are not listed as readers through it. |
| User groups | listed with their members; they give no access by themselves |
| Members that cannot be listed | unknown members, and a gap that answers mention |

Slack reports shares of a file into private conversations only to their members, and without Enterprise Grid it does not show private channels that the account is not in at all. Workspace exports, discovery integrations and what owners can do are not evaluated. The Discovery API has no public documentation and is not used.

## Changes

- **Revoke a public file link** (`files.revokePublicURL`).
- **Remove one guest from one channel** (`conversations.kick`). Full members are refused, as is a channel that the account for changes is not in, and `#general`.

datactl reads the target again before writing, sends the write once and looks afterwards. **Neither can be undone by datactl**: it shares nothing publicly and adds nobody to a channel. The plan says so.

## Load

Slack's limits are per method, per workspace and per app: about 20 calls a minute for the channel and user lists, 50 for history, replies and files, 100 for members. datactl paces each method to its tier and honours `Retry-After`. A full scan takes one history call per 200 messages of each channel, one per thread when its content is read, and one members call per channel for permissions.

## Limits

- A scan of changes reads new messages and files, and edits and deletions of the last `edit_days`. Older edits and deletions, sharing changes on older files and removed channel members wait for a full scan.
- Slack's pages do not promise that history messages say how many replies they have. datactl asks for the thread of every message that has a `reply_count`, is its own `thread_ts`, has a `latest_reply`, or is named by a reply sent to the channel. A message with none of these marks is taken to have no replies. Threads that Slack refuses are counted in the scan's notes.
- A missing `usergroups:read` or `admin.apps:read` does not make a scan incomplete: user groups and apps give nobody access by themselves. Check reports the scope as missing, the scan notes it, and none are shown.
- An edited or deleted thread reply does not change the listed version of its day, and a reply to a thread older than `edit_days` is noticed by a full scan only.
- A message that becomes older than `history_days` is no longer listed, so a later full scan marks its day as gone.
- Reactions, huddles, calls, lists, bookmarks and message attachments that are not files are not read.
- Scopes beyond the need are not looked for; compare the app's page with the table above.
- Apps: on Enterprise Grid the organisation's approved apps are listed as accounts with the scopes they ask for. Which channels an app is in shows only through its bot user. Outside Grid, Slack documents no method that lists installed apps with their scopes.

## Failures

| What Check or a run says | Meaning |
|---|---|
| `ErrCredential` | The token is wrong, revoked or expired. |
| `connector.ErrDenied` | A scope is missing or the account is not in the channel. Check names the scope. |
| `connector.ErrNotFound` | Gone, or not visible to the account. |
| `ErrThrottled` | Slack kept answering 429. |
| `ErrPlan` | The workspace's plan does not offer the method. |
| `connector.ErrCursorExpired` | The change position is unreadable; a full listing follows. |
| `connector.ErrIncomplete` | Files could not be listed at all, so nothing was ended. A single channel that refuses is a gap instead. |

Errors carry the method and Slack's short error code only.

## Removing access

The leaving report of the source lists the steps: remove the token for changes and the audit token, then delete the app, which revokes its tokens.
