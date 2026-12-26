# GitLab

Connector kind: `gitlab`. It reads one group of GitLab.com, GitLab Dedicated or a self-managed instance with its subgroups and projects: repository files, the lines that recent commits added, issues, merge requests and their notes, snippets and wiki pages, and the names and sizes of uploads, packages and job artifacts. It tells who reaches each part of a project and can, through a reviewed change, end a membership or a group invitation, make a project private, or revoke a deploy key or deploy token. Scanning only reads.

## What has been tested

| What | Against | Result |
|---|---|---|
| Listing, paging, content, history, who can read against an independent evaluator over random groups, change scans, changes through the product | a stand-in written from GitLab's reference | passes |

**Nothing has run against a real GitLab instance.** `internal/connector/gitlab/doc.go` lists what GitLab's pages did not confirm; where that decides who reads, datactl answers "possible".

## Set up

1. In the group, **Settings**, **Access tokens** (or a group service account's token): scopes `read_api` and `read_repository`, role `role:Maintainer`, with an end date you will renew. `role:Owner` is needed to read every audit event.
2. Store it as `token` and set `group` to the group's full path.

### The account for changes

A second token with the `api` scope and the Owner role. Set `change_user` to the numeric ID of its user or bot and store the token as `change_token`. The account that scans is refused.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `url` | `https://gitlab.com` | Which GitLab. |
| `group` | | The group to read. |
| `token` | secret | |
| `branches` | | Further branches besides each default branch. |
| `history_days` | `30` | Added lines of commits of the last days; 0 reads none. |
| `history_commits` | `200` | Most commits per project. |
| `max_file_bytes` | `10485760` | At most 100 MB. |
| `activity` | `false` | Audit events, Premium and Ultimate. |
| `change_user`, `change_token` | | Changes. |

## What is read

Content goes from GitLab to the datactl worker and nowhere else; matched values are not stored. Project, file and branch names and user names are stored as inventory. The only host contacted is the configured GitLab.

Uploads, packages and job artifacts are listed with name and size; their content is not read. Git LFS content and submodules are said to be unread.

## Who can read

Each part of a project (code, issues, merge requests, wiki, snippets, packages, job artifacts, uploads, confidential) has readers of its own.

| Source | Effect |
|---|---|
| Visibility and feature access level | public: anyone; internal: anyone signed in (external users aside, not listed); "only project members" and private: members |
| Memberships | project members, members of every group above, with expiry |
| Group invitations | each invited person keeps the lower of the own role and the invitation's |
| Confidential issues and internal notes | role Planner and higher |
| Deploy keys and deploy tokens | machines |

Where GitLab's pages do not say which role reads a part, a Guest (and for some parts a Planner) is shown as **possible**, not allowed. Writing to code is possible for Developer and higher, since protected branch rules are not read. An IP restriction of the group is a condition on every member's access.

Not evaluated: custom roles, external users, instance administrators, enforced single sign-on, whether an author reads their own confidential issue.

## Activity

With `activity`, audit events of the projects are read. GitLab records few reads there: who viewed a file or an issue is not known.

## Changes

| Change | Taken back? |
|---|---|
| End a membership of a group or project | yes, same role and end date (not with a custom role) |
| Remove a group invitation | yes |
| Make a project private | no; datactl never opens a project |
| Revoke a deploy key | yes, the same public key is added again |
| Revoke a deploy token | no; GitLab would give a new value |

datactl reads the target before writing, sends one write, and looks again.

## Load

About twenty requests per project for a listing, plus one per issue and merge request for its notes, and one per commit in the history window. `Retry-After` is honoured.

## Limits

- A change scan looks at projects with activity since the last one. Changes of membership wait for a full scan.
- A token without the Maintainer role cannot list keys, tokens and uploads; those become gaps or denied entries.

## Failures

| Error | Meaning |
|---|---|
| `ErrCredential` | The token is wrong, revoked or expired. |
| `connector.ErrDenied` | A scope or role is missing. |
| `connector.ErrNotFound` | Gone, switched off, or hidden from the token. |
| `ErrThrottled` | GitLab kept answering 429. |
| `ErrLFS` | The file is stored with Git LFS. |
| `connector.ErrCursorExpired` | The change position is unreadable; a full listing follows. |

## Removing access

The source's leaving report lists the steps: the token for changes first, then the reading token.
