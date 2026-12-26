# GitHub

Connector kind: `github`. It reads one organisation on GitHub.com, GitHub Enterprise Cloud or GitHub Enterprise Server: repositories, the files of their branches, the lines that recent commits added, issues and pull requests with comments, and releases with their assets. It works out who can read each repository and can, through a reviewed change, remove an outside collaborator or a team from a repository, make a public repository private, or delete a deploy key. Scanning only reads. It runs no git client and no code, and links no GitHub SDK.

## What has been tested

| What | Against | Result |
|---|---|---|
| Listing, paging, content, history, who can read against an independent evaluator over random organisations, rate limits, change scans, changes through the product | a stand-in written from GitHub's reference | passes |

**Nothing has run against a real GitHub organisation.** Check on a test organisation that wikis are reported, that collaborators listed as outside are those who are not members, that review comments of a pull request are read, and the action names of the audit log. `internal/connector/github/doc.go` lists everything that GitHub's pages did not confirm.

## Set up

Use a **GitHub App** of your organisation.

1. Organisation **Settings**, **Developer settings**, **GitHub Apps**, **New GitHub App**. No webhook is needed.
2. Give it these permissions, all read only.

| Permission | Kind | Needed for |
|---|---|---|
| `metadata:read` | repository | listing |
| `contents:read` | repository | files, history, releases |
| `issues:read`, `pull_requests:read` | repository | issues and their comments |
| `administration:read` | repository | teams, collaborators, invitations and deploy keys |
| `members:read` | organisation | members, teams and their members |
| `organization_administration:read` | organisation (Administration) | the base permission of members and the installed apps |

3. Generate a private key, install the app on the organisation (all repositories), and set `app_id`, `installation_id` and `private_key`.

A **fine-grained personal access token** of an organisation owner in `token` is the lesser way: it ends with its owner and expiry, and its permissions cannot be checked.

For GitHub Enterprise Server set `url` to your server, for Enterprise Cloud with data residency to `https://NAME.ghe.com`.

### The account for changes

A second GitHub App with `administration:write` (repository) and `members:read`, installed on the organisation: `change_user` is its app ID, with `change_installation_id` and `change_private_key`. Or a fine-grained token in `change_token`, with its owner's login in `change_user`. The account that scans is refused.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `url` | `https://github.com` | Which GitHub. |
| `organization` | | The organisation's login. |
| `app_id`, `installation_id`, `private_key` | | The app that reads. |
| `token` | | Instead of the app. |
| `branches` | | Further branches besides each default branch. |
| `history_days` | `30` | Added lines of commits of the last days are read; 0 reads none. |
| `history_commits` | `200` | Most commits per repository in one listing. |
| `issues`, `releases` | `true` | |
| `max_file_bytes` | `10485760` | Larger files are `unsupported`; at most 100 MB. |
| `activity`, `audit_token` | `false` | Audit log, Enterprise Cloud only. |
| `change_user`, `change_installation_id`, `change_private_key`, `change_token` | | Changes. |

## What is read

Content goes from GitHub to the datactl worker and nowhere else; matched values are not stored. A finding in history names the commit and the path. Repository, file and branch names, team names and logins are stored as inventory.

Hosts: the API of the configured GitHub; for release assets of github.com and ghe.com also `release-assets.githubusercontent.com` and `objects.githubusercontent.com`. A redirect to them is followed without the credential.

A file is read again only when its content changed: its version is the blob's hash. Each scan says in its notes how far back history was read.

Not read, and said so where they exist: wikis (they have no REST API), Git LFS content, submodules, changes that GitHub gives no text for (binary or too large). Not read at all: Actions artifacts and logs, packages, gists, discussions, projects.

## Who can read

| Source | Reported as |
|---|---|
| Organisation owners | admin on everything |
| Base permission | every member, on every repository |
| Teams | their members, child teams' members included, on their repositories |
| Direct and outside collaborators | on their repository; outside ones are marked |
| Public repositories | anyone on the internet |
| Internal repositories | members of the enterprise; those of other organisations cannot be listed |
| Deploy keys, installed apps | machines. For an app installed on selected repositories GitHub does not say which, so its access stays conditional |
| Pending invitations | a note; they give nothing yet |

Single sign-on, IP allow lists, enterprise owners, security managers and organisation roles are not evaluated. A custom repository role counts as the base permissions that GitHub reports with it.

## Activity

With `activity`, clones, fetches, pushes and changes of access are read from the organisation's audit log, which only GitHub Enterprise Cloud has. **GitHub keeps git events for seven days only**: collect at least that often, or clones and pushes are lost. Other plans give no record of who read what.

## Changes

| Change | Taken back? |
|---|---|
| Remove a team from a repository | yes, with the same base permission |
| Delete a deploy key | yes, the same public key is added again under a new number |
| Remove an outside collaborator | no: GitHub could only invite them again. GitHub also removes their forks of the private repository |
| Make a public repository private | no. Public forks stay public, stars and watchers are erased, a Pages site is unpublished on GitHub Free, code scanning stops without its licence. The approver is told this |

datactl never makes a repository public. It reads the target again before writing, sends one write, and looks again.

## Load

GitHub allows an app installation 5,000 requests an hour or more, and limits bursts besides. datactl sends one request at a time, waits as long as GitHub asks up to two minutes, and otherwise stops and reports. A first scan costs about one request per file and one per commit and issue; later scans read only files whose content changed. Unchanged answers within one scan are asked for conditionally.

## Limits

- Without an owner's sight the base permission of members is not shown; it is then a gap, not "none".
- A change scan looks at repositories pushed to or edited since the last one. Changes of team or organisation membership, keys and collaborators of untouched repositories wait for a full scan.
- A repository with a single directory of more entries than GitHub lists is reported as not read completely.

## Failures

| Error | Meaning |
|---|---|
| `ErrCredential` | The key or token is wrong, revoked or expired. |
| `connector.ErrDenied` | A permission is missing; Check names it. |
| `connector.ErrNotFound` | Gone, or hidden from the account. |
| `ErrThrottled` | A rate limit asks to wait longer than two minutes. |
| `ErrLFS` | The file is stored with Git LFS and was not read. |
| `connector.ErrIncomplete` | GitHub does not list a directory completely. |
| `connector.ErrCursorExpired` | The change position is unreadable; a full listing follows. |

## Removing access

The source's leaving report lists the steps: the account for changes first, then the audit log token, then the app.
