# Confluence Cloud and Jira Cloud

Connector kinds: `confluence` and `jira`. They read spaces, pages, comments, attachments, projects and issues with their custom fields, work out who can read them, and, for Confluence, remove one page restriction exception or one space permission through a reviewed change. Scanning writes nothing. No Atlassian SDK is linked.

## What has been tested

| What | Against | Result |
|---|---|---|
| Listing, paging, content, who can read against an independent evaluator, change scans, changes through the product | a stand-in written from Atlassian's reference | passes |

**Nothing has run against a real Atlassian site.** Paths, parameters and most response fields were checked against Atlassian's OpenAPI descriptions; `internal/connector/atlassian/doc.go` lists what those do not say. A response that lacks a field on which readers or inheritance depend stops the read, leaves a gap or marks the object as not read. Try a test site first, and compare the readers of a few restricted pages and secured issues with what Atlassian's own screens say.

## Set up

1. In Atlassian Administration (admin.atlassian.com), **Directory**, **Service accounts**, create an account for datactl. Give it the product access and group memberships that let it browse what you want scanned.
2. **Create credentials**, **API token**, with the read scopes below. An OAuth 2.0 credential works too: put its client ID in `client_id` and its secret in `token`. A personal account's API token works with `email` set.
3. The cloud ID is the part of the administration address after `/s/`.
4. For Jira permissions the account needs the **Administer Jira** permission, which Atlassian requires to read project roles, security levels and product access. datactl sends only reads to Jira.

| Scope | Kind | Needed for |
|---|---|---|
| `read:space:confluence` | confluence | spaces and who holds permissions on them |
| `read:page:confluence` | confluence | pages and blog posts |
| `read:content-details:confluence` | confluence | restrictions, search, the account's identity |
| `read:comment:confluence`, `read:attachment:confluence` | confluence | comments, attachments |
| `read:group:confluence`, `read:user:confluence` | confluence | groups and their members |
| `write:content.restriction:confluence`, `write:confluence-content`, `write:space.permission:confluence` | confluence | the account for changes only; `write:confluence-content` (a classic scope) is the only one Atlassian names for removing a group from a restriction |
| `read:jira-work` | jira | projects, issues, content, permission schemes, project roles |
| `read:jira-user` | jira | the account's identity |
| `manage:jira-configuration` | jira | group members, security levels, product access |

The names are those of Atlassian's OpenAPI descriptions. If Atlassian does not offer one when you create the token, Check says which read fails.

### The account for changes

A second account that administers the spaces to change. Set `change_user` to its account ID, its token as `change_token`, and `change_email` if that is a personal token. The account that scans is refused.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `cloud_id` | | The site. |
| `token` | secret | API token, or OAuth client secret. |
| `client_id` | | For OAuth 2.0 client credentials. |
| `email` | | For a personal account's token. |
| `site_url` | | The address of the site, for the checks without signing in. |
| `attachments` | `true` | Read attachments. |
| `max_file_bytes` | `104857600` | Larger attachments are `unsupported`. |
| `overlap_hours` | `26` | A change scan reads this much before the last one. |
| `change_user`, `change_token`, `change_email` | | Confluence changes. |

Scope paths look like `confluence/ENG/**` or `jira/PAY/**`.

## What is read

Content goes from Atlassian to the datactl worker and nowhere else; matched values are not stored. Page titles, issue keys, space and project names and people's names are stored as inventory. Issue summaries are read as content and not used as names.

Hosts: `api.atlassian.com`; the site itself with `site_url`; `auth.atlassian.com` with `client_id`; `api.media.atlassian.com` for Confluence attachments.

## Who can read

**Confluence.** Holders of the space's read permission read its pages. Every view restriction on a page or a page above it narrows that to the people it names, directly or through a group. Anonymous access is reported where the space permission names it.

**Jira.** Holders of "Browse projects" in the project's permission scheme (groups, project roles, users, the project lead, the reporter, the assignee, user and group custom fields, product access groups, anyone) browse its issues. An issue with a security level is readable only by those who are also in the level.

Members that cannot be listed are shown as unknown, and what could not be read is listed under the source's access gaps.

## Changes

Confluence only:

- **Remove a restriction exception**: one user or group from a page's view restriction. It can be given back. The last entry is never removed, because the page would then be open to everybody who reads the space.
- **Remove a space permission.** datactl does not give it back.

datactl reads the target before writing, sends one write, and looks again.

## Load

Atlassian limits requests per second per endpoint for API tokens. datactl sends at most `requests_per_second` of the source and honours `Retry-After`. A full Jira scan also searches each project once more for issues with a security level. A full Confluence scan takes about two requests per page (restrictions and attachments) besides the listings, and one more for its permissions; a Jira scan is mostly searches of 100 issues each.

## Limits

- Confluence shows the account only pages it may view. A page restricted against it is not seen at all, so add the account to restrictions that matter.
- Not evaluated: product access, what space and site administrators can do with restricted pages, space roles, **public access links**, restrictions of folders, Jira product licences, filters, boards and dashboards.
- Jira boards are not listed.
- Comments that only a group or project role may read are listed as an object of their own under the issue, readable by those in that audience who also read the issue. The scanning account sees only restricted comments that it is in the audience of, and attachments of such comments are shown with the issue's readers.
- A page inside a folder or other container is a gap: what the container restricts is not read.
- **Asked without signing in.** Atlassian's description of space permissions names users, groups and roles only, so datactl asks the site itself. Set `site_url` to `https://NAME.atlassian.net`. datactl first asks it for its cloud ID (`/_edge/tenant_info`) and uses the address only if that is `cloud_id`. Then, for each space and project (archived ones excepted) and for one unrestricted page or one issue without a security level, it sends the request without any credential. An answer with the thing asked for means that anybody reads it, and it is shown that way even if the listed permissions say otherwise. 401, 403, 404 and a redirect to a sign-in page mean not public. Anything else is a gap. At most two requests for each space or project. **Without `site_url` nothing is asked**: the source then has one gap, on an entry called "anonymous access", and the permissions of spaces and pages are shown as they are listed. That Atlassian answers in these ways has not been seen on a real site.
- Change scans find what search reports as modified. Deletions and changes of restrictions, permission schemes and roles wait for a full scan. The security level of a changed issue is read again.

## Failures

| Error | Meaning |
|---|---|
| `ErrCredential` | The token is wrong, revoked, expired, or lacks a scope (the gateway answers 401 for both). |
| `connector.ErrDenied` | The account lacks a permission. |
| `connector.ErrNotFound` | Gone, or not visible to the account. |
| `ErrThrottled` | Atlassian kept answering 429. |
| `connector.ErrCursorExpired` | The change position is unreadable; a full listing follows. |

## Removing access

The source's leaving report lists the steps: the account for changes first, then the token.
