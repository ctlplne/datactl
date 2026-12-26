# Okta

Connector kind: `okta`. It reads the people of an Okta organisation with their states, groups, applications and their assignments, API tokens and OAuth clients, and optionally enrolled factors and the system log. It feeds people into identity linking like the other directories, so accounts of other sources are connected to a person and somebody who left shows as disabled. It can, through a reviewed change, remove a direct application assignment or a group membership. Scanning only reads.

## What has been tested

| What | Against | Result |
|---|---|---|
| Listing, paging, who reaches each application against an independent evaluator over random organisations, identity linking, rate limits, activity, changes through the product | a stand-in written from Okta's OpenAPI description | passes |

**Nothing has run against a real Okta organisation.** `internal/connector/okta/doc.go` lists what was not confirmed, including the field names of users and groups.

## Set up

1. **Applications**, **Create App Integration**, **API Services**. Choose public/private key authentication and register your public key.
2. Grant it these scopes and assign it a read-only administrator role.

| Scope | Needed for |
|---|---|
| `okta.users.read`, `okta.groups.read` | people, groups and rules |
| `okta.apps.read` | applications and assignments |
| `okta.apiTokens.read`, `okta.roles.read` | API tokens, administrators |
| `okta.logs.read` | the system log, with `activity` |
| `okta.apps.manage`, `okta.groups.manage` | the account for changes only |

3. Set `url`, `client_id`, `key_id` and `private_key`. An API token in `token` is the lesser way: it can do what its administrator can.

### The account for changes

A second service application: `change_user` is its client ID, with `change_private_key` and `change_key_id`. Or an API token in `change_token` with its user's ID in `change_user`. The account that scans is refused.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `url` | | The organisation. |
| `client_id`, `private_key`, `key_id` | | The service application. |
| `token` | | Instead of it. |
| `factors` | `false` | Kinds of enrolled factor, never secrets. |
| `activity` | `false` | The system log. |
| `change_user`, `change_private_key`, `change_key_id`, `change_token` | | Changes. |

## What is read

Names, e-mail addresses, logins, departments, states, group and application names and assignments are stored as inventory. No passwords, recovery answers, factor secrets or token values are read. The only host contacted is the organisation.

## Who can read

An application is reached by those assigned to it directly or through a group, who can sign in. An inactive application is reached by nobody. Sign-on policies, which can still refuse somebody, are not evaluated.

## Activity

Sign-ins to applications and changes of assignments are read from the system log.

## Changes

| Change | Taken back? |
|---|---|
| Remove somebody from an Okta group | yes. Groups that a rule fills, and groups that applications manage, are not offered |
| Remove a direct application assignment | no: Okta warns that what the application kept about the person cannot be recovered. A group may still assign them |

Removing a group's assignment to an application is not offered, because the request was not confirmed.

## Load

A few requests per hundred people and per group and application; with `factors`, one per person. A 429 is waited out up to two minutes.

## Limits

- Every scan is complete; there is no change scan.
- Okta's plain listing of people omits deactivated ones, so datactl lists people a second time with `status eq "DEPROVISIONED"`. If Okta refuses that, the source has a gap, "People who left": leavers may then be missing.

## Failures

| Error | Meaning |
|---|---|
| `ErrCredential` | The key or token is wrong or revoked. A service application that must send DPoP proofs would also end here. |
| `connector.ErrDenied` | A scope or role is missing. |
| `connector.ErrNotFound` | Gone. |
| `ErrThrottled` | Okta asks to wait longer than two minutes. |

## Removing access

The source's leaving report lists the steps: the account for changes first, then the reading application.
