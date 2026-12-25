# Provisioning with SCIM

datactl serves SCIM 2.0 (RFC 7643, RFC 7644) for users and groups at `<public address>/api/v1/scim/v2`. Not run against real Entra ID or Okta tenants; the request sequences those providers document are replayed in the tests.

## Setup

1. Create a credential (`POST /api/v1/scim-credentials`, step-up needed). The value is shown once. It is a bearer credential for this tenant that can call nothing but SCIM; at most three are active. `can_reactivate: false` makes the closing of a person final.
2. Enter base address and credential at the provider (Entra ID: Provisioning, Tenant URL and Secret Token; Okta: Provisioning, SCIM connector base URL, HTTP header authorization).
3. Write the mapping for SCIM groups (`PUT /api/v1/identity-mappings/scim`). It works like the mapping of a provider and is previewed the same way.
4. To let provisioned people sign in at a provider, turn on `scim_match` on that provider and set `match_claim` (OpenID Connect) or `match_attribute` (SAML) to the value that the provider also sends as SCIM `externalId`. Only one provider can have `scim_match`: whoever controls a second one could otherwise name the identifier of anybody in your directory and sign in as that person.

## What is supported

Users and Groups: create, read, list, replace, patch, delete. Filters `attribute eq "value"` on `userName`, `externalId`, `id`, `emails.value`, `displayName`. Paging with `startIndex` and `count` (at most 200). ETags and `If-Match`. PATCH as sent by Entra ID (capitalised operations, `active` as the string `False`, `emails[type eq "work"].value`, `members[value eq "id"]`) and Okta (operations without path and with an object value). Attributes that datactl does not keep are accepted and ignored. Not supported: bulk, sort, password change, other filter operators.

- **Create is idempotent.** The same external id and address returns the person (200). Another person with the address, or a local account, answers 409.
- **Local accounts are invisible.** Provisioning sees and changes only people it created.
- **Delete and `active: false` close the person.** Sessions and tokens end at once, roles and group memberships go, and the `user.departed` event starts the departure of owned responsibilities and cases. The record stays and reads as inactive. Closing the last administrator is refused (409).
- **Reactivation** reopens a person that provisioning closed and gives nothing back: groups must be sent again. An account closed by an administrator here is not reopened by provisioning.
- **Replays.** A repeated `Idempotency-Key` or `X-Request-Id` does nothing; a stale `If-Match` answers 412; a message whose `Date` is older than the closing cannot reopen the person. SCIM carries no message order; without these headers a replayed message cannot be told from a new one.

## Restored installations

After a restore from a backup the installation is held. Provisioning answers 503 `held` to every request and changes nothing, and a restore ends the provisioning credentials and the offers to link accounts, like it ends API tokens. Create a new credential after an administrator released the installation.

## Errors

SCIM errors use `urn:ietf:params:scim:api:messages:2.0:Error` with `scimType`: `uniqueness` (409), `invalidFilter`, `invalidValue`, `invalidSyntax`, `noTarget`, `mutability` (400, 403 or 409). 401 means the credential is missing, wrong, expired or revoked; repeated wrong credentials from one address are slowed down.
