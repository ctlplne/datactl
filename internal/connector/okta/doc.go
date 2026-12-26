// Package okta reads an Okta organisation: its people with their states, groups,
// applications and who is assigned to them, API tokens and OAuth clients, and
// the system log. It feeds people into identity linking like the other
// directories, and removes one direct application assignment or one group
// membership through the change contract. No Okta SDK is linked.
//
// Read on 2026-12-26, by reading and not by comparing with a program:
//
//   - https://raw.githubusercontent.com/okta/okta-management-openapi-spec/master/dist/current/management-minimal.yaml
//     (version 2026.44.0, in parts)
//   - https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/
//   - https://developer.okta.com/docs/reference/rl2-limits/
//   - https://developer.okta.com/docs/reference/core-okta-api/
//
// Not confirmed in those, so that a real organisation has to show it:
//
//   - The field names of users, groups, group rules and log events (seen only as
//     a summary of the description); an answer that lacks one that decides
//     something is an error or a gap.
//   - GET /api/v1/users/{id}/factors, the shape of /api/v1/iam/assignees/users
//     and GET /api/v1/users/me.
//   - Whether the status filter of applications is needed beside
//     includeNonDeleted (its default leaves inactive ones out, as it reads).
//
// Confirmed in the description: the users listing without a filter omits
// DEPROVISIONED people, and one with a filter returns them. So people are
// listed twice.
//
// Also not confirmed:
//
//   - The names of the rate limit headers, and whether a service application
//     must send DPoP proofs.
//   - The event types of the system log.
//
// Not offered, because the write was not confirmed: removing a group's
// assignment to an application, and giving an application assignment back (the
// description warns that its profile cannot be recovered).
package okta
