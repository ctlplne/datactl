// Package atlassian reads Confluence Cloud and Jira Cloud, as two connector
// kinds that share a client: it lists spaces, pages, projects, issues and
// attachments, tells who can read them, and removes one page restriction
// exception or one space permission through the change contract. It speaks HTTP
// itself; no Atlassian SDK is linked.
//
// Read on 2026-12-26, the OpenAPI descriptions that Atlassian's reference pages
// are made from, under https://dac-static.atlassian.com/cloud/:
// confluence/openapi-v2.v3.json, confluence/swagger.v3.json and
// jira/platform/swagger-v3.v3.json. operations_test.go lists, for every
// request, the parameters, scope and fields taken from them. Also:
//
//   - https://support.atlassian.com/user-management/docs/manage-api-tokens-for-service-accounts/
//   - https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/
//   - https://support.atlassian.com/user-management/docs/create-oauth-2-0-credential-for-service-accounts/
//   - https://developer.atlassian.com/cloud/confluence/rate-limiting/
//   - https://developer.atlassian.com/cloud/jira/platform/rate-limiting/
//   - https://support.atlassian.com/confluence-cloud/docs/add-or-remove-page-restrictions/
//   - https://support.atlassian.com/jira/kb/retrieve-my-atlassian-sites-cloud-id/
//
// What the descriptions do not say, so that a real site has to confirm it:
//
//   - Jira gives issue fields as an open object: fields.security {id},
//     fields.updated and its format, fields.comment as a page of comments,
//     fields.project, reporter, assignee and custom fields.
//   - Which of parameter and value of a permission holder carries what. value is
//     taken for the ID where there is one.
//   - What identifier of a comment's visibility holds; it is taken for the
//     group's or project role's ID.
//   - That the search "level is not EMPTY" finds the issues with a security
//     level, and the date format and time zone of JQL.
//   - Whether a page without a parent has parentId null or none.
//   - How anonymous access shows in the permissions of a space: the principal
//     types are user, group and role. A role is shown as people who cannot be
//     listed.
//   - The next link of the CQL search.
//   - What a site answers to a request without a credential: that the thing is
//     returned when it is public, and 401, 403, 404 or a redirect to a sign-in
//     page when it is not.
//
// Not evaluated: Confluence's product access ("can use"), whether space
// administrators can read restricted pages, space roles, public access links
// (no listing operation is described), restrictions of folders above pages;
// Jira's product licences, attachments of restricted comments, and who a board
// or filter is shared with.
package atlassian
