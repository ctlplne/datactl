// Package slack reads Slack workspaces and Enterprise Grid organisations
// through the Web API, tells who can read channels and files, and removes a
// public file link or one guest from one channel through the change contract.
//
// It speaks HTTP itself over the egress policy of the source; no Slack SDK is
// linked. The pages below were read on 2026-12-26.
//
//   - https://docs.slack.dev/reference/methods/auth.test
//   - https://docs.slack.dev/reference/methods/team.info
//   - https://docs.slack.dev/reference/methods/users.list
//   - https://docs.slack.dev/reference/objects/user-object
//   - https://docs.slack.dev/reference/methods/conversations.list
//   - https://docs.slack.dev/reference/objects/conversation-object
//   - https://docs.slack.dev/reference/methods/conversations.members
//   - https://docs.slack.dev/reference/methods/conversations.history
//   - https://docs.slack.dev/reference/methods/conversations.replies
//   - https://docs.slack.dev/reference/events/message
//   - https://docs.slack.dev/reference/methods/usergroups.list
//   - https://docs.slack.dev/reference/methods/usergroups.users.list
//   - https://docs.slack.dev/reference/methods/files.list
//   - https://docs.slack.dev/reference/methods/files.info
//   - https://docs.slack.dev/reference/objects/file-object
//   - https://docs.slack.dev/messaging/working-with-files (downloading)
//   - https://docs.slack.dev/reference/methods/files.revokePublicURL
//   - https://docs.slack.dev/reference/methods/conversations.kick
//   - https://docs.slack.dev/reference/methods/admin.teams.list
//   - https://docs.slack.dev/reference/methods/admin.apps.approved.list
//   - https://docs.slack.dev/reference/methods/admin.conversations.search
//   - https://docs.slack.dev/admins/audit-logs-api
//   - https://docs.slack.dev/reference/audit-logs-api/methods-actions-reference
//   - https://docs.slack.dev/apis/web-api/rate-limits
//   - https://docs.slack.dev/apis/web-api/pagination
//   - https://slack.com/help/articles/202518103-Understand-guest-roles-in-Slack
//   - https://slack.com/help/articles/360017938993-What-is-a-channel
//
// What these pages do not say, and a real workspace has to confirm: whether
// message objects carry reply_count in conversations.history (the replies page
// shows it), which file type a canvas has in files.list, which hosts serve
// url_private besides files.slack.com, and whether a bot token may read the
// members of a public channel that it is not in. The Discovery API has no
// public documentation (its page answered 404) and is not used.
package slack
