// Package googleworkspace is the connector for Google Workspace: Drive (shared
// drives and the My Drive of each user in scope), Gmail, and the directory.
//
// It signs in as a service account with domain-wide delegation and acts for
// one person at a time. Delegation lets a key act for anybody in the domain,
// so every token passes one gate (session.token): it is only asked for a
// person inside the configured scope, or for the named administrator with
// directory and administrative read scopes.
//
// It speaks the public REST APIs over netx with no Google client library.
//
// # Requests
//
// Each request and the reference page it was checked against, with the date of
// reading. "D" stands for https://developers.google.com/workspace/drive/api,
// "G" for https://developers.google.com/workspace/gmail/api, "A" for
// https://developers.google.com/workspace/admin/directory/reference/rest/v1.
// Quota units are the pages' own; the connector does not count them, its
// budget counts requests.
//
//	Request                                          Page                                    Read        Quota units
//	POST oauth2.googleapis.com/token (jwt-bearer,    developers.google.com/identity/         2026-12-25  -
//	  claims iss scope aud iat exp sub)                protocols/oauth2/service-account
//	POST sts /v1/token (JSON: grantType audience     docs.cloud.google.com/iam/docs/         2026-12-25  -
//	  scope requestedTokenType subjectToken(Type))     reference/sts/rest/v1/TopLevel/token
//	POST iamcredentials /v1/projects/-/              docs.cloud.google.com/iam/docs/         2026-12-25  -
//	  serviceAccounts/EMAIL:signJwt {payload}          reference/credentials/rest/v1/
//	                                                   projects.serviceAccounts/signJwt
//	GET /drive/v3/files: corpora q pageSize(<=1000)  D/reference/rest/v3/files/list          2026-12-25  100
//	  pageToken fields supportsAllDrives               D/guides/ref-search-terms
//	  driveId includeItemsFromAllDrives includeLabels
//	GET /drive/v3/files/ID fields supportsAllDrives  D/reference/rest/v3/files/get           2026-12-25  5
//	GET /drive/v3/files/ID?alt=media, Range          D/guides/manage-downloads               2026-12-25  200
//	GET /drive/v3/files/ID/export mimeType (10 MB)   D/reference/rest/v3/files/export        2026-12-25  200
//	GET /drive/v3/about fields (required)            D/reference/rest/v3/about/get           2026-12-25  5
//	GET /drive/v3/drives pageSize(<=100) fields      D/reference/rest/v3/drives/list         2026-12-25  100
//	  useDomainAdminAccess (drive or drive.readonly)
//	GET /drive/v3/changes/startPageToken driveId     D/reference/rest/v3/changes/            2026-12-25  5
//	  supportsAllDrives                                getStartPageToken
//	GET /drive/v3/changes pageToken pageSize fields  D/reference/rest/v3/changes/list        2026-12-25  100
//	  includeRemoved includeCorpusRemovals             D/reference/rest/v3/changes
//	  restrictToMyDrive driveId supportsAllDrives      D/guides/about-changes
//	  includeItemsFromAllDrives
//	GET .../files/ID/permissions pageSize(<=100)     D/reference/rest/v3/permissions/list    2026-12-25  100
//	  fields supportsAllDrives useDomainAdminAccess    D/reference/rest/v3/permissions
//	GET .../permissions/PID                          D/reference/rest/v3/permissions/get     2026-12-25  5
//	DELETE .../permissions/PID                       D/reference/rest/v3/permissions/delete  2026-12-25  50
//	PATCH .../permissions/PID {expirationTime}       D/reference/rest/v3/permissions/update  2026-12-25  50
//	  removeExpiration
//	POST .../permissions sendNotificationEmail       D/reference/rest/v3/permissions/create  2026-12-25  50
//	  (users and groups only)                          D/guides/handle-errors
//	GET drivelabels /v2/labels publishedOnly view    developers.google.com/workspace/drive/  2026-12-25  -
//	  useAdminAccess pageSize(<=200) pageToken         labels/reference/rest/v2/labels/list
//	GET /gmail/v1/users/U/profile                    G/reference/rest/v1/users/getProfile    2026-12-25  1
//	GET /gmail/v1/users/U/labels                     G/reference/rest/v1/users.labels/list   2026-12-25  1
//	GET /gmail/v1/users/U/messages maxResults(<=500) G/reference/rest/v1/users.messages/list 2026-12-25  5
//	  pageToken includeSpamTrash
//	GET .../messages/ID format=minimal|metadata|raw  G/reference/rest/v1/users.messages/get  2026-12-25  20 (raw 60)
//	  metadataHeaders                                  G/reference/quota
//	GET /gmail/v1/users/U/history startHistoryId     G/reference/rest/v1/users.history/list  2026-12-25  2
//	  maxResults(<=500) pageToken                      G/guides/sync
//	GET /admin/directory/v1/users customer           A/users/list                            2026-12-25  -
//	  maxResults pageToken fields
//	GET /admin/directory/v1/groups customer          A/groups/list                           2026-12-25  -
//	  maxResults(<=200) pageToken
//	GET .../groups/G/members maxResults(<=200)       A/members/list, A/members               2026-12-25  -
//	GET .../customer/C/domains                       A/domains/list, A/domains,              2026-12-25  -
//	                                                   A/domainAliases
//
// # What the pages leave open
//
// The connector assumes the following; a tenant has to confirm them.
//
//   - The reason of an export over 10 MB (exportSizeLimitExceeded and
//     fileNotExportable are recognised) and of a disabled download
//     (cannotDownloadFile, downloadRestrictedForRevision).
//   - The status of a change page token that is no longer accepted. The
//     reference says start tokens do not expire; 400, 404 and 410 are treated
//     as expired.
//   - Which formats the gmail.metadata scope allows in messages.get (minimal
//     and metadata are used with it).
//   - The largest maxResults of users.list (500 is sent).
//   - The values of the view parameter of labels.list (LABEL_VIEW_BASIC).
//   - That 'root' folders of a My Drive are never among the listed folders.
//   - Whether inherited permission changes are recorded per descendant in a My
//     Drive as the guide says for shared drives, and whether a membership
//     change of a shared drive records each item. The connector lists
//     everything again after a drive-level change.
//   - That sts.googleapis.com accepts the JSON form as documented.
package googleworkspace
