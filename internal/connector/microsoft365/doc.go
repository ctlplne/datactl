// Package microsoft365 reads SharePoint Online, OneDrive, Teams and Exchange
// Online through Microsoft Graph v1.0, and removes one sharing link or one
// direct grant through the change contract.
//
// It speaks the public REST protocol itself over the egress policy of the
// source. No Microsoft SDK is linked. Every request and field follows these
// pages; where they are silent the code says so. They were read on 2026-12-25
// and 2026-12-26. The page of driveitem-get does not itself mention
// @microsoft.graph.downloadUrl or parentReference.path: the address is given by
// driveitem-get-content, the path by the itemReference resource.
//
// Sign-in and clouds:
//   - https://learn.microsoft.com/en-us/graph/deployments
//   - https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
//   - https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
//   - https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation
//
// Sites, drives, files and lists:
//   - https://learn.microsoft.com/en-us/graph/api/site-getallsites
//   - https://learn.microsoft.com/en-us/graph/api/site-get
//   - https://learn.microsoft.com/en-us/graph/api/drive-list
//   - https://learn.microsoft.com/en-us/graph/api/driveitem-delta
//   - https://learn.microsoft.com/en-us/graph/api/driveitem-get
//   - https://learn.microsoft.com/en-us/graph/api/driveitem-get-content
//   - https://learn.microsoft.com/en-us/graph/api/driveitem-list-children
//   - https://learn.microsoft.com/en-us/graph/api/list-list
//   - https://learn.microsoft.com/en-us/graph/api/list-list-columns
//   - https://learn.microsoft.com/en-us/graph/api/listitem-list
//
// Permissions and changes:
//   - https://learn.microsoft.com/en-us/graph/api/driveitem-list-permissions
//   - https://learn.microsoft.com/en-us/graph/api/resources/permission
//   - https://learn.microsoft.com/en-us/graph/api/resources/sharepointidentityset
//   - https://learn.microsoft.com/en-us/graph/api/permission-delete
//   - https://learn.microsoft.com/en-us/graph/api/permission-update (roles only:
//     an expiry cannot be set on an existing link, so the connector offers none)
//   - https://learn.microsoft.com/en-us/graph/api/driveitem-invite
//   - https://learn.microsoft.com/en-us/graph/permissions-selected-overview
//
// Identities, Teams and mail:
//   - https://learn.microsoft.com/en-us/graph/api/user-list
//   - https://learn.microsoft.com/en-us/graph/api/group-get
//   - https://learn.microsoft.com/en-us/graph/api/group-list-members
//   - https://learn.microsoft.com/en-us/graph/api/group-list-owners
//   - SharePoint's REST interface: see sharepoint.go
//   - https://learn.microsoft.com/en-us/graph/api/teams-list
//   - https://learn.microsoft.com/en-us/graph/api/team-list-allchannels
//   - https://learn.microsoft.com/en-us/graph/api/channel-list-allmembers
//   - https://learn.microsoft.com/en-us/graph/api/channel-get-filesfolder
//   - https://learn.microsoft.com/en-us/graph/api/channel-list-messages
//   - https://learn.microsoft.com/en-us/graph/api/chatmessage-get
//   - https://learn.microsoft.com/en-us/graph/api/user-list-mailfolders
//   - https://learn.microsoft.com/en-us/graph/api/mailfolder-list-childfolders
//   - https://learn.microsoft.com/en-us/graph/api/user-list-messages
//   - https://learn.microsoft.com/en-us/graph/api/message-get (MIME with $value)
//   - https://learn.microsoft.com/en-us/graph/outlook-immutable-id
//   - https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac
//
// Labels and load:
//   - https://learn.microsoft.com/en-us/graph/api/driveitem-extractsensitivitylabels
//   - https://learn.microsoft.com/en-us/graph/api/driveitem-getretentionlabel
//   - https://learn.microsoft.com/en-us/graph/metered-api-list
//   - https://learn.microsoft.com/en-us/graph/throttling-limits
//   - https://learn.microsoft.com/en-us/sharepoint/dev/general-development/how-to-avoid-getting-throttled-or-blocked-in-sharepoint-online
//   - https://learn.microsoft.com/en-us/graph/errors
package microsoft365
