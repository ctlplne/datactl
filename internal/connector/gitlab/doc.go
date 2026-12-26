// Package gitlab reads a GitLab group (GitLab.com, Dedicated or self-managed)
// over the REST API: its subgroups and projects, the files of their branches,
// the added lines of recent commits, issues, merge requests and their notes,
// snippets and wikis, and the names and sizes of uploads, packages and job
// artifacts. It tells who reaches each part of a project and ends one
// membership or group share, makes a project private, or revokes one deploy key
// or deploy token through the change contract. No GitLab SDK is linked.
//
// Read on 2026-12-26, by reading and not by comparing with a program:
// docs.gitlab.com/api/ rest, rest/authentication, personal_access_tokens,
// users, groups, projects, project_members, group_members, repositories,
// commits, repository_files, issues, notes, merge_requests, project_snippets,
// wikis, project_markdown_uploads, packages, jobs, job_artifacts, deploy_keys,
// deploy_tokens, project_access_tokens, group_access_tokens, audit_events;
// docs.gitlab.com/user/permissions, user/public_access and
// user/project/members/sharing_projects_groups.
//
// Not confirmed in those pages, so that a real instance has to show it. Where
// it decides who reads, the answer stays open ("possible"), not allowed:
//
//   - Whether a Guest reads the code of a private project (the pages disagree),
//     and which role reads wikis, snippets, packages and job artifacts.
//   - Whether the author and assignees of a confidential issue read it below
//     the Planner role (they are not shown).
//   - The answers of some writes (removing a member, changing visibility,
//     sharing a project): each write is read back. The request lines and
//     required attributes of every write were read on the pages.
//   - expires_at of a project's shared_with_groups.
//   - The fields of audit event details, and the names of events.
//   - That a token's user_id is the bot member that carries its rights.
//   - The response of the project-level merge request listing.
//
// Not read: protected branch rules (writing is left open for them), custom
// roles, external users (who do not read internal projects), administrators of
// the instance, enforced single sign-on. The content of uploads, packages and
// job artifacts is not read: they are listed with their names and sizes.
package gitlab
