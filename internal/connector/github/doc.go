// Package github reads GitHub.com, GitHub Enterprise Cloud and GitHub
// Enterprise Server organisations over the REST API: repositories, the files of
// their branches, the added lines of recent commits, issues and pull requests,
// releases and their assets. It tells who can read each repository and removes
// an outside collaborator or a team from a repository, makes a public
// repository private, or deletes a deploy key, through the change contract. It
// runs no git client and no code, and links no GitHub SDK.
//
// Read on 2026-12-26, on docs.github.com and by reading, not by comparing with
// a program: the REST reference for apps, installations, repositories,
// branches, git trees and blobs, commits, issues and comments, releases and
// assets, organisations, members, teams, collaborators, invitations, deploy
// keys and the audit log; "permissions required for GitHub Apps"; generating a
// JSON web token; rate limits, pagination and conditional requests; API
// versions; repository visibility; and the Git LFS pointer format.
//
// Not confirmed in those pages, so a real organisation has to show it:
//
//   - has_wiki on a repository.
//   - GET /repos/{owner}/{repo}/issues/{number} and its comments, and GET
//     /repos/{owner}/{repo}/pulls/{number}/comments (only the repository-wide
//     comment listings were read).
//   - GET /user, used to name a fine-grained token.
//   - The names of audit log actions.
//   - That the collaborators listing with affiliation=outside lists exactly the
//     collaborators who are not members.
//   - Which App permission the audit log needs.
//   - Whether outside collaborators receive the organisation's base permission
//     (taken not to), and who besides the organisation's members reads an
//     internal repository (shown as members of the enterprise who cannot be
//     listed).
//   - Which hosts serve release assets: the hosts that GitHub's meta endpoint
//     lists for downloads are allowed.
//
// Not read: wikis (there is no REST API), Git LFS content (the pointer is said
// to be unread), submodules, Actions artifacts and logs, packages, gists,
// discussions, projects. Single sign-on and IP allow lists have no REST API and
// are not evaluated, nor are custom repository roles beyond the base
// permissions that GitHub reports with them.
package github
