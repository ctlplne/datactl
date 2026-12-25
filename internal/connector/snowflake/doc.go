// Package snowflake reads a Snowflake account through the SQL API and makes
// reviewed revocations with an identity of its own.
//
// It speaks plain HTTPS to the account host. It uses no Snowflake driver.
// Metadata and permissions come from the SNOWFLAKE.ACCOUNT_USAGE views, which
// lag by up to 90 minutes to 3 hours. Sampling reads the tables themselves.
//
// Documentation used, all below https://docs.snowflake.com/en/ and read on
// 2026-12-25 and 2026-12-26:
//
//	developer-guide/sql-api/authenticating      JWT claims, token type header
//	developer-guide/sql-api/submitting-requests request body, requestId, retry
//	developer-guide/sql-api/handling-responses  result sets, partitions
//	developer-guide/sql-api/reference           status codes, async, cancel
//	user-guide/admin-account-identifier         account names and hosts
//	user-guide/oauth-custom                     the refresh token request
//	user-guide/security-access-control-overview role hierarchy, secondary roles
//	user-guide/network-policies                 network rules
//	user-guide/tag-based-masking-policies       masking through tags
//	sql-reference/snowflake-db-roles            who may read which view
//	sql-reference/account-usage                 views and their latency
//	sql-reference/account-usage/{databases,schemata,tables,columns,stages,
//	users,roles,grants_to_roles,grants_to_users,grants_to_shares,shares,
//	policy_references,tag_references,access_history}
//	sql-reference/identifiers-syntax            quoting and case
//	sql-reference/constructs/sample             SAMPLE and SEED
//	sql-reference/sql/{show-grants,show-streams,list,create-user,
//	create-warehouse,grant-privilege,revoke-privilege,revoke-role,
//	revoke-database-role,create-resource-monitor}
//	sql-reference/functions-date-time           DATE_PART
//
// These were written without their reference page open, and a real account has
// to confirm them: CURRENT_USER and the other context functions, TO_VARCHAR,
// LATERAL FLATTEN, SHOW FUTURE GRANTS and its columns (the address tried did
// not exist), and the DROP statements of the removal steps.
//
// Where these pages are silent, the code says so next to the assumption it
// makes. Nothing here has run against a real account.
package snowflake
