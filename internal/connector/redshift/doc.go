// Package redshift reads Amazon Redshift, provisioned and serverless, through
// the Redshift Data API or over the PostgreSQL protocol, and makes reviewed
// revocations with a user of its own.
//
// A plain user sees only part of the grants and policies of a warehouse. What
// cannot be seen is reported as a gap of the database or schema, and row-level
// security and masking as unknown, never as absent.
//
// Documentation used, read on 2026-12-26, below https://docs.aws.amazon.com/:
//
//	redshift-data/latest/APIReference/API_{ExecuteStatement,
//	DescribeStatement,GetStatementResult}
//	redshift/latest/mgmt/data-api
//	redshift/latest/dg/{cm_chap_system-tables,r_roles-default,
//	r_roles-system-privileges,r_REVOKE,r_SHOW_GRANTS,
//	r_SVV_ALL_SCHEMAS,r_SVV_ALL_TABLES,r_SVV_ALL_COLUMNS,r_SVV_DATASHARES,
//	r_SVV_USER_INFO,r_SVV_USER_GRANTS,r_SVV_ROLE_GRANTS,r_SVV_ROLES,
//	r_SVV_RELATION_PRIVILEGES,r_SVV_SCHEMA_PRIVILEGES,
//	r_SVV_DATABASE_PRIVILEGES,r_SVV_COLUMN_PRIVILEGES,
//	r_SVV_DEFAULT_PRIVILEGES,r_SVV_SYSTEM_PRIVILEGES,r_SVV_RLS_RELATION,
//	r_SVV_RLS_ATTACHED_POLICY,r_SVV_ATTACHED_MASKING_POLICY,
//	SYS_QUERY_HISTORY,SYS_QUERY_DETAIL}
//
// The names of the API operations and the request protocol come from the AWS
// SDK for Go module redshiftdata.
//
// Written without their reference page open, so a real warehouse has to
// confirm them: PG_USER, PG_GROUP, PG_CLASS, PG_NAMESPACE and PG_VIEWS,
// SVV_TABLE_INFO, PG_GET_LATE_BINDING_VIEW_COLS, SVV_DATASHARE_OBJECTS and
// SVV_DATASHARE_CONSUMERS. Nothing has run against a real warehouse.
package redshift
