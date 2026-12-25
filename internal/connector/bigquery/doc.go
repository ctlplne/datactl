// Package bigquery reads Google BigQuery through its REST API and makes
// reviewed removals with a service account of its own.
//
// Metadata and rows are read without a query where the API has a method for
// it, so they bill no bytes. The two things that need a query, sampling a view
// and reading the job history, set maximumBytesBilled.
//
// Documentation used, read on 2026-12-26, below https://docs.cloud.google.com/:
//
//	bigquery/docs/reference/rest and rest/v2/{datasets,datasets/list,
//	datasets/patch,tables,tables/list,tabledata/list,jobs/query,
//	rowAccessPolicies}
//	bigquery/docs/{access-control,access-control-basic-roles,
//	authorized-views,authorized-datasets,column-level-security-intro,
//	row-level-security-intro,control-access-to-resources-iam,
//	api-performance,information-schema-jobs,managing-table-data}
//	resource-manager/reference/rest/v3/projects/{getIamPolicy,
//	setIamPolicy,testIamPermissions}
//	iam/docs/reference/rest/v1/roles/get
//	bigquery/docs/reference/analytics-hub/rest/v1/projects.locations.dataExchanges.listings
//
// These were written without their reference page open, and a real project has
// to confirm them: the field includedPermissions of a role; get and
// getIamPolicy of folders and organisations; jobs.getQueryResults; the list
// answers of Analytics Hub (dataExchanges, listings, nextPageToken); and the
// sign-in requests, which follow the gcs connector.
//
// Where these pages are silent, the code says so next to the assumption it
// makes. Nothing here has run against a real project.
package bigquery
