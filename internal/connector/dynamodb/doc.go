// Package dynamodb reads Amazon DynamoDB tables without changing them.
//
// Who can reach a table is evaluated as the account connector does it
// (awsaccount.TableAccess): IAM identities and their policies, role trust and
// the resource policies of the tables. A scan sends list, describe, get and
// Scan requests. Scan uses read capacity, which the source limits.
//
// Vendor pages, read on 2026-12-26, below
// https://docs.aws.amazon.com/amazondynamodb/latest/:
//
//	APIReference/API_ListTables.html, API_DescribeTable.html
//	APIReference/API_Scan.html                  segments, Limit, consumed capacity
//	APIReference/API_DescribeContinuousBackups.html, API_ListBackups.html
//	APIReference/API_ListExports.html, API_DescribeExport.html
//	APIReference/API_DescribeTimeToLive.html
//	APIReference/API_GetResourcePolicy.html, API_PutResourcePolicy.html,
//	    API_DeleteResourcePolicy.html           ExpectedRevisionId, NO_POLICY
//	APIReference/API_streams_DescribeStream.html, _GetShardIterator, _GetRecords
//	developerguide/Streams.html                 records are kept for 24 hours
//	developerguide/specifying-conditions.html   dynamodb:LeadingKeys
//
// DynamoDB Local is not used: its licence has not been accepted for this
// project.
package dynamodb
