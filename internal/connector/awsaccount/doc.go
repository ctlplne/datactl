// Package awsaccount reads which data stores an AWS account, or every account
// of an AWS organisation, holds, what protects them and who can reach them. It
// reads control plane metadata only. No object, row, message or secret value is
// ever asked for.
//
// Requests and answers are encoded by the service modules of the AWS SDK for
// Go v2, which AWS generates from its service models, so the field names are
// the vendor's own. The default credential chain is not used.
//
// The pages that the behaviour was read from, on 2026-12-25 and 2026-12-26,
// all below https://docs.aws.amazon.com/:
//
//	AmazonRDS/latest/APIReference/: API_DescribeDBInstances, API_DescribeDBClusters, API_DescribeDBSnapshots, API_DescribeDBSnapshotAttributes, API_DescribeDBClusterSnapshots, API_DescribeDBClusterSnapshotAttributes
//	AWSEC2/latest/APIReference/: API_DescribeSecurityGroups, API_DescribeSnapshots, API_DescribeSnapshotAttribute, API_DescribeVolumes, API_DescribeImages, errors-overview
//	redshift/latest/APIReference/: API_DescribeClusters, API_DescribeClusterSnapshots
//	amazondynamodb/latest/APIReference/: API_ListTables, API_DescribeTable, API_DescribeContinuousBackups, API_ListBackups, API_GetResourcePolicy, API_ListTagsOfResource
//	amazondynamodb/latest/developerguide/encryption.usagenotes.html
//	opensearch-service/latest/APIReference/: API_ListDomainNames, API_DescribeDomains
//	AmazonElastiCache/latest/APIReference/: API_DescribeReplicationGroups, API_DescribeCacheClusters, API_DescribeSnapshots, API_DescribeServerlessCaches
//	memorydb/latest/APIReference/: API_DescribeClusters, API_DescribeSnapshots
//	memorydb/latest/devguide/at-rest-encryption.html
//	efs/latest/ug/: API_DescribeFileSystems, API_DescribeFileSystemPolicy, API_DescribeBackupPolicy, iam-access-control-nfs-efs
//	fsx/latest/APIReference/: API_DescribeFileSystems, API_DescribeBackups
//	AWSSimpleQueueService/latest/APIReference/: API_ListQueues, API_GetQueueAttributes
//	sns/latest/api/: API_ListTopics, API_GetTopicAttributes
//	kinesis/latest/APIReference/: API_ListStreams, API_DescribeStreamSummary, API_GetResourcePolicy
//	MSK/2.0/APIReference/v2-clusters.html, msk/latest/developerguide/public-access.html, msk/1.0/apireference/clusters-clusterarn-policy.html
//	secretsmanager/latest/apireference/: API_ListSecrets, API_GetResourcePolicy
//	bedrock/latest/APIReference/: API_agent_ListKnowledgeBases, API_agent_ListDataSources, API_agent_GetDataSource
//	sagemaker/latest/APIReference/: API_ListNotebookInstances, API_DescribeNotebookInstance
//	organizations/latest/APIReference/: API_ListAccounts, API_ListAccountsForParent, API_ListOrganizationalUnitsForParent, API_ListPoliciesForTarget, API_ListParents
//	IAM/latest/APIReference/: API_GetAccountAuthorizationDetails
//	IAM/latest/UserGuide/: reference_policies_evaluation-logic_policy-eval-denyallow, confused-deputy
//	STS/latest/APIReference/API_AssumeRole.html
//	service-authorization/latest/reference/ (action names)
//	AWSEC2/latest/APIReference/: API_DescribeImageAttribute, API_LaunchPermission
//	redshift-serverless/latest/APIReference/: API_ListNamespaces, API_ListWorkgroups, API_ListSnapshots
//	opensearch-service/latest/ServerlessAPIReference/: API_ListCollections, API_BatchGetCollection, API_ListSecurityPolicies, API_GetSecurityPolicy, API_ListAccessPolicies, API_GetAccessPolicy
//	opensearch-service/latest/developerguide/: serverless-network, serverless-data-access
//	aws-backup/latest/devguide/: API_ListBackupVaults, API_ListRecoveryPointsByBackupVault, API_GetBackupVaultAccessPolicy
//
// Where the documentation is silent:
//   - ElastiCache clusters and replication groups and MemoryDB have no field
//     for a public address.
//   - how many domains DescribeDomains accepts in one call. Five are asked for.
//   - what Kinesis and Secrets Manager answer when no resource policy is
//     attached, and what an absent encryption setting of SNS means.
//   - where a managed Bedrock knowledge base keeps its data.
//   - whether the policy of OpenSearch Serverless is a JSON value or a string:
//     the reference says one and the guide shows the other; both are read.
//
// S3 settings, access points and the reading of policy documents are those of
// the S3 connector.
package awsaccount
