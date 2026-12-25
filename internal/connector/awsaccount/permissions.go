package awsaccount

import (
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// need is one group of IAM actions that datactl asks for.
type need struct {
	sid, operation, why string
	optional, orgOnly   bool
	actions             []string
}

// needs is the manifest: every IAM action that any request of this connector
// needs, and nothing else. The policy that the operator page shows is made from
// this list, and a test compares them. sts:GetCallerIdentity needs no
// permission.
var needs = []need{
	{sid: "ServerlessAndBackup", operation: "discover", why: "List serverless warehouses and search collections with their policies, the vaults of AWS Backup with what they protect, and who may start an image.",
		actions: []string{"redshift-serverless:ListNamespaces", "redshift-serverless:ListWorkgroups", "redshift-serverless:ListSnapshots",
			"aoss:ListCollections", "aoss:BatchGetCollection", "aoss:ListSecurityPolicies", "aoss:GetSecurityPolicy", "aoss:ListAccessPolicies", "aoss:GetAccessPolicy",
			"backup:ListBackupVaults", "backup:ListRecoveryPointsByBackupVault", "backup:GetBackupVaultAccessPolicy", "ec2:DescribeImageAttribute"}},
	{sid: "Network", operation: "discover", why: "Know the enabled regions and which security groups are open to the internet.",
		actions: []string{"ec2:DescribeRegions", "ec2:DescribeSecurityGroups"}},
	{sid: "Buckets", operation: "discover", why: "List buckets and read their protection settings. No object is listed or read.",
		actions: []string{"s3:ListAllMyBuckets", "s3:GetBucketPublicAccessBlock", "s3:GetAccountPublicAccessBlock", "s3:GetBucketPolicyStatus", "s3:GetBucketPolicy",
			"s3:GetBucketAcl", "s3:GetEncryptionConfiguration", "s3:GetBucketVersioning", "s3:GetReplicationConfiguration", "s3:GetBucketTagging"}},
	{sid: "Databases", operation: "discover", why: "List database instances, clusters, tables and their snapshots.",
		actions: []string{"rds:DescribeDBInstances", "rds:DescribeDBClusters", "rds:DescribeDBSnapshots", "rds:DescribeDBSnapshotAttributes",
			"rds:DescribeDBClusterSnapshots", "rds:DescribeDBClusterSnapshotAttributes", "redshift:DescribeClusters", "redshift:DescribeClusterSnapshots",
			"dynamodb:ListTables", "dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups", "dynamodb:ListBackups", "dynamodb:GetResourcePolicy", "dynamodb:ListTagsOfResource"}},
	{sid: "SearchAndCache", operation: "discover", why: "List search domains and caches and their snapshots.",
		actions: []string{"es:ListDomainNames", "es:DescribeDomains", "elasticache:DescribeCacheClusters", "elasticache:DescribeReplicationGroups",
			"elasticache:DescribeServerlessCaches", "elasticache:DescribeSnapshots", "memorydb:DescribeClusters", "memorydb:DescribeSnapshots"}},
	{sid: "FilesAndDisks", operation: "discover", why: "List file systems, volumes, snapshots and images of the account.",
		actions: []string{"elasticfilesystem:DescribeFileSystems", "elasticfilesystem:DescribeBackupPolicy", "elasticfilesystem:DescribeFileSystemPolicy",
			"fsx:DescribeFileSystems", "fsx:DescribeBackups", "ec2:DescribeVolumes", "ec2:DescribeSnapshots", "ec2:DescribeSnapshotAttribute", "ec2:DescribeImages"}},
	{sid: "QueuesAndSecrets", operation: "discover", why: "List queues, topics, streams and the names of secrets. No message and no secret value is read.",
		actions: []string{"sqs:ListQueues", "sqs:GetQueueAttributes", "sns:ListTopics", "sns:GetTopicAttributes", "kinesis:ListStreams", "kinesis:DescribeStreamSummary",
			"kinesis:GetResourcePolicy", "kafka:ListClustersV2", "kafka:GetClusterPolicy", "secretsmanager:ListSecrets", "secretsmanager:GetResourcePolicy"}},
	{sid: "AIStores", operation: "discover", why: "List knowledge bases and notebooks and where they read from.",
		actions: []string{"bedrock:ListKnowledgeBases", "bedrock:ListDataSources", "bedrock:GetDataSource", "sagemaker:ListNotebookInstances", "sagemaker:DescribeNotebookInstance"}},
	{sid: "Identities", operation: "permissions", why: "Read who can reach each store.", optional: true,
		actions: []string{"iam:GetAccountAuthorizationDetails", "s3:ListAccessPoints", "s3:GetAccessPointPolicy"}},
	{sid: "Organisation", operation: "discover", why: "List the accounts and take the role in each.", orgOnly: true,
		actions: []string{"organizations:ListAccounts", "organizations:ListAccountsForParent", "organizations:ListOrganizationalUnitsForParent",
			"organizations:ListParents", "organizations:ListPoliciesForTarget", "sts:AssumeRole"}},
}

func manifest() []connector.Permission {
	var out []connector.Permission
	for _, n := range needs {
		why := n.why
		if n.orgOnly {
			why = "Only for an organisation. " + why
		}
		out = append(out, connector.Permission{Operation: n.operation, Grant: strings.Join(n.actions, ", "), Why: why, Optional: n.optional || n.orgOnly,
			Revoke: "Delete the statement, or the whole role, in IAM."})
	}
	return out
}

func allowed(action string, org bool) bool {
	return slices.ContainsFunc(needs, func(n need) bool {
		return (org || !n.orgOnly) && slices.ContainsFunc(n.actions, func(a string) bool { return strings.EqualFold(a, action) })
	})
}

func whyNeeded(action string) string {
	for _, n := range needs {
		if slices.Contains(n.actions, action) {
			return n.sid
		}
	}
	return ""
}
