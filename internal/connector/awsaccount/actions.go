package awsaccount

import "slices"

// The IAM actions that reach the data of each kind of store or change its
// protection, with what they amount to. The names are those of the service
// authorization reference
// (https://docs.aws.amazon.com/service-authorization/latest/reference/). An
// action that a policy names and this list does not is judged by its verb, so
// that it is never dropped. S3 buckets use the list of the S3 connector.

type actionList map[string][]string // action in lower case to classes

func actions(groups ...string) actionList {
	// groups are pairs of "classes" and "action action ...".
	out := actionList{}
	for i := 0; i+1 < len(groups); i += 2 {
		classes := fields(groups[i])
		for _, a := range fields(groups[i+1]) {
			out[lower(a)] = classes
		}
	}
	return out
}

var (
	rdsActions = actions(
		"read write", "rds-db:connect rds-data:ExecuteStatement rds-data:BatchExecuteStatement",
		"admin", "rds:ModifyDBInstance rds:ModifyDBCluster rds:RebootDBInstance rds:CreateDBSnapshot rds:CreateDBClusterSnapshot rds:RestoreDBInstanceToPointInTime rds:RestoreDBClusterToPointInTime",
		"delete", "rds:DeleteDBInstance rds:DeleteDBCluster",
		"list", "rds:DescribeDBInstances rds:DescribeDBClusters rds:ListTagsForResource")
	snapshotActions = actions(
		"read", "rds:RestoreDBInstanceFromDBSnapshot rds:RestoreDBClusterFromSnapshot rds:CopyDBSnapshot rds:CopyDBClusterSnapshot rds:StartExportTask",
		"share", "rds:ModifyDBSnapshotAttribute rds:ModifyDBClusterSnapshotAttribute",
		"delete", "rds:DeleteDBSnapshot rds:DeleteDBClusterSnapshot",
		"list", "rds:DescribeDBSnapshots rds:DescribeDBClusterSnapshots")
	elastiCacheActions = actions(
		"read write", "elasticache:Connect",
		"admin", "elasticache:ModifyCacheCluster elasticache:ModifyReplicationGroup elasticache:ModifyServerlessCache elasticache:ModifyUser elasticache:CreateSnapshot",
		"delete", "elasticache:DeleteCacheCluster elasticache:DeleteReplicationGroup elasticache:DeleteServerlessCache",
		"list", "elasticache:DescribeCacheClusters elasticache:DescribeReplicationGroups")
	cacheSnapshotActions = actions(
		"read", "elasticache:CopySnapshot elasticache:CreateCacheCluster elasticache:CreateReplicationGroup",
		"delete", "elasticache:DeleteSnapshot",
		"list", "elasticache:DescribeSnapshots")
)

// storeActions maps each kind of store to the actions on it.
var storeActions = map[string]actionList{
	"rds_instance": rdsActions, "rds_cluster": rdsActions, "aurora_cluster": rdsActions, "docdb_cluster": rdsActions, "neptune_cluster": rdsActions,
	"rds_snapshot": snapshotActions, "rds_cluster_snapshot": snapshotActions,
	"redshift_cluster": actions(
		"read write", "redshift:GetClusterCredentials redshift:GetClusterCredentialsWithIAM redshift-data:ExecuteStatement redshift-data:BatchExecuteStatement",
		"admin", "redshift:ModifyCluster redshift:CreateClusterSnapshot redshift:RestoreFromClusterSnapshot",
		"delete", "redshift:DeleteCluster",
		"list", "redshift:DescribeClusters"),
	"redshift_snapshot": actions(
		"read", "redshift:RestoreFromClusterSnapshot redshift:CopyClusterSnapshot",
		"share", "redshift:AuthorizeSnapshotAccess",
		"delete", "redshift:DeleteClusterSnapshot",
		"list", "redshift:DescribeClusterSnapshots"),
	"redshift_serverless": actions(
		"read write", "redshift-serverless:GetCredentials redshift-data:ExecuteStatement redshift-data:BatchExecuteStatement",
		"admin", "redshift-serverless:UpdateNamespace redshift-serverless:UpdateWorkgroup redshift-serverless:CreateSnapshot",
		"delete", "redshift-serverless:DeleteNamespace redshift-serverless:DeleteWorkgroup",
		"list", "redshift-serverless:GetNamespace redshift-serverless:ListNamespaces"),
	"redshift_serverless_snapshot": actions(
		"read", "redshift-serverless:RestoreFromSnapshot",
		"share", "redshift-serverless:PutResourcePolicy",
		"delete", "redshift-serverless:DeleteSnapshot",
		"list", "redshift-serverless:ListSnapshots"),
	"opensearch_collection": actions(
		"admin", "aoss:UpdateCollection aoss:CreateAccessPolicy aoss:UpdateAccessPolicy aoss:UpdateSecurityPolicy",
		"delete", "aoss:DeleteCollection",
		"list", "aoss:BatchGetCollection aoss:ListCollections"),
	"backup_vault": actions(
		"read", "backup:StartRestoreJob backup:StartCopyJob",
		"delete", "backup:DeleteRecoveryPoint backup:DeleteBackupVault",
		"admin", "backup:PutBackupVaultAccessPolicy backup:DeleteBackupVaultAccessPolicy",
		"list", "backup:DescribeBackupVault backup:ListBackupVaults"),
	"dynamodb_table": actions(
		"read", "dynamodb:GetItem dynamodb:BatchGetItem dynamodb:Query dynamodb:Scan dynamodb:PartiQLSelect dynamodb:GetRecords dynamodb:ExportTableToPointInTime dynamodb:ConditionCheckItem",
		"write", "dynamodb:PutItem dynamodb:UpdateItem dynamodb:BatchWriteItem dynamodb:PartiQLInsert dynamodb:PartiQLUpdate",
		"delete", "dynamodb:DeleteItem dynamodb:DeleteTable dynamodb:PartiQLDelete dynamodb:DeleteBackup",
		"admin", "dynamodb:UpdateTable dynamodb:PutResourcePolicy dynamodb:DeleteResourcePolicy dynamodb:CreateBackup dynamodb:RestoreTableFromBackup dynamodb:RestoreTableToPointInTime dynamodb:UpdateContinuousBackups",
		"list", "dynamodb:DescribeTable dynamodb:ListTables"),
	"opensearch_domain": actions(
		"read", "es:ESHttpGet es:ESHttpHead",
		"write", "es:ESHttpPost es:ESHttpPut es:ESHttpPatch",
		"delete", "es:ESHttpDelete es:DeleteDomain",
		"admin", "es:UpdateDomainConfig",
		"list", "es:DescribeDomain es:DescribeDomains"),
	"elasticache_cluster": elastiCacheActions, "elasticache_replication_group": elastiCacheActions, "elasticache_serverless": elastiCacheActions,
	"elasticache_snapshot": cacheSnapshotActions,
	"memorydb_cluster": actions(
		"read write", "memorydb:connect",
		"admin", "memorydb:UpdateCluster memorydb:UpdateUser memorydb:CreateSnapshot",
		"delete", "memorydb:DeleteCluster",
		"list", "memorydb:DescribeClusters"),
	"memorydb_snapshot": actions(
		"read", "memorydb:CopySnapshot memorydb:CreateCluster",
		"delete", "memorydb:DeleteSnapshot",
		"list", "memorydb:DescribeSnapshots"),
	"efs_file_system": actions(
		"read", "elasticfilesystem:ClientMount",
		"write", "elasticfilesystem:ClientWrite",
		"admin", "elasticfilesystem:ClientRootAccess elasticfilesystem:PutFileSystemPolicy elasticfilesystem:DeleteFileSystemPolicy",
		"delete", "elasticfilesystem:DeleteFileSystem",
		"list", "elasticfilesystem:DescribeFileSystems"),
	"fsx_file_system": actions(
		"admin", "fsx:UpdateFileSystem fsx:CreateBackup",
		"delete", "fsx:DeleteFileSystem",
		"list", "fsx:DescribeFileSystems"),
	"fsx_backup": actions(
		"read", "fsx:CreateFileSystemFromBackup fsx:CopyBackup",
		"delete", "fsx:DeleteBackup",
		"list", "fsx:DescribeBackups"),
	"ebs_volume": actions(
		"read write", "ec2:AttachVolume",
		"read", "ec2:CreateSnapshot ec2:CreateSnapshots",
		"admin", "ec2:ModifyVolume",
		"delete", "ec2:DeleteVolume",
		"list", "ec2:DescribeVolumes"),
	"ebs_snapshot": actions(
		"read", "ec2:CreateVolume ec2:CopySnapshot ebs:GetSnapshotBlock ebs:ListSnapshotBlocks",
		"share", "ec2:ModifySnapshotAttribute",
		"delete", "ec2:DeleteSnapshot",
		"list", "ec2:DescribeSnapshots"),
	"ami": actions(
		"read", "ec2:RunInstances ec2:CopyImage",
		"share", "ec2:ModifyImageAttribute",
		"delete", "ec2:DeregisterImage",
		"list", "ec2:DescribeImages"),
	"sqs_queue": actions(
		"read", "sqs:ReceiveMessage",
		"write", "sqs:SendMessage",
		"delete", "sqs:DeleteMessage sqs:PurgeQueue sqs:DeleteQueue",
		"admin", "sqs:SetQueueAttributes sqs:AddPermission sqs:RemovePermission",
		"list", "sqs:GetQueueAttributes sqs:GetQueueUrl sqs:ListQueues"),
	"sns_topic": actions(
		"read", "sns:Subscribe",
		"write", "sns:Publish",
		"delete", "sns:DeleteTopic",
		"admin", "sns:SetTopicAttributes sns:AddPermission sns:RemovePermission",
		"list", "sns:GetTopicAttributes sns:ListTopics"),
	"kinesis_stream": actions(
		"read", "kinesis:GetRecords kinesis:GetShardIterator kinesis:SubscribeToShard",
		"write", "kinesis:PutRecord kinesis:PutRecords",
		"delete", "kinesis:DeleteStream",
		"admin", "kinesis:PutResourcePolicy kinesis:DeleteResourcePolicy kinesis:StartStreamEncryption kinesis:StopStreamEncryption",
		"list", "kinesis:DescribeStreamSummary kinesis:ListStreams"),
	"msk_cluster": actions(
		"read", "kafka-cluster:ReadData",
		"write", "kafka-cluster:WriteData kafka-cluster:WriteDataIdempotently",
		"delete", "kafka-cluster:DeleteTopic kafka:DeleteCluster",
		"admin", "kafka-cluster:AlterCluster kafka:UpdateClusterConfiguration kafka:PutClusterPolicy kafka:UpdateConnectivity",
		"list", "kafka-cluster:Connect kafka:DescribeClusterV2 kafka:ListClustersV2"),
	"secret": actions(
		"read", "secretsmanager:GetSecretValue secretsmanager:BatchGetSecretValue",
		"write", "secretsmanager:PutSecretValue secretsmanager:UpdateSecret",
		"delete", "secretsmanager:DeleteSecret",
		"admin", "secretsmanager:PutResourcePolicy secretsmanager:DeleteResourcePolicy secretsmanager:RotateSecret",
		"list", "secretsmanager:DescribeSecret secretsmanager:ListSecrets"),
	"bedrock_knowledge_base": actions(
		"read", "bedrock:Retrieve bedrock:RetrieveAndGenerate",
		"admin", "bedrock:UpdateKnowledgeBase bedrock:CreateDataSource bedrock:UpdateDataSource",
		"delete", "bedrock:DeleteKnowledgeBase",
		"list", "bedrock:GetKnowledgeBase bedrock:ListKnowledgeBases"),
	"sagemaker_notebook": actions(
		"read write admin", "sagemaker:CreatePresignedNotebookInstanceUrl",
		"admin", "sagemaker:UpdateNotebookInstance sagemaker:StartNotebookInstance",
		"delete", "sagemaker:DeleteNotebookInstance",
		"list", "sagemaker:DescribeNotebookInstance sagemaker:ListNotebookInstances"),
}

// storeKinds are all kinds of store that a statement can be about, in a
// stable order.
func storeKinds() []string {
	out := []string{"s3_bucket"}
	for k := range storeActions {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// otherResources are the services whose actions name resources that are not
// the store itself, such as a database user or a topic of a cluster.
var otherResources = map[string]bool{"rds-db": true, "kafka-cluster": true, "ebs": true}
