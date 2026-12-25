package awsaccount

import (
	"strings"
	"testing"
)

const (
	acct  = "111111111111"
	other = "222222222222"
	eu    = "eu-west-1"
)

func arn(service, resource string) string {
	return "arn:aws:" + service + ":" + eu + ":" + acct + ":" + resource
}

var openGroup = x("item", text("groupId", "sg-open"), x("ipPermissions", x("item", text("ipProtocol", "tcp"), text("fromPort", "3306"), text("toPort", "3306"),
	x("ipRanges", x("item", text("cidrIp", "0.0.0.0/0"))))))

var closedGroup = x("item", text("groupId", "sg-closed"), x("ipPermissions", x("item", text("ipProtocol", "tcp"), text("fromPort", "0"), text("toPort", "65535"),
	x("ipRanges", x("item", text("cidrIp", "10.0.0.0/8"))))))

func publicPolicy(resource, action string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"` + action + `","Resource":"` + resource + `"}]}`
}

// world fills the stand-in with one of every kind of store.
func world(t *testing.T) *fakeAWS {
	t.Helper()
	f := newFake(t)
	f.ops["sts:GetCallerIdentity"] = func(call) reply {
		return queryOK("GetCallerIdentity", text("Arn", "arn:aws:iam::"+acct+":user/datactl-scan")+text("Account", acct)+text("UserId", "AIDAEXAMPLE"))
	}
	f.ops["ec2:DescribeRegions"] = func(call) reply {
		return ec2OK("DescribeRegions", x("regionInfo", x("item", text("regionName", eu)), x("item", text("regionName", "us-east-1"))))
	}
	f.ops["ec2:DescribeSecurityGroups"] = ec2List("DescribeSecurityGroups", "securityGroupInfo", []string{openGroup, closedGroup})

	s3Buckets(f)

	rdsInstance := func(name, engine, cluster, sg string, public bool) string {
		parts := []string{text("DBInstanceIdentifier", name), text("DBInstanceArn", arn("rds", "db:"+name)), text("Engine", engine), text("EngineVersion", "8.0.40"),
			text("StorageEncrypted", "true"), text("AllocatedStorage", "20"), text("BackupRetentionPeriod", "0"), text("PubliclyAccessible", boolText(public)),
			x("Endpoint", text("Address", name+".abc.eu-west-1.rds.amazonaws.com"), text("Port", "3306")),
			x("VpcSecurityGroups", x("VpcSecurityGroupMembership", text("VpcSecurityGroupId", sg))),
			x("TagList", x("Tag", text("Key", "team"), text("Value", "shop")))}
		if cluster != "" {
			parts = append(parts, text("DBClusterIdentifier", cluster))
		}
		return x("DBInstance", parts...)
	}
	f.ops["rds:DescribeDBInstances"] = queryList("DescribeDBInstances", "DBInstances", []string{
		rdsInstance("shop-db", "mysql", "", "sg-open", true),
		rdsInstance("orders-1", "aurora-mysql", "orders", "sg-closed", false),
	})
	cluster := func(name, engine string) string {
		return x("DBCluster", text("DBClusterIdentifier", name), text("DBClusterArn", arn("rds", "cluster:"+name)), text("Engine", engine), text("EngineVersion", "8.0"),
			text("StorageEncrypted", "false"), text("BackupRetentionPeriod", "7"), text("Port", "3306"), text("Endpoint", name+".cluster-abc.eu-west-1.rds.amazonaws.com"),
			x("VpcSecurityGroups", x("VpcSecurityGroupMembership", text("VpcSecurityGroupId", "sg-closed"))))
	}
	f.ops["rds:DescribeDBClusters"] = queryList("DescribeDBClusters", "DBClusters", []string{cluster("orders", "aurora-mysql"), cluster("events", "docdb"), cluster("graph", "neptune")})
	f.ops["rds:DescribeDBSnapshots"] = queryList("DescribeDBSnapshots", "DBSnapshots", []string{
		x("DBSnapshot", text("DBSnapshotIdentifier", "shop-db-export"), text("DBSnapshotArn", arn("rds", "snapshot:shop-db-export")), text("DBInstanceIdentifier", "shop-db"),
			text("SnapshotType", "manual"), text("Encrypted", "false"), text("Engine", "mysql")),
	})
	f.ops["rds:DescribeDBSnapshotAttributes"] = func(c call) reply {
		return queryOK("DescribeDBSnapshotAttributes", x("DBSnapshotAttributesResult", text("DBSnapshotIdentifier", "shop-db-export"),
			x("DBSnapshotAttributes", x("DBSnapshotAttribute", text("AttributeName", "restore"), x("AttributeValues", text("AttributeValue", "all"), text("AttributeValue", other))))))
	}

	f.ops["redshift:DescribeClusters"] = queryList("DescribeClusters", "Clusters", []string{x("Cluster", text("ClusterIdentifier", "warehouse"), text("Encrypted", "true"),
		text("PubliclyAccessible", "false"), text("AutomatedSnapshotRetentionPeriod", "1"), x("Endpoint", text("Address", "warehouse.abc.eu-west-1.redshift.amazonaws.com"), text("Port", "5439")))})
	f.ops["redshift:DescribeClusterSnapshots"] = queryList("DescribeClusterSnapshots", "Snapshots", []string{x("Snapshot", text("SnapshotIdentifier", "warehouse-copy"),
		text("ClusterIdentifier", "warehouse"), text("SnapshotType", "manual"), text("Encrypted", "true"), x("AccountsWithRestoreAccess", x("AccountWithRestoreAccess", text("AccountId", other))))})

	f.ops["dynamodb:ListTables"] = func(c call) reply {
		if c.field("ExclusiveStartTableName") == "" {
			return js(map[string]any{"TableNames": []string{"customers"}, "LastEvaluatedTableName": "customers"})
		}
		return js(map[string]any{"TableNames": []string{"sessions"}})
	}
	f.ops["dynamodb:DescribeTable"] = func(c call) reply {
		n := c.field("TableName")
		return js(map[string]any{"Table": map[string]any{"TableName": n, "TableArn": arn("dynamodb", "table/"+n), "TableSizeBytes": 42, "CreationDateTime": 1700000000.0}})
	}
	f.ops["dynamodb:DescribeContinuousBackups"] = func(c call) reply {
		status := "DISABLED"
		if c.field("TableName") == "customers" {
			status = "ENABLED"
		}
		return js(map[string]any{"ContinuousBackupsDescription": map[string]any{"ContinuousBackupsStatus": "ENABLED",
			"PointInTimeRecoveryDescription": map[string]any{"PointInTimeRecoveryStatus": status}}})
	}
	f.ops["dynamodb:ListBackups"] = func(call) reply { return js(map[string]any{"BackupSummaries": []any{}}) }
	f.ops["dynamodb:GetResourcePolicy"] = func(c call) reply {
		if strings.HasSuffix(c.field("ResourceArn"), "/customers") {
			return js(map[string]any{"Policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + other + `:root"},"Action":"dynamodb:GetItem","Resource":"*"}]}`})
		}
		return reply{status: 400, code: "PolicyNotFoundException"}
	}
	f.ops["dynamodb:ListTagsOfResource"] = func(call) reply {
		return js(map[string]any{"Tags": []any{map[string]string{"Key": "class", "Value": "personal"}}})
	}

	f.ops["es:ListDomainNames"] = func(call) reply {
		return js(map[string]any{"DomainNames": []any{map[string]any{"DomainName": "logs"}}})
	}
	f.ops["es:DescribeDomains"] = func(call) reply {
		return js(map[string]any{"DomainStatusList": []any{map[string]any{"ARN": arn("es", "domain/logs"), "DomainName": "logs", "DomainId": acct + "/logs", "ClusterConfig": map[string]any{},
			"EngineVersion": "OpenSearch_2.11", "Endpoint": "search-logs-abc.eu-west-1.es.amazonaws.com", "EncryptionAtRestOptions": map[string]any{"Enabled": false},
			"AccessPolicies": publicPolicy(arn("es", "domain/logs/*"), "es:ESHttp*")}}})
	}

	f.ops["elasticache:DescribeCacheClusters"] = queryList("DescribeCacheClusters", "CacheClusters", []string{x("CacheCluster", text("CacheClusterId", "sessions-001"),
		text("ReplicationGroupId", "sessions"), x("SecurityGroups", x("member", text("SecurityGroupId", "sg-closed"))))})
	f.ops["elasticache:DescribeReplicationGroups"] = queryList("DescribeReplicationGroups", "ReplicationGroups", []string{x("ReplicationGroup", text("ReplicationGroupId", "sessions"),
		text("ARN", arn("elasticache", "replicationgroup:sessions")), text("AtRestEncryptionEnabled", "false"), text("StorageEncryptionType", "sse-elasticache"), text("SnapshotRetentionLimit", "1"),
		x("NodeGroups", x("NodeGroup", x("PrimaryEndpoint", text("Address", "master.sessions.abc.euw1.cache.amazonaws.com"), text("Port", "6379")))))})
	f.ops["elasticache:DescribeServerlessCaches"] = func(c call) reply {
		return queryOK("DescribeServerlessCaches", x("ServerlessCaches", x("member", text("ServerlessCacheName", "edge"), text("ARN", arn("elasticache", "serverlesscache:edge")),
			text("ConnectionType", "public"), x("SecurityGroupIds", x("SecurityGroupId", "sg-open")), x("Endpoint", text("Address", "edge.serverless.euw1.cache.amazonaws.com"), text("Port", "3306")))))
	}
	f.ops["elasticache:DescribeSnapshots"] = queryList("DescribeSnapshots", "Snapshots", []string{x("Snapshot", text("SnapshotName", "sessions-keep"),
		text("ARN", arn("elasticache", "snapshot:sessions-keep")), text("ReplicationGroupId", "sessions"))})

	f.ops["memorydb:DescribeClusters"] = jsonList("Clusters", "NextToken", "NextToken", []any{map[string]any{"Name": "ledger", "ARN": arn("memorydb", "cluster/ledger"),
		"SnapshotRetentionLimit": 0, "ClusterEndpoint": map[string]any{"Address": "clustercfg.ledger.abc.memorydb.eu-west-1.amazonaws.com", "Port": 6379},
		"SecurityGroups": []any{map[string]any{"SecurityGroupId": "sg-closed"}}}})
	f.ops["memorydb:DescribeSnapshots"] = jsonList("Snapshots", "NextToken", "NextToken", nil)

	f.ops["elasticfilesystem:DescribeFileSystems"] = jsonList("FileSystems", "Marker", "NextMarker", []any{map[string]any{"FileSystemId": "fs-1", "FileSystemArn": arn("elasticfilesystem", "file-system/fs-1"),
		"Name": "shared", "Encrypted": true, "CreationTime": 1700000000.0, "SizeInBytes": map[string]any{"Value": 7}}})
	f.ops["elasticfilesystem:DescribeBackupPolicy"] = func(call) reply { return js(map[string]any{"BackupPolicy": map[string]any{"Status": "ENABLED"}}) }
	f.ops["elasticfilesystem:DescribeFileSystemPolicy"] = func(call) reply { return reply{status: 404, code: "PolicyNotFound"} }

	f.ops["fsx:DescribeFileSystems"] = jsonList("FileSystems", "NextToken", "NextToken", []any{map[string]any{"FileSystemId": "fs-2", "ResourceARN": arn("fsx", "file-system/fs-2"),
		"FileSystemType": "ONTAP", "KmsKeyId": "arn:aws:kms:k", "StorageCapacity": 1024, "DNSName": "fs-2.fsx.eu-west-1.amazonaws.com",
		"OntapConfiguration": map[string]any{"AutomaticBackupRetentionDays": 0, "FsxAdminPassword": fsxPassword}}})
	f.ops["fsx:DescribeBackups"] = jsonList("Backups", "NextToken", "NextToken", []any{map[string]any{"BackupId": "backup-1", "ResourceARN": arn("fsx", "backup/backup-1"),
		"FileSystem": map[string]any{"FileSystemId": "fs-2"}}})

	f.ops["ec2:DescribeVolumes"] = ec2List("DescribeVolumes", "volumeSet", []string{
		x("item", text("volumeId", "vol-1"), text("encrypted", "false"), text("size", "8"), x("attachmentSet")),
		x("item", text("volumeId", "vol-2"), text("encrypted", "true"), text("size", "8"), x("attachmentSet", x("item", text("instanceId", "i-1")))),
	})
	f.ops["ec2:DescribeSnapshots"] = ec2List("DescribeSnapshots", "snapshotSet", []string{x("item", text("snapshotId", "snap-1"), text("volumeId", "vol-1"), text("encrypted", "false"))})
	f.ops["ec2:DescribeSnapshotAttribute"] = func(c call) reply {
		return ec2OK("DescribeSnapshotAttribute", x("createVolumePermission", x("item", text("group", "all"))))
	}
	f.ops["ec2:DescribeImages"] = ec2List("DescribeImages", "imagesSet", []string{x("item", text("imageId", "ami-1"), text("name", "golden"), text("isPublic", "true"),
		x("blockDeviceMapping", x("item", x("ebs", text("snapshotId", "snap-1"), text("encrypted", "false")))))})

	f.ops["ec2:DescribeImageAttribute"] = func(call) reply {
		return ec2OK("DescribeImageAttribute", text("imageId", "ami-1")+x("launchPermission", x("item", text("userId", other)),
			x("item", text("organizationArn", "arn:aws:organizations::"+acct+":organization/o-abc"))))
	}
	f.ops["redshift-serverless:ListNamespaces"] = jsonList("namespaces", "nextToken", "nextToken", []any{map[string]any{"namespaceName": "lake", "namespaceArn": arn("redshift-serverless", "namespace/n1"), "kmsKeyId": "k1"}})
	f.ops["redshift-serverless:ListWorkgroups"] = jsonList("workgroups", "nextToken", "nextToken", []any{map[string]any{"workgroupName": "w", "workgroupArn": arn("redshift-serverless", "workgroup/w1"),
		"namespaceName": "lake", "publiclyAccessible": true, "securityGroupIds": []string{"sg-closed"}, "endpoint": map[string]any{"address": "w.lake.eu-west-1.redshift-serverless.amazonaws.com", "port": 5439}}})
	f.ops["redshift-serverless:ListSnapshots"] = jsonList("snapshots", "nextToken", "nextToken", []any{map[string]any{"snapshotName": "lake-copy", "snapshotArn": arn("redshift-serverless", "snapshot/s1"),
		"namespaceArn": arn("redshift-serverless", "namespace/n1"), "accountsWithRestoreAccess": []string{other}}})
	f.ops["aoss:ListCollections"] = jsonList("collectionSummaries", "nextToken", "nextToken", []any{map[string]any{"id": "c1", "name": "vectors"}})
	f.ops["aoss:BatchGetCollection"] = func(call) reply {
		return js(map[string]any{"collectionDetails": []any{map[string]any{"id": "c1", "name": "vectors", "arn": arn("aoss", "collection/c1"), "kmsKeyArn": "auto",
			"collectionEndpoint": "https://c1.eu-west-1.aoss.amazonaws.com"}}})
	}
	f.ops["aoss:ListSecurityPolicies"] = jsonList("securityPolicySummaries", "nextToken", "nextToken", []any{map[string]any{"name": "open", "type": "network"}})
	f.ops["aoss:GetSecurityPolicy"] = func(call) reply {
		return js(map[string]any{"securityPolicyDetail": map[string]any{"name": "open", "policy": []any{map[string]any{
			"Rules": []any{map[string]any{"ResourceType": "collection", "Resource": []string{"collection/vec*"}}}, "AllowFromPublic": true}}}})
	}
	f.ops["aoss:ListAccessPolicies"] = jsonList("accessPolicySummaries", "nextToken", "nextToken", []any{map[string]any{"name": "readers"}})
	f.ops["aoss:GetAccessPolicy"] = func(call) reply {
		// The guide shows the policy as a string; the reference as a value.
		return js(map[string]any{"accessPolicyDetail": map[string]any{"name": "readers", "policy": `[{"Rules":[{"ResourceType":"index","Resource":["index/vectors/*"],"Permission":["aoss:ReadDocument"]}],"Principal":["arn:aws:iam::` + acct + `:user/ana"]}]`}})
	}
	f.ops["backup:ListBackupVaults"] = jsonList("BackupVaultList", "nextToken", "NextToken", []any{map[string]any{"BackupVaultName": "main", "BackupVaultArn": arn("backup", "backup-vault:main"), "EncryptionKeyArn": "k2"}})
	f.ops["backup:ListRecoveryPointsByBackupVault"] = jsonList("RecoveryPoints", "nextToken", "NextToken", []any{
		map[string]any{"RecoveryPointArn": "r1", "ResourceArn": arn("sns", "alerts"), "Status": "COMPLETED", "CreationDate": 1700000000.0},
		map[string]any{"RecoveryPointArn": "r2", "ResourceArn": arn("kinesis", "stream/clicks"), "Status": "EXPIRED", "CreationDate": 1700000000.0},
	})
	f.ops["backup:GetBackupVaultAccessPolicy"] = func(call) reply { return reply{status: 404, code: "ResourceNotFoundException"} }

	queue := "https://sqs.eu-west-1.amazonaws.com/" + acct + "/jobs"
	f.ops["sqs:ListQueues"] = jsonList("QueueUrls", "NextToken", "NextToken", []any{queue, queue + "-gone"})
	f.ops["sqs:GetQueueAttributes"] = func(c call) reply {
		if strings.HasSuffix(c.field("QueueUrl"), "-gone") {
			return reply{status: 400, code: "QueueDoesNotExist"}
		}
		return js(map[string]any{"Attributes": map[string]string{"SqsManagedSseEnabled": "true", "QueueArn": arn("sqs", "jobs")}})
	}
	f.ops["sns:ListTopics"] = func(c call) reply {
		return queryOK("ListTopics", x("Topics", x("member", text("TopicArn", arn("sns", "alerts")))))
	}
	f.ops["sns:GetTopicAttributes"] = func(call) reply {
		return queryOK("GetTopicAttributes", x("Attributes", x("entry", text("key", "Policy"), text("value", publicPolicy(arn("sns", "alerts"), "sns:Publish")))))
	}
	f.ops["kinesis:ListStreams"] = func(call) reply {
		return js(map[string]any{"StreamNames": []string{"clicks"}, "HasMoreStreams": false})
	}
	f.ops["kinesis:DescribeStreamSummary"] = func(call) reply {
		return js(map[string]any{"StreamDescriptionSummary": map[string]any{"StreamName": "clicks", "StreamARN": arn("kinesis", "stream/clicks"), "EncryptionType": "NONE",
			"StreamStatus": "ACTIVE", "RetentionPeriodHours": 24, "StreamCreationTimestamp": 1700000000.0, "EnhancedMonitoring": []any{}, "OpenShardCount": 1}})
	}
	f.ops["kinesis:GetResourcePolicy"] = func(call) reply { return js(map[string]any{"Policy": ""}) }
	f.ops["kafka:ListClustersV2"] = jsonList("clusterInfoList", "nextToken", "nextToken", []any{map[string]any{"clusterArn": arn("kafka", "cluster/bus/abc"), "clusterName": "bus",
		"provisioned": map[string]any{"brokerNodeGroupInfo": map[string]any{"securityGroups": []string{"sg-open"}, "connectivityInfo": map[string]any{"publicAccess": map[string]any{"type": "SERVICE_PROVIDED_EIPS"}}},
			"encryptionInfo": map[string]any{"encryptionAtRest": map[string]any{"dataVolumeKMSKeyId": "arn:aws:kms:k"}}}}})
	f.ops["kafka:GetClusterPolicy"] = func(call) reply { return reply{status: 404, code: "NotFoundException"} }
	f.ops["secretsmanager:ListSecrets"] = jsonList("SecretList", "NextToken", "NextToken", []any{map[string]any{"ARN": arn("secretsmanager", "secret:db-password-AbCdEf"),
		"Name": "db-password", "LastAccessedDate": 1700000000.0, "Description": secretDescription}})
	f.ops["secretsmanager:GetResourcePolicy"] = func(call) reply { return js(map[string]any{"ARN": "x"}) }
	f.ops["bedrock:ListKnowledgeBases"] = jsonList("knowledgeBaseSummaries", "nextToken", "nextToken", []any{map[string]any{"knowledgeBaseId": "KB1", "name": "handbook", "status": "ACTIVE", "updatedAt": "2026-01-01T00:00:00Z"}})
	f.ops["bedrock:ListDataSources"] = jsonList("dataSourceSummaries", "nextToken", "nextToken", []any{map[string]any{"dataSourceId": "DS1", "knowledgeBaseId": "KB1", "name": "docs", "status": "AVAILABLE", "updatedAt": "2026-01-01T00:00:00Z"}})
	f.ops["bedrock:GetDataSource"] = func(call) reply {
		return js(map[string]any{"dataSource": map[string]any{"dataSourceId": "DS1", "knowledgeBaseId": "KB1", "name": "docs", "status": "AVAILABLE",
			"createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z",
			"dataSourceConfiguration": map[string]any{"type": "S3", "s3Configuration": map[string]any{"bucketArn": "arn:aws:s3:::private-data"}}}})
	}
	f.ops["sagemaker:ListNotebookInstances"] = jsonList("NotebookInstances", "NextToken", "NextToken", []any{map[string]any{"NotebookInstanceName": "research",
		"NotebookInstanceArn": arn("sagemaker", "notebook-instance/research")}})
	f.ops["sagemaker:DescribeNotebookInstance"] = func(call) reply {
		return js(map[string]any{"NotebookInstanceName": "research", "DirectInternetAccess": "Enabled", "VolumeSizeInGB": 5})
	}
	return f
}

var (
	fsxPassword       = "fsx-admin-" + strings.Repeat("p", 12)
	secretDescription = "password is " + strings.Repeat("h", 12)
)

func boolText(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func s3Buckets(f *fakeAWS) {
	f.ops["s3:ListBuckets"] = func(c call) reply {
		items := []string{
			x("Bucket", text("Name", "private-data"), text("BucketRegion", eu), text("CreationDate", "2024-01-02T03:04:05Z")),
			x("Bucket", text("Name", "public-site"), text("BucketRegion", eu)),
		}
		entry, next := page(items, c.query.Get("continuation-token"))
		inner := x("Buckets", entry)
		if next != "" {
			inner += text("ContinuationToken", next)
		}
		return reply{body: x("ListAllMyBucketsResult", inner)}
	}
	public := func(c call) bool { return strings.HasPrefix(c.path, "/public-site") }
	f.ops["s3:publicAccessBlock"] = func(call) reply { return reply{status: 404, code: "NoSuchPublicAccessBlockConfiguration"} }
	f.ops["s3:policyStatus"] = func(c call) reply {
		if public(c) {
			return reply{body: x("PolicyStatus", text("IsPublic", "true"))}
		}
		return reply{body: x("PolicyStatus", text("IsPublic", "false"))}
	}
	f.ops["s3:acl"] = func(call) reply {
		return reply{body: x("AccessControlPolicy", x("Owner", text("ID", "owner")), x("AccessControlList"))}
	}
	f.ops["s3:policy"] = func(c call) reply {
		if public(c) {
			return reply{body: publicPolicy("arn:aws:s3:::public-site/*", "s3:GetObject")}
		}
		return reply{status: 404, code: "NoSuchBucketPolicy"}
	}
	f.ops["s3:encryption"] = func(c call) reply {
		if public(c) {
			return reply{status: 404, code: "ServerSideEncryptionConfigurationNotFoundError"}
		}
		return reply{body: x("ServerSideEncryptionConfiguration", x("Rule", x("ApplyServerSideEncryptionByDefault", text("SSEAlgorithm", "AES256"))))}
	}
	f.ops["s3:versioning"] = func(call) reply { return reply{body: x("VersioningConfiguration", text("Status", "Enabled"))} }
	f.ops["s3:replication"] = func(c call) reply {
		if public(c) {
			return reply{status: 404, code: "ReplicationConfigurationNotFoundError"}
		}
		return reply{body: x("ReplicationConfiguration", text("Role", "arn:aws:iam::"+acct+":role/r"), x("Rule", text("Status", "Enabled"),
			x("Destination", text("Bucket", "arn:aws:s3:::copy"), text("Account", other))))}
	}
	f.ops["s3:tagging"] = func(call) reply { return reply{status: 404, code: "NoSuchTagSet"} }
}
