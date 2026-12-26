# Amazon Web Services accounts and organisations

Connector kind: `aws_account`. It finds the data stores of one AWS account, or of every account of an AWS organisation. It says what protects them and who can reach them, and it shows which of them datactl reads through a source of its own. It reads control plane metadata only. It never reads an object, a row, a message or the value of a secret, and it changes nothing.

Only the commercial AWS partition is supported. China and GovCloud regions are refused.

## What is found

| Service | Stores | `public` is `yes` when |
|---|---|---|
| S3 | Buckets | The bucket policy or ACL opens it to everyone and no public access block stops that |
| RDS, Aurora, DocumentDB, Neptune | Instances, clusters, manual snapshots | A public address and a security group open to the internet, or a snapshot that every account can restore |
| Redshift | Clusters, manual snapshots | The same |
| DynamoDB | Tables | A resource policy is for everyone |
| OpenSearch | Domains | No VPC, and an access policy for everyone |
| ElastiCache, MemoryDB | Clusters, replication groups, serverless caches, snapshots | A serverless cache says `public` and its security group is open. Elsewhere the API has no field for a public address: an open security group makes the answer `unknown` |
| EFS, FSx | File systems, FSx backups | Never from the internet. An EFS file system without its own policy is open to every client that reaches it |
| EC2 | EBS volumes, snapshots of the account, images of the account | Every account can use the snapshot or image |
| SQS, SNS, Kinesis, MSK | Queues, topics, streams, clusters | A resource policy is for everyone, or MSK has public access and an open security group |
| Secrets Manager | Names of secrets | A resource policy is for everyone |
| Bedrock, SageMaker | Knowledge bases with where they read from, notebook instances | Never |
| Redshift Serverless | Namespaces with the addresses of their workgroups, snapshots | A workgroup has a public address and a security group open to the internet |
| OpenSearch Serverless | Collections | A network policy lets the public reach the collection (signing in is still needed) |
| AWS Backup | Vaults, with the number of recovery points | The vault's access policy is for everyone |

For every store: stable ARN, account, region, tags where the call returns them, encryption at rest, backup or snapshot, engine and version, endpoints, size where the API gives it, and accounts that received a copy or access.

Each fact is `yes`, `no` or `unknown`. `unknown` is never treated as safe. When a call about one store fails, the store names it under `unread`.

A list of one service in one region that AWS refuses is kept as `denied`, one that AWS kept refusing for load as `throttled`, and one that failed for another reason as `unreadable`. Stores seen there earlier stay. The coverage summary names these as blind spots.

`public` means configured to be reachable. Network access lists, routes and firewalls in front of a store are not read.

## What is not found

- Databases that run on EC2, ECS or EKS.
- Services that the table does not name, for example Timestream, Keyspaces, ECR, CloudWatch Logs, Glue and Athena.
- The recovery points of AWS Backup are not listed one by one: the vault is the store. A store with a completed recovery point is reported as backed up. When the vaults cannot be read, "no backup" becomes `unknown`.
- AWS Resource Explorer and AWS Config are not read. The lists of each service are what counts.
- Disabled images.
- Automated snapshots of RDS and Redshift are counted as the backup and are not listed one by one.

## Who can reach a store

datactl reads the users, groups and roles of each account with their identity policies and trust policies (`iam:GetAccountAuthorizationDetails`), and the resource policies of S3 (also ACLs and access points), DynamoDB, OpenSearch, EFS, SQS, SNS, Kinesis, MSK and Secrets Manager. A grant for every resource is recorded on the account, other grants on each store.

When a part cannot be read (a refused service or region, a policy, the roles of one account), the collection records a gap there. What was known under it stays, every answer that rests on it says since when it could not be confirmed, and permissions that were removed anywhere else end as usual.

What is turned off at the provider (a service that the account has not subscribed to, or a region that is not enabled) is kept apart from a refusal: it does not make a scan partial, and the summary of the coverage names it. Stores left behind by a service that was turned off cannot be seen; where datactl saw a store there before, the gap counts like a refusal.

Not evaluated, and named with every answer: service control policies, resource control policies, session policies, VPC endpoint policies, KMS key policies, network rules and the users inside a database. A permission boundary is named and keeps the answer open. A condition keeps it open. A denial that takes only some actions of a kind keeps it open.

## Set it up for one account

The role needs the policy below. It holds read actions only. Save it as `datactl-inventory.json`. You may leave out the `Identities` statement. Then datactl does not say who can reach the stores.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ServerlessAndBackup",
      "Effect": "Allow",
      "Action": [
        "redshift-serverless:ListNamespaces",
        "redshift-serverless:ListWorkgroups",
        "redshift-serverless:ListSnapshots",
        "aoss:ListCollections",
        "aoss:BatchGetCollection",
        "aoss:ListSecurityPolicies",
        "aoss:GetSecurityPolicy",
        "aoss:ListAccessPolicies",
        "aoss:GetAccessPolicy",
        "backup:ListBackupVaults",
        "backup:ListRecoveryPointsByBackupVault",
        "backup:GetBackupVaultAccessPolicy",
        "ec2:DescribeImageAttribute"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Network",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Buckets",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPolicy",
        "s3:GetBucketAcl",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetReplicationConfiguration",
        "s3:GetBucketTagging"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Databases",
      "Effect": "Allow",
      "Action": [
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "rds:DescribeDBSnapshots",
        "rds:DescribeDBSnapshotAttributes",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBClusterSnapshotAttributes",
        "redshift:DescribeClusters",
        "redshift:DescribeClusterSnapshots",
        "dynamodb:ListTables",
        "dynamodb:DescribeTable",
        "dynamodb:DescribeContinuousBackups",
        "dynamodb:ListBackups",
        "dynamodb:GetResourcePolicy",
        "dynamodb:ListTagsOfResource"
      ],
      "Resource": "*"
    },
    {
      "Sid": "SearchAndCache",
      "Effect": "Allow",
      "Action": [
        "es:ListDomainNames",
        "es:DescribeDomains",
        "elasticache:DescribeCacheClusters",
        "elasticache:DescribeReplicationGroups",
        "elasticache:DescribeServerlessCaches",
        "elasticache:DescribeSnapshots",
        "memorydb:DescribeClusters",
        "memorydb:DescribeSnapshots"
      ],
      "Resource": "*"
    },
    {
      "Sid": "FilesAndDisks",
      "Effect": "Allow",
      "Action": [
        "elasticfilesystem:DescribeFileSystems",
        "elasticfilesystem:DescribeBackupPolicy",
        "elasticfilesystem:DescribeFileSystemPolicy",
        "fsx:DescribeFileSystems",
        "fsx:DescribeBackups",
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
        "ec2:DescribeSnapshotAttribute",
        "ec2:DescribeImages"
      ],
      "Resource": "*"
    },
    {
      "Sid": "QueuesAndSecrets",
      "Effect": "Allow",
      "Action": [
        "sqs:ListQueues",
        "sqs:GetQueueAttributes",
        "sns:ListTopics",
        "sns:GetTopicAttributes",
        "kinesis:ListStreams",
        "kinesis:DescribeStreamSummary",
        "kinesis:GetResourcePolicy",
        "kafka:ListClustersV2",
        "kafka:GetClusterPolicy",
        "secretsmanager:ListSecrets",
        "secretsmanager:GetResourcePolicy"
      ],
      "Resource": "*"
    },
    {
      "Sid": "AIStores",
      "Effect": "Allow",
      "Action": [
        "bedrock:ListKnowledgeBases",
        "bedrock:ListDataSources",
        "bedrock:GetDataSource",
        "sagemaker:ListNotebookInstances",
        "sagemaker:DescribeNotebookInstance"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Identities",
      "Effect": "Allow",
      "Action": [
        "iam:GetAccountAuthorizationDetails",
        "s3:ListAccessPoints",
        "s3:GetAccessPointPolicy"
      ],
      "Resource": "*"
    }
  ]
}
```

The recommended way to sign in is a role that datactl assumes, with an external ID that you make up once (`openssl rand -hex 16`).

### With the AWS CLI

```sh
# 1. The role. Replace 111111111111 and the user with the identity that datactl signs in as.
cat > trust.json <<'JSON'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:user/datactl-base"},
  "Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"REPLACE-WITH-YOUR-EXTERNAL-ID"}}}]}
JSON

# 2. The base identity, if datactl does not run in AWS. It may only take that role.
#    Make it first: a trust policy cannot name a user that does not exist.
aws iam create-user --user-name datactl-base
aws iam put-user-policy --user-name datactl-base --policy-name assume-datactl --policy-document \
  '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::111111111111:role/datactl-inventory"}]}'

aws iam create-role --role-name datactl-inventory --assume-role-policy-document file://trust.json
aws iam put-role-policy --role-name datactl-inventory --policy-name datactl-inventory --policy-document file://datactl-inventory.json
aws iam create-access-key --user-name datactl-base
```

Where datactl runs on EC2, ECS or EKS, use `instance_role`, `container_role` or `web_identity` and make no access key.

### With CloudFormation

Save as `datactl-inventory.yaml`:

```yaml
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  TrustedPrincipalArn:
    Type: String
    Description: The identity that datactl signs in as
  ExternalId:
    Type: String
    NoEcho: true
    Description: The same value as external_id of the source
Resources:
  DatactlInventoryRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: datactl-inventory
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Ref TrustedPrincipalArn
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: !Ref ExternalId
      Policies:
        - PolicyName: datactl-inventory
          PolicyDocument:
            {
              "Version": "2012-10-17",
              "Statement": [
                {
                  "Sid": "ServerlessAndBackup",
                  "Effect": "Allow",
                  "Action": [
                    "redshift-serverless:ListNamespaces",
                    "redshift-serverless:ListWorkgroups",
                    "redshift-serverless:ListSnapshots",
                    "aoss:ListCollections",
                    "aoss:BatchGetCollection",
                    "aoss:ListSecurityPolicies",
                    "aoss:GetSecurityPolicy",
                    "aoss:ListAccessPolicies",
                    "aoss:GetAccessPolicy",
                    "backup:ListBackupVaults",
                    "backup:ListRecoveryPointsByBackupVault",
                    "backup:GetBackupVaultAccessPolicy",
                    "ec2:DescribeImageAttribute"
                  ],
                  "Resource": "*"
                },
                {
                  "Sid": "Network",
                  "Effect": "Allow",
                  "Action": [
                    "ec2:DescribeRegions",
                    "ec2:DescribeSecurityGroups"
                  ],
                  "Resource": "*"
                },
                {
                  "Sid": "Buckets",
                  "Effect": "Allow",
                  "Action": [
                    "s3:ListAllMyBuckets",
                    "s3:GetBucketPublicAccessBlock",
                    "s3:GetAccountPublicAccessBlock",
                    "s3:GetBucketPolicyStatus",
                    "s3:GetBucketPolicy",
                    "s3:GetBucketAcl",
                    "s3:GetEncryptionConfiguration",
                    "s3:GetBucketVersioning",
                    "s3:GetReplicationConfiguration",
                    "s3:GetBucketTagging"
                  ],
                  "Resource": "*"
                },
                {
                  "Sid": "Databases",
                  "Effect": "Allow",
                  "Action": [
                    "rds:DescribeDBInstances",
                    "rds:DescribeDBClusters",
                    "rds:DescribeDBSnapshots",
                    "rds:DescribeDBSnapshotAttributes",
                    "rds:DescribeDBClusterSnapshots",
                    "rds:DescribeDBClusterSnapshotAttributes",
                    "redshift:DescribeClusters",
                    "redshift:DescribeClusterSnapshots",
                    "dynamodb:ListTables",
                    "dynamodb:DescribeTable",
                    "dynamodb:DescribeContinuousBackups",
                    "dynamodb:ListBackups",
                    "dynamodb:GetResourcePolicy",
                    "dynamodb:ListTagsOfResource"
                  ],
                  "Resource": "*"
                },
                {
                  "Sid": "SearchAndCache",
                  "Effect": "Allow",
                  "Action": [
                    "es:ListDomainNames",
                    "es:DescribeDomains",
                    "elasticache:DescribeCacheClusters",
                    "elasticache:DescribeReplicationGroups",
                    "elasticache:DescribeServerlessCaches",
                    "elasticache:DescribeSnapshots",
                    "memorydb:DescribeClusters",
                    "memorydb:DescribeSnapshots"
                  ],
                  "Resource": "*"
                },
                {
                  "Sid": "FilesAndDisks",
                  "Effect": "Allow",
                  "Action": [
                    "elasticfilesystem:DescribeFileSystems",
                    "elasticfilesystem:DescribeBackupPolicy",
                    "elasticfilesystem:DescribeFileSystemPolicy",
                    "fsx:DescribeFileSystems",
                    "fsx:DescribeBackups",
                    "ec2:DescribeVolumes",
                    "ec2:DescribeSnapshots",
                    "ec2:DescribeSnapshotAttribute",
                    "ec2:DescribeImages"
                  ],
                  "Resource": "*"
                },
                {
                  "Sid": "QueuesAndSecrets",
                  "Effect": "Allow",
                  "Action": [
                    "sqs:ListQueues",
                    "sqs:GetQueueAttributes",
                    "sns:ListTopics",
                    "sns:GetTopicAttributes",
                    "kinesis:ListStreams",
                    "kinesis:DescribeStreamSummary",
                    "kinesis:GetResourcePolicy",
                    "kafka:ListClustersV2",
                    "kafka:GetClusterPolicy",
                    "secretsmanager:ListSecrets",
                    "secretsmanager:GetResourcePolicy"
                  ],
                  "Resource": "*"
                },
                {
                  "Sid": "AIStores",
                  "Effect": "Allow",
                  "Action": [
                    "bedrock:ListKnowledgeBases",
                    "bedrock:ListDataSources",
                    "bedrock:GetDataSource",
                    "sagemaker:ListNotebookInstances",
                    "sagemaker:DescribeNotebookInstance"
                  ],
                  "Resource": "*"
                },
                {
                  "Sid": "Identities",
                  "Effect": "Allow",
                  "Action": [
                    "iam:GetAccountAuthorizationDetails",
                    "s3:ListAccessPoints",
                    "s3:GetAccessPointPolicy"
                  ],
                  "Resource": "*"
                }
              ]
            }
```

```sh
aws cloudformation deploy --template-file datactl-inventory.yaml --stack-name datactl-inventory \
  --capabilities CAPABILITY_NAMED_IAM --parameter-overrides TrustedPrincipalArn=ARN-OF-THE-BASE-IDENTITY ExternalId=YOUR-EXTERNAL-ID
```

### The source

Add a source of kind `aws_account`: `scope` `account`, `credential_mode` `assume_role`, `access_key_id` of the base user, the secret `secret_access_key`, `role_arn` of the role and `external_id`. Leave `regions` empty to read every region that is enabled. Then check it.

The check names each action that is missing and each permission of the identity that is more than needed. It reads the identity's own policies for that, so it needs the `Identities` statement. Without it the check can only name the actions that AWS refused.

## Set it up for an organisation

1. Create the role `datactl-inventory` with the policy above in **every member account**, with CloudFormation StackSets, so that new accounts get it too. Its trust policy names the role that datactl signs in with in the management account or delegated administrator account, and requires the external ID.

```sh
aws cloudformation create-stack-set --stack-set-name datactl-inventory --template-body file://datactl-inventory.yaml \
  --permission-model SERVICE_MANAGED --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters ParameterKey=TrustedPrincipalArn,ParameterValue=ARN-OF-THE-SIGN-IN-ROLE ParameterKey=ExternalId,ParameterValue=YOUR-EXTERNAL-ID
aws cloudformation create-stack-instances --stack-set-name datactl-inventory \
  --deployment-targets OrganizationalUnitIds=r-xxxx --regions us-east-1
```

2. In the management account or a delegated administrator account, give the role that datactl signs in with the policy above **and** this one. Service-managed StackSets do not deploy into the management account, so make that role by hand.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadTheOrganisation",
      "Effect": "Allow",
      "Action": [
        "organizations:ListAccounts",
        "organizations:ListAccountsForParent",
        "organizations:ListOrganizationalUnitsForParent",
        "organizations:ListParents",
        "organizations:ListPoliciesForTarget"
      ],
      "Resource": "*"
    },
    {
      "Sid": "TakeTheRoleInEachAccount",
      "Effect": "Allow",
      "Action": [
        "sts:AssumeRole"
      ],
      "Resource": "arn:aws:iam::*:role/datactl-inventory"
    }
  ]
}
```

3. Add the source with `scope` `organization`, `member_role_name` `datactl-inventory` and `external_id`.

An account whose role cannot be assumed, and a suspended account, are shown as denied. If the list of accounts is refused, the scan fails: a part of the list would look like the whole organisation. At most 1000 accounts are read.

To read one part of the organisation, use `scope` `organizational_unit` with `organizational_unit_id`. The accounts below the unit and below its units are read.

Service control policies and resource control policies are not evaluated. Where one applies to an account, beyond the ones that AWS attaches everywhere, every permission it could limit names it and stays open.

## Coverage, proposals and changes

`GET /api/v1/cloud/stores` lists the stores with `coverage`: `covered`, `partly` (with the reasons, for example the source is a draft or is set up for one database of the server) or `not_covered`. A store without a source carries a `proposal` with kind, name and settings, and the list of what you still have to give. Nothing is added until you create the source with `POST /api/v1/sources`. `GET /api/v1/cloud/summary` counts the stores and names the blind spots. `GET /api/v1/cloud/changes` shows new, vanished and newly public stores since the listing before the latest one.

A source counts for a store when its settings or its own listing name it exactly: the bucket name, or the host and port of an endpoint. A source that reaches a database through another name, such as a DNS alias or a proxy, is not recognised.

## Cost and load

The calls are list and describe calls of the control plane, which AWS does not charge for, except the S3 requests. Listing buckets and reading their settings is charged like other S3 `GET` and `LIST` requests, about ten per bucket per scan. See the S3 price list of your region. CloudTrail records every call. If you send management events to a paid destination, their volume grows with each scan.

One scan sends about one request per service and region, plus one to four per store. An account with 17 regions has about 290 lists. The budget of the source limits requests per second (default 50) and lists read side by side (default 4). A throttled request is tried again up to six times, after the time of `Retry-After` when AWS gives one.

## Network

datactl connects to the AWS hosts of the listed services in the configured regions, or in all regions of the commercial partition when `regions` is empty, plus `iam.amazonaws.com`, and `organizations.us-east-1.amazonaws.com` for an organisation. A region that AWS adds after this version is reported as unreadable until you name it in `regions`.

## Removal

`GET /api/v1/sources/{id}/leaving` lists the steps for this source. In short: delete the StackSet instances and the StackSet, delete the role `datactl-inventory` in the accounts where you made it by hand, and delete the access key and the user that assumed it.

```sh
aws iam delete-role-policy --role-name datactl-inventory --policy-name datactl-inventory
aws iam delete-role --role-name datactl-inventory
aws iam delete-access-key --user-name datactl-base --access-key-id ACCESS-KEY-ID
aws iam delete-user-policy --user-name datactl-base --policy-name assume-datactl
aws iam delete-user --user-name datactl-base
```

## Not proven

Nothing here was tried against a real AWS account. The connector was built against the AWS SDK for Go v2 and the AWS documentation, and tested against a stand-in written for it.
