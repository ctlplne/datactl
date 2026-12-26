# Amazon DynamoDB sources

The `dynamodb` connector reads the tables of an AWS account in the regions that you name. It lists tables with their keys, indexes, streams, time to live, replicas, backups and exports, reads items for classification inside datactl, and reports who can reach each table. A scan never writes.

## What has been tested

Only a stand-in written from the AWS documentation, which checks the signature of every request. The connector was never run against AWS. DynamoDB Local is not used because its licence has not been accepted for this project.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `regions` | required | Comma separated regions of the commercial partition. |
| `tables` | `*` | Table names or patterns with `*`. |
| `credential_mode` and the keys or role | `assume_role` | As for [AWS accounts](aws.md). |
| `schema_items` | 100 | Items read per table for the field list. 0 lists only the key attributes. |
| `capacity_percent` | 10 | For provisioned capacity: the share of the read capacity of a table that reading may use. |
| `read_units_per_second` | 50 | For on-demand tables. **AWS charges for every read capacity unit that datactl uses there.** |
| `change_access_key_id`, `change_secret_access_key` | none | The identity for reviewed changes. It is not the identity that scans. |

## Permissions

```json
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": ["dynamodb:ListTables", "dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups", "dynamodb:DescribeTimeToLive", "dynamodb:ListBackups", "dynamodb:ListExports", "dynamodb:DescribeExport", "dynamodb:Scan", "dynamodb:GetResourcePolicy", "iam:GetAccountAuthorizationDetails"], "Resource": "*"},
  {"Effect": "Allow", "Action": ["dynamodb:DescribeStream", "dynamodb:GetShardIterator", "dynamodb:GetRecords"], "Resource": "arn:aws:dynamodb:*:*:table/*/stream/*"}]}
```

The second statement is only needed to learn from the streams which tables changed. For changes, give the other identity `dynamodb:GetResourcePolicy`, `dynamodb:PutResourcePolicy` and `dynamodb:DeleteResourcePolicy`.

## What is read

- **Tables** with their size and item count as AWS reports them, which it updates about every six hours. Replicas of a global table hold a copy of every item and are named on the table. Scan their regions too to read them.
- **Copies:** on-demand backups and exports to S3 with the bucket and its account.
- **Items.** A sample takes parts of a parallel scan that the seed chooses, so it is the same every time. A full read is a parallel scan and cannot resume. Nested maps are paths such as `address.city`, lists are `phones[]`, sets are shown as sets. Binary values are not read. A column `_other` holds up to 4 KiB of attributes that the field list did not have.
- **Capacity.** Pages are spaced so that reading stays within the share. The scan reports about how many read capacity units it used.

## Who can read

IAM identities, their groups and policies, the trust policies of roles and the resource policies of tables and streams, evaluated as for [AWS accounts](aws.md). Conditions such as `dynamodb:LeadingKeys` stay conditions. Service control policies, session policies, endpoint policies and key policies are not read, and permission boundaries are named and not evaluated. A part that may not be read is a gap.

## Changes between scans

Tables that are new or gone, and tables whose stream holds a newer record. datactl looks only at the time of a record and keeps nothing of it. Streams keep records for 24 hours; after a longer pause the next scan is a full one. A table without a stream shows changed items only at a full scan.

## Changes

One change: remove one statement from a table's resource policy, for statements with a `Sid`. The write carries the revision that was reviewed, so AWS refuses it after any other edit. The way back adds the statement again, under the same condition.

## Leaving

Delete the IAM identity of datactl and, when there is one, the identity for changes.
