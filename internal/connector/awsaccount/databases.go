package awsaccount

import (
	"context"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/redshift"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

func rdsTags(list []rdstypes.Tag) map[string]string {
	out := map[string]string{}
	for _, t := range list {
		out[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return out
}

func clusterType(engine string) (kind, category string) {
	switch {
	case engine == "docdb":
		return "docdb_cluster", "nosql"
	case engine == "neptune":
		return "neptune_cluster", "nosql"
	case strings.HasPrefix(engine, "aurora"):
		return "aurora_cluster", "relational"
	}
	return "rds_cluster", "relational"
}

func addEndpoint(st *cloudstore.Store, host string, port int32) {
	if host != "" {
		st.Endpoints = append(st.Endpoints, cloudstore.Endpoint{Host: host, Port: int(port)})
	}
}

// restoreAttribute reads who may restore a snapshot: "all" means everybody.
func restoreAttribute(st *cloudstore.Store, values []string) {
	for _, v := range values {
		if v == "all" {
			st.Expose("the snapshot is public: every AWS account can restore it")
		} else {
			st.Share(v)
		}
	}
}

// listRDS reads the instances, clusters and snapshots of RDS, which the same
// calls return for Aurora, DocumentDB and Neptune.
func listRDS(ctx context.Context, l *lister) error {
	c := rds.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *rds.Options) { o.BaseEndpoint = host("rds", l.region) })
	var instances []rdstypes.DBInstance
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{Marker: token, MaxRecords: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		if instances = append(instances, r.DBInstances...); len(instances) > cloudstore.MaxStores {
			return nil, cloudstore.ErrTooMany
		}
		return r.Marker, nil
	})
	if err != nil {
		return l.s.failed("rds:DescribeDBInstances", err)
	}
	var stores []*cloudstore.Store
	byName := map[string]*cloudstore.Store{} // "instance/name" or "cluster/name"
	members := map[string][]rdstypes.DBInstance{}
	for _, x := range instances {
		if cl := aws.ToString(x.DBClusterIdentifier); cl != "" {
			members[cl] = append(members[cl], x)
			continue
		}
		engine := aws.ToString(x.Engine)
		st := &cloudstore.Store{ID: aws.ToString(x.DBInstanceArn), Type: "rds_instance", Category: "relational", Name: aws.ToString(x.DBInstanceIdentifier),
			Engine: engine, Version: aws.ToString(x.EngineVersion), Encrypted: yesNo(aws.ToBool(x.StorageEncrypted)), Key: aws.ToString(x.KmsKeyId),
			Size: int64(aws.ToInt32(x.AllocatedStorage)) << 30, Created: aws.ToTime(x.InstanceCreateTime), Tags: rdsTags(x.TagList)}
		port := int32(0)
		if x.Endpoint != nil {
			port = aws.ToInt32(x.Endpoint.Port)
			addEndpoint(st, aws.ToString(x.Endpoint.Address), port)
		}
		backupDays(st, aws.ToInt32(x.BackupRetentionPeriod))
		var groups []string
		for _, g := range x.VpcSecurityGroups {
			groups = append(groups, aws.ToString(g.VpcSecurityGroupId))
		}
		public := aws.ToBool(x.PubliclyAccessible)
		l.network(ctx, st, groups, int(port), &public)
		stores = append(stores, st)
		byName["instance/"+st.Name] = st
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeDBClusters(ctx, &rds.DescribeDBClustersInput{Marker: token, MaxRecords: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.DBClusters {
			name, engine := aws.ToString(x.DBClusterIdentifier), aws.ToString(x.Engine)
			st := &cloudstore.Store{ID: aws.ToString(x.DBClusterArn), Name: name, Engine: engine, Version: aws.ToString(x.EngineVersion),
				Encrypted: yesNo(aws.ToBool(x.StorageEncrypted)), Key: aws.ToString(x.KmsKeyId), Created: aws.ToTime(x.ClusterCreateTime), Tags: rdsTags(x.TagList)}
			st.Type, st.Category = clusterType(engine)
			port := aws.ToInt32(x.Port)
			addEndpoint(st, aws.ToString(x.Endpoint), port)
			addEndpoint(st, aws.ToString(x.ReaderEndpoint), port)
			backupDays(st, aws.ToInt32(x.BackupRetentionPeriod))
			public := aws.ToBool(x.PubliclyAccessible)
			// The instances of an Aurora cluster say whether they have a public
			// address. The sources of datactl may name their endpoints too.
			for _, m := range members[name] {
				public = public || aws.ToBool(m.PubliclyAccessible)
				if m.Endpoint != nil {
					addEndpoint(st, aws.ToString(m.Endpoint.Address), aws.ToInt32(m.Endpoint.Port))
				}
			}
			var groups []string
			for _, g := range x.VpcSecurityGroups {
				groups = append(groups, aws.ToString(g.VpcSecurityGroupId))
			}
			l.network(ctx, st, groups, int(port), &public)
			stores = append(stores, st)
			byName["cluster/"+name] = st
		}
		return r.Marker, nil
	})
	// Without the clusters, the instances that belong to one are missing.
	clusterErr := l.s.failed("rds:DescribeDBClusters", err)
	var snapshotErr error
	// copyOf ties a snapshot to what it was taken of.
	copyOf := func(snap *cloudstore.Store, original string) {
		o := byName[original]
		if o == nil {
			return
		}
		snap.CopyOf = o.ID
		if o.Backup != cloudstore.Yes {
			o.Backup, o.BackupNote = cloudstore.Yes, "a snapshot exists; no automated backups are kept"
		}
		for _, a := range snap.SharedWith {
			o.Share(a)
		}
		if snap.Public == cloudstore.Yes {
			if o.Extra == nil {
				o.Extra = map[string]string{}
			}
			o.Extra["public_copy"] = "yes"
		}
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeDBSnapshots(ctx, &rds.DescribeDBSnapshotsInput{Marker: token, MaxRecords: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range limit(ctx, r.DBSnapshots) {
			kind := aws.ToString(x.SnapshotType)
			original := "instance/" + aws.ToString(x.DBInstanceIdentifier)
			// Automated snapshots are the backup itself. They cannot be shared.
			if kind == "automated" {
				if o := byName[original]; o != nil {
					o.Backup, o.BackupNote = cloudstore.Yes, ""
				}
				continue
			}
			st := &cloudstore.Store{ID: aws.ToString(x.DBSnapshotArn), Type: "rds_snapshot", Category: "copy", Name: aws.ToString(x.DBSnapshotIdentifier),
				Engine: aws.ToString(x.Engine), Version: aws.ToString(x.EngineVersion), Encrypted: yesNo(aws.ToBool(x.Encrypted)), Key: aws.ToString(x.KmsKeyId),
				Size: int64(aws.ToInt32(x.AllocatedStorage)) << 30, Created: aws.ToTime(x.SnapshotCreateTime), Tags: rdsTags(x.TagList), Backup: cloudstore.Yes, Public: cloudstore.No}
			if kind == "manual" {
				a, err := c.DescribeDBSnapshotAttributes(ctx, &rds.DescribeDBSnapshotAttributesInput{DBSnapshotIdentifier: x.DBSnapshotIdentifier})
				switch {
				case err != nil:
					st.Miss(reason(l.s.failed("rds:DescribeDBSnapshotAttributes", err)))
					st.Public = cloudstore.Unknown
				case a.DBSnapshotAttributesResult != nil:
					for _, at := range a.DBSnapshotAttributesResult.DBSnapshotAttributes {
						if aws.ToString(at.AttributeName) == "restore" {
							restoreAttribute(st, at.AttributeValues)
						}
					}
				}
			}
			copyOf(st, original)
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.Marker, nil
	})
	if err != nil {
		snapshotErr = l.s.failed("rds:DescribeDBSnapshots", err)
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeDBClusterSnapshots(ctx, &rds.DescribeDBClusterSnapshotsInput{Marker: token, MaxRecords: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range limit(ctx, r.DBClusterSnapshots) {
			kind := aws.ToString(x.SnapshotType)
			original := "cluster/" + aws.ToString(x.DBClusterIdentifier)
			if kind == "automated" {
				continue
			}
			_, category := clusterType(aws.ToString(x.Engine))
			st := &cloudstore.Store{ID: aws.ToString(x.DBClusterSnapshotArn), Type: "rds_cluster_snapshot", Category: "copy", Name: aws.ToString(x.DBClusterSnapshotIdentifier),
				Engine: aws.ToString(x.Engine), Version: aws.ToString(x.EngineVersion), Encrypted: yesNo(aws.ToBool(x.StorageEncrypted)), Key: aws.ToString(x.KmsKeyId),
				Created: aws.ToTime(x.SnapshotCreateTime), Tags: rdsTags(x.TagList), Backup: cloudstore.Yes, Public: cloudstore.No, Extra: map[string]string{"copy_category": category}}
			if kind == "manual" {
				a, err := c.DescribeDBClusterSnapshotAttributes(ctx, &rds.DescribeDBClusterSnapshotAttributesInput{DBClusterSnapshotIdentifier: x.DBClusterSnapshotIdentifier})
				switch {
				case err != nil:
					st.Miss(reason(l.s.failed("rds:DescribeDBClusterSnapshotAttributes", err)))
					st.Public = cloudstore.Unknown
				case a.DBClusterSnapshotAttributesResult != nil:
					for _, at := range a.DBClusterSnapshotAttributesResult.DBClusterSnapshotAttributes {
						if aws.ToString(at.AttributeName) == "restore" {
							restoreAttribute(st, at.AttributeValues)
						}
					}
				}
			}
			copyOf(st, original)
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.Marker, nil
	})
	if err != nil {
		snapshotErr = l.s.failed("rds:DescribeDBClusterSnapshots", err)
	}
	for _, st := range stores {
		if snapshotErr != nil && st.Category != "copy" {
			// Which copies exist and who got them is not known.
			st.Miss(reason(snapshotErr))
		}
		if err := l.store(ctx, *st); err != nil {
			return err
		}
	}
	return firstError(clusterErr, snapshotErr)
}

func firstError(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func listRedshift(ctx context.Context, l *lister) error {
	c := redshift.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *redshift.Options) { o.BaseEndpoint = host("redshift", l.region) })
	var stores []*cloudstore.Store
	byName := map[string]*cloudstore.Store{}
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeClusters(ctx, &redshift.DescribeClustersInput{Marker: token, MaxRecords: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Clusters {
			name := aws.ToString(x.ClusterIdentifier)
			st := &cloudstore.Store{ID: l.arn("redshift", "cluster:"+name), Type: "redshift_cluster", Category: "analytics", Name: name, Engine: "redshift",
				Version: aws.ToString(x.ClusterVersion), Encrypted: yesNo(aws.ToBool(x.Encrypted)), Key: aws.ToString(x.KmsKeyId),
				Size: aws.ToInt64(x.TotalStorageCapacityInMegaBytes) << 20, Created: aws.ToTime(x.ClusterCreateTime), Tags: map[string]string{}}
			for _, t := range x.Tags {
				st.Tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
			}
			port := int32(0)
			if x.Endpoint != nil {
				port = aws.ToInt32(x.Endpoint.Port)
				addEndpoint(st, aws.ToString(x.Endpoint.Address), port)
			}
			backupDays(st, aws.ToInt32(x.AutomatedSnapshotRetentionPeriod))
			var groups []string
			for _, g := range x.VpcSecurityGroups {
				groups = append(groups, aws.ToString(g.VpcSecurityGroupId))
			}
			public := aws.ToBool(x.PubliclyAccessible)
			l.network(ctx, st, groups, int(port), &public)
			byName[name] = st
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.Marker, nil
	})
	if err != nil {
		return l.s.failed("redshift:DescribeClusters", err)
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeClusterSnapshots(ctx, &redshift.DescribeClusterSnapshotsInput{Marker: token, MaxRecords: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Snapshots {
			if aws.ToString(x.SnapshotType) != "manual" {
				continue
			}
			cluster, name := aws.ToString(x.ClusterIdentifier), aws.ToString(x.SnapshotIdentifier)
			st := &cloudstore.Store{ID: l.arn("redshift", "snapshot:"+cluster+"/"+name), Type: "redshift_snapshot", Category: "copy", Name: name, Engine: "redshift",
				Encrypted: yesNo(aws.ToBool(x.Encrypted)), Key: aws.ToString(x.KmsKeyId), Created: aws.ToTime(x.SnapshotCreateTime), Public: cloudstore.No, Backup: cloudstore.Yes}
			for _, a := range x.AccountsWithRestoreAccess {
				st.Share(aws.ToString(a.AccountId))
			}
			if o := byName[cluster]; o != nil {
				st.CopyOf = o.ID
				for _, a := range st.SharedWith {
					o.Share(a)
				}
				if o.Backup != cloudstore.Yes {
					o.Backup, o.BackupNote = cloudstore.Yes, "a snapshot exists; no automated backups are kept"
				}
			}
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.Marker, nil
	})
	snapshotErr := l.s.failed("redshift:DescribeClusterSnapshots", err)
	for _, st := range stores {
		if snapshotErr != nil {
			st.Miss(reason(snapshotErr))
		}
		if err := l.store(ctx, *st); err != nil {
			return err
		}
	}
	return snapshotErr
}

func listDynamoDB(ctx context.Context, l *lister) error {
	c := dynamodb.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *dynamodb.Options) { o.BaseEndpoint = host("dynamodb", l.region) })
	var names []string
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListTables(ctx, &dynamodb.ListTablesInput{ExclusiveStartTableName: token, Limit: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		if names = append(names, r.TableNames...); len(names) > cloudstore.MaxStores {
			return nil, cloudstore.ErrTooMany
		}
		return r.LastEvaluatedTableName, nil
	})
	if err != nil {
		return l.s.failed("dynamodb:ListTables", err)
	}
	slices.Sort(names)
	for _, name := range limit(ctx, names) {
		if err := ctx.Err(); err != nil {
			return err
		}
		st := cloudstore.Store{ID: l.arn("dynamodb", "table/"+name), Type: "dynamodb_table", Category: "nosql", Name: name, Engine: "dynamodb", Public: cloudstore.No}
		d, err := c.DescribeTable(ctx, &dynamodb.DescribeTableInput{TableName: &name})
		if hasCode(err, "ResourceNotFoundException") {
			continue // deleted since the list
		}
		if err != nil {
			// The table exists; nothing more is known.
			st.Miss(reason(l.s.failed("dynamodb:DescribeTable", err)))
			st.Public = cloudstore.Unknown
			if err := l.store(ctx, st); err != nil {
				return err
			}
			continue
		}
		if t := d.Table; t != nil {
			st.ID, st.Size, st.Created = aws.ToString(t.TableArn), aws.ToInt64(t.TableSizeBytes), aws.ToTime(t.CreationDateTime)
			// DynamoDB encrypts every table; without a description it uses a
			// key of AWS.
			st.Encrypted = cloudstore.Yes
			if t.SSEDescription != nil {
				st.Key = aws.ToString(t.SSEDescription.KMSMasterKeyArn)
			}
		}
		b, err := c.DescribeContinuousBackups(ctx, &dynamodb.DescribeContinuousBackupsInput{TableName: &name})
		switch {
		case err != nil:
			st.Miss(reason(l.s.failed("dynamodb:DescribeContinuousBackups", err)))
		case b.ContinuousBackupsDescription != nil && b.ContinuousBackupsDescription.PointInTimeRecoveryDescription != nil &&
			b.ContinuousBackupsDescription.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus == "ENABLED":
			st.Backup = cloudstore.Yes
		default:
			backups, err := c.ListBackups(ctx, &dynamodb.ListBackupsInput{TableName: &name, Limit: aws.Int32(1)})
			switch {
			case err != nil:
				st.Miss(reason(l.s.failed("dynamodb:ListBackups", err)))
			case len(backups.BackupSummaries) > 0:
				st.Backup, st.BackupNote = cloudstore.Yes, "an on-demand backup exists; point-in-time recovery is off"
			default:
				st.Backup, st.BackupNote = cloudstore.No, "no point-in-time recovery and no on-demand backup; AWS Backup holds no recovery point of it"
			}
		}
		policy := ""
		p, err := c.GetResourcePolicy(ctx, &dynamodb.GetResourcePolicyInput{ResourceArn: &st.ID})
		switch {
		case hasCode(err, "PolicyNotFoundException"):
		case err != nil:
			st.Miss(reason(l.s.failed("dynamodb:GetResourcePolicy", err)))
			st.Doubt("the resource policy could not be read")
		default:
			policy = aws.ToString(p.Policy)
			resourcePolicy(&st, policy)
		}
		var tags *string
		st.Tags = map[string]string{}
		for range 5 {
			r, err := c.ListTagsOfResource(ctx, &dynamodb.ListTagsOfResourceInput{ResourceArn: &st.ID, NextToken: tags})
			if err != nil {
				st.Miss(reason(l.s.failed("dynamodb:ListTagsOfResource", err)))
				break
			}
			for _, t := range r.Tags {
				st.Tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
			}
			if tags = r.NextToken; tags == nil {
				break
			}
		}
		if err := l.store(ctx, st, policy); err != nil {
			return err
		}
	}
	return nil
}
