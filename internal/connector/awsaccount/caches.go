package awsaccount

import (
	"context"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticache"
	ectypes "github.com/aws/aws-sdk-go-v2/service/elasticache/types"
	"github.com/aws/aws-sdk-go-v2/service/memorydb"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

func listOpenSearch(ctx context.Context, l *lister) error {
	c := opensearch.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *opensearch.Options) { o.BaseEndpoint = host("es", l.region) })
	r, err := c.ListDomainNames(ctx, &opensearch.ListDomainNamesInput{})
	if err != nil {
		return l.s.failed("es:ListDomainNames", err)
	}
	var names []string
	for _, d := range r.DomainNames {
		names = append(names, aws.ToString(d.DomainName))
	}
	slices.Sort(names)
	// The documentation gives no limit per call. Five is small enough for any.
	for chunk := range slices.Chunk(names, 5) {
		d, err := c.DescribeDomains(ctx, &opensearch.DescribeDomainsInput{DomainNames: chunk})
		if err != nil {
			return l.s.failed("es:DescribeDomains", err)
		}
		for _, x := range d.DomainStatusList {
			st := cloudstore.Store{ID: aws.ToString(x.ARN), Type: "opensearch_domain", Category: "search", Name: aws.ToString(x.DomainName),
				Engine: "opensearch", Version: aws.ToString(x.EngineVersion), Encrypted: cloudstore.No, Backup: cloudstore.Unknown,
				BackupNote: "automated snapshots of a domain are not reported by these calls"}
			if e := x.EncryptionAtRestOptions; e != nil && aws.ToBool(e.Enabled) {
				st.Encrypted, st.Key = cloudstore.Yes, aws.ToString(e.KmsKeyId)
			}
			addEndpoint(&st, aws.ToString(x.Endpoint), 443)
			addEndpoint(&st, aws.ToString(x.EndpointV2), 443)
			for _, h := range x.Endpoints {
				addEndpoint(&st, h, 443)
			}
			policy := aws.ToString(x.AccessPolicies)
			resourcePolicy(&st, policy)
			if x.VPCOptions != nil && aws.ToString(x.VPCOptions.VPCId) != "" {
				// A domain in a virtual network has no public address, whatever
				// its policy says.
				st.Public, st.PublicReasons = cloudstore.No, nil
			} else if st.Public == "" {
				st.Public = cloudstore.No
			}
			if err := l.store(ctx, st, policy); err != nil {
				return err
			}
		}
	}
	return nil
}

func listElastiCache(ctx context.Context, l *lister) error {
	c := elasticache.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *elasticache.Options) { o.BaseEndpoint = host("elasticache", l.region) })
	var nodes []ectypes.CacheCluster
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeCacheClusters(ctx, &elasticache.DescribeCacheClustersInput{Marker: token, MaxRecords: aws.Int32(100), ShowCacheNodeInfo: aws.Bool(true)})
		if err != nil {
			return nil, err
		}
		if nodes = append(nodes, r.CacheClusters...); len(nodes) > cloudstore.MaxStores {
			return nil, cloudstore.ErrTooMany
		}
		return r.Marker, nil
	})
	if err != nil {
		return l.s.failed("elasticache:DescribeCacheClusters", err)
	}
	groups := map[string][]string{} // replication group to security groups
	var stores []*cloudstore.Store
	for _, x := range nodes {
		var ids []string
		for _, g := range x.SecurityGroups {
			ids = append(ids, aws.ToString(g.SecurityGroupId))
		}
		if g := aws.ToString(x.ReplicationGroupId); g != "" {
			for _, id := range ids {
				if !slices.Contains(groups[g], id) {
					groups[g] = append(groups[g], id)
				}
			}
			continue
		}
		name := aws.ToString(x.CacheClusterId)
		st := &cloudstore.Store{ID: aws.ToString(x.ARN), Type: "elasticache_cluster", Category: "cache", Name: name, Engine: aws.ToString(x.Engine),
			Version: aws.ToString(x.EngineVersion), Encrypted: yesNo(aws.ToBool(x.AtRestEncryptionEnabled)), Created: aws.ToTime(x.CacheClusterCreateTime)}
		if st.ID == "" {
			st.ID = l.arn("elasticache", "cluster:"+name)
		}
		port := int32(0)
		if e := x.ConfigurationEndpoint; e != nil {
			port = aws.ToInt32(e.Port)
			addEndpoint(st, aws.ToString(e.Address), port)
		}
		for _, n := range x.CacheNodes {
			if e := n.Endpoint; e != nil {
				port = aws.ToInt32(e.Port)
				addEndpoint(st, aws.ToString(e.Address), port)
			}
		}
		if st.Engine != "memcached" {
			backupDays(st, aws.ToInt32(x.SnapshotRetentionLimit))
		} else {
			st.Backup, st.BackupNote = cloudstore.No, "Memcached keeps no backups"
		}
		l.network(ctx, st, ids, int(port), nil)
		stores = append(stores, st)
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeReplicationGroups(ctx, &elasticache.DescribeReplicationGroupsInput{Marker: token, MaxRecords: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.ReplicationGroups {
			name := aws.ToString(x.ReplicationGroupId)
			st := &cloudstore.Store{ID: aws.ToString(x.ARN), Type: "elasticache_replication_group", Category: "cache", Name: name,
				Engine: aws.ToString(x.Engine), Key: aws.ToString(x.KmsKeyId), Created: aws.ToTime(x.ReplicationGroupCreateTime)}
			if st.ID == "" {
				st.ID = l.arn("elasticache", "replicationgroup:"+name)
			}
			// The flag can be false for a group that is encrypted, so the type
			// of the storage encryption decides where AWS gives it.
			switch x.StorageEncryptionType {
			case "":
				st.Encrypted = yesNo(aws.ToBool(x.AtRestEncryptionEnabled))
			case "none":
				st.Encrypted = cloudstore.No
			default:
				st.Encrypted = cloudstore.Yes
			}
			port := int32(0)
			use := func(e *ectypes.Endpoint) {
				if e != nil {
					port = aws.ToInt32(e.Port)
					addEndpoint(st, aws.ToString(e.Address), port)
				}
			}
			use(x.ConfigurationEndpoint)
			for _, n := range x.NodeGroups {
				use(n.PrimaryEndpoint)
				use(n.ReaderEndpoint)
			}
			backupDays(st, aws.ToInt32(x.SnapshotRetentionLimit))
			l.network(ctx, st, groups[name], int(port), nil)
			stores = append(stores, st)
		}
		return r.Marker, nil
	})
	if err != nil {
		return l.s.failed("elasticache:DescribeReplicationGroups", err)
	}
	var later []error
	var token *string
	for range maxPages {
		r, err := c.DescribeServerlessCaches(ctx, &elasticache.DescribeServerlessCachesInput{NextToken: token, MaxResults: aws.Int32(50)})
		if err != nil {
			later = append(later, l.s.failed("elasticache:DescribeServerlessCaches", err))
			break
		}
		for _, x := range r.ServerlessCaches {
			st := &cloudstore.Store{ID: aws.ToString(x.ARN), Type: "elasticache_serverless", Category: "cache", Name: aws.ToString(x.ServerlessCacheName),
				Engine: aws.ToString(x.Engine), Version: aws.ToString(x.FullEngineVersion), Encrypted: cloudstore.Yes, Key: aws.ToString(x.KmsKeyId), Created: aws.ToTime(x.CreateTime)}
			port := int32(0)
			if e := x.Endpoint; e != nil {
				port = aws.ToInt32(e.Port)
				addEndpoint(st, aws.ToString(e.Address), port)
			}
			backupDays(st, aws.ToInt32(x.SnapshotRetentionLimit))
			public := x.ConnectionType == "public"
			l.network(ctx, st, x.SecurityGroupIds, int(port), &public)
			stores = append(stores, st)
		}
		if token = r.NextToken; aws.ToString(token) == "" {
			break
		}
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeSnapshots(ctx, &elasticache.DescribeSnapshotsInput{Marker: token, MaxRecords: aws.Int32(50), SnapshotSource: aws.String("user")})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Snapshots {
			name := aws.ToString(x.SnapshotName)
			st := &cloudstore.Store{ID: aws.ToString(x.ARN), Type: "elasticache_snapshot", Category: "copy", Name: name, Engine: aws.ToString(x.Engine),
				Encrypted: cloudstore.Unknown, Key: aws.ToString(x.KmsKeyId), Public: cloudstore.No, Backup: cloudstore.Yes}
			if st.ID == "" {
				st.ID = l.arn("elasticache", "snapshot:"+name)
			}
			if st.Key != "" {
				st.Encrypted = cloudstore.Yes
			}
			for _, o := range stores {
				if o.Name != "" && (o.Name == aws.ToString(x.ReplicationGroupId) || o.Name == aws.ToString(x.CacheClusterId)) {
					st.CopyOf = o.ID
				}
			}
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.Marker, nil
	})
	if err != nil {
		later = append(later, l.s.failed("elasticache:DescribeSnapshots", err))
	}
	for _, st := range stores {
		if err := l.store(ctx, *st); err != nil {
			return err
		}
	}
	return firstError(later...)
}

func listMemoryDB(ctx context.Context, l *lister) error {
	c := memorydb.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *memorydb.Options) { o.BaseEndpoint = host("memorydb", l.region) })
	var stores []*cloudstore.Store
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeClusters(ctx, &memorydb.DescribeClustersInput{NextToken: token})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Clusters {
			// MemoryDB always encrypts at rest.
			st := &cloudstore.Store{ID: aws.ToString(x.ARN), Type: "memorydb_cluster", Category: "nosql", Name: aws.ToString(x.Name),
				Engine: aws.ToString(x.Engine), Version: aws.ToString(x.EngineVersion), Encrypted: cloudstore.Yes, Key: aws.ToString(x.KmsKeyId)}
			port := int32(0)
			if e := x.ClusterEndpoint; e != nil {
				port = e.Port
				addEndpoint(st, aws.ToString(e.Address), port)
			}
			backupDays(st, aws.ToInt32(x.SnapshotRetentionLimit))
			var ids []string
			for _, g := range x.SecurityGroups {
				ids = append(ids, aws.ToString(g.SecurityGroupId))
			}
			l.network(ctx, st, ids, int(port), nil)
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("memorydb:DescribeClusters", err)
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeSnapshots(ctx, &memorydb.DescribeSnapshotsInput{NextToken: token, Source: aws.String("user")})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Snapshots {
			st := &cloudstore.Store{ID: aws.ToString(x.ARN), Type: "memorydb_snapshot", Category: "copy", Name: aws.ToString(x.Name),
				Encrypted: cloudstore.Yes, Key: aws.ToString(x.KmsKeyId), Public: cloudstore.No, Backup: cloudstore.Yes}
			if cc := x.ClusterConfiguration; cc != nil {
				for _, o := range stores {
					if o.Name == aws.ToString(cc.Name) && o.Category != "copy" {
						st.CopyOf = o.ID
					}
				}
			}
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.NextToken, nil
	})
	snapshotErr := l.s.failed("memorydb:DescribeSnapshots", err)
	for _, st := range stores {
		if err := l.store(ctx, *st); err != nil {
			return err
		}
	}
	return snapshotErr
}
