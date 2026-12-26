package dynamodb

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	types "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/awsaccount"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

// Bounds of one listing.
const (
	maxTables  = 10000
	maxCopies  = 200 // backups and exports of one table
	maxColumns = 2000
	maxDepth   = 20
)

// Kinds of object.
const (
	kindTable  = "table"
	kindBackup = "backup"
	kindExport = "export"
)

const columnOther = "_other" // attributes that the sample did not show

func regionNode(account, region string) string { return "aws:" + account + ":" + region }

// matches tells whether a table name is one that the source reads.
func (s *session) matches(name string) bool {
	return slices.ContainsFunc(s.set.tables, func(p string) bool {
		parts := strings.Split(p, "*")
		if len(parts) == 1 {
			return p == name
		}
		rest, ok := strings.CutPrefix(name, parts[0])
		if !ok {
			return false
		}
		for _, x := range parts[1 : len(parts)-1] {
			i := strings.Index(rest, x)
			if i < 0 {
				return false
			}
			rest = rest[i+len(x):]
		}
		return strings.HasSuffix(rest, parts[len(parts)-1])
	})
}

func (s *session) tableNames(ctx context.Context, region string, scope connector.Scope) ([]string, error) {
	c := s.tables(region)
	var out []string
	var from *string
	for range 2000 {
		r, err := c.ListTables(ctx, &ddb.ListTablesInput{ExclusiveStartTableName: from, Limit: aws.Int32(100)})
		if err != nil {
			return nil, fail("dynamodb:ListTables", err)
		}
		for _, n := range r.TableNames {
			if ok, _ := scope.Match(region + "/" + n); ok && s.matches(n) {
				out = append(out, n)
			}
		}
		if len(out) > maxTables {
			return nil, errors.New("dynamodb: more tables than one source reads; narrow the setting tables")
		}
		if from = r.LastEvaluatedTableName; from == nil {
			slices.Sort(out)
			return out, nil
		}
	}
	return nil, errors.New("dynamodb: the list of tables does not end")
}

func (s *session) describe(ctx context.Context, region, name string) (*types.TableDescription, error) {
	r, err := s.tables(region).DescribeTable(ctx, &ddb.DescribeTableInput{TableName: &name})
	if err != nil {
		return nil, fail("dynamodb:DescribeTable", err)
	}
	if r.Table == nil || aws.ToString(r.Table.TableArn) == "" {
		return nil, errors.New("dynamodb: a table without an ARN")
	}
	return r.Table, nil
}

// table is what the listing knows of one table.
type table struct {
	region string
	d      *types.TableDescription
	object connector.Object
}

func (s *session) ref(id, region, path string) connector.Ref {
	return connector.Ref{Account: s.account, Region: region, Namespace: region, ID: id, Path: path}
}

// object describes one table with its columns.
func (s *session) object(ctx context.Context, region, parent, name string) (table, error) {
	path := region + "/" + name
	d, err := s.describe(ctx, region, name)
	if errors.Is(err, connector.ErrDenied) {
		// The table exists; nothing more is known.
		arn := "arn:aws:dynamodb:" + region + ":" + s.account + ":table/" + name
		return table{region: region, object: connector.Object{Ref: s.ref(arn, region, path), Parent: parent, Kind: kindTable, Name: name,
			State: connector.StateDenied, StateNote: err.Error(), Attributes: map[string]string{"store_type": "dynamodb_table"}}}, nil
	}
	if err != nil {
		return table{}, err
	}
	o := connector.Object{Ref: s.ref(aws.ToString(d.TableArn), region, path), Parent: parent, Kind: kindTable, Name: name,
		Rows: aws.ToInt64(d.ItemCount), Size: aws.ToInt64(d.TableSizeBytes), Created: aws.ToTime(d.CreationDateTime), State: connector.StatePresent,
		Attributes: map[string]string{"store_type": "dynamodb_table", "billing": "provisioned"}, Protection: map[string]string{"encryption": "enabled"}}
	if d.BillingModeSummary != nil && d.BillingModeSummary.BillingMode == types.BillingModePayPerRequest {
		o.Attributes["billing"] = "on_demand"
	}
	if d.SSEDescription != nil && d.SSEDescription.KMSMasterKeyArn != nil {
		o.Attributes["kms_key"] = *d.SSEDescription.KMSMasterKeyArn
	}
	var indexes []string
	for _, x := range d.GlobalSecondaryIndexes {
		indexes = append(indexes, aws.ToString(x.IndexName))
	}
	for _, x := range d.LocalSecondaryIndexes {
		indexes = append(indexes, aws.ToString(x.IndexName))
	}
	if len(d.LocalSecondaryIndexes) > 0 {
		o.Attributes["item_collections"] = "limited to 10 GB by a local secondary index"
	}
	if len(indexes) > 0 {
		slices.Sort(indexes)
		o.Attributes["indexes"] = strings.Join(indexes, ",")
	}
	var replicas []string
	for _, r := range d.Replicas {
		replicas = append(replicas, aws.ToString(r.RegionName))
	}
	if len(replicas) > 0 {
		slices.Sort(replicas)
		// Each replica holds a copy of every item.
		o.Attributes["replicas"] = strings.Join(replicas, ",")
	}
	if x := d.StreamSpecification; x != nil && aws.ToBool(x.StreamEnabled) {
		o.Attributes["stream"] = string(x.StreamViewType)
	}
	c := s.tables(region)
	missed := func(what string, err error) {
		err = fail(what, err)
		if o.StateNote == "" {
			o.StateNote = "not everything could be read: " + err.Error()
		}
	}
	if b, err := c.DescribeContinuousBackups(ctx, &ddb.DescribeContinuousBackupsInput{TableName: &name}); err != nil {
		missed("dynamodb:DescribeContinuousBackups", err)
		o.Protection["point_in_time_recovery"] = "unknown"
	} else {
		o.Protection["point_in_time_recovery"] = "disabled"
		if d := b.ContinuousBackupsDescription; d != nil && d.PointInTimeRecoveryDescription != nil && d.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus == types.PointInTimeRecoveryStatusEnabled {
			o.Protection["point_in_time_recovery"] = "enabled"
		}
	}
	if t, err := c.DescribeTimeToLive(ctx, &ddb.DescribeTimeToLiveInput{TableName: &name}); err != nil {
		missed("dynamodb:DescribeTimeToLive", err)
	} else if x := t.TimeToLiveDescription; x != nil && x.TimeToLiveStatus == types.TimeToLiveStatusEnabled {
		o.Attributes["ttl_attribute"] = aws.ToString(x.AttributeName)
	}
	cols, err := s.columns(ctx, region, d)
	if err != nil {
		if !errors.Is(err, connector.ErrDenied) {
			return table{}, err
		}
		missed("dynamodb:Scan", err)
	}
	o.Columns = cols
	parts := []string{aws.ToString(d.TableId), strconv.FormatInt(o.Rows, 10), strconv.FormatInt(o.Size, 10)}
	for _, col := range cols {
		parts = append(parts, col.Name, col.Type)
	}
	o.Ref.Revision = digest(parts...)
	return table{region: region, d: d, object: o}, nil
}

// columns are the key attributes and what a bounded sample of items shows.
func (s *session) columns(ctx context.Context, region string, d *types.TableDescription) ([]connector.Column, error) {
	typeOf := map[string]string{}
	for _, a := range d.AttributeDefinitions {
		typeOf[aws.ToString(a.AttributeName)] = map[types.ScalarAttributeType]string{"S": "string", "N": "number", "B": "binary"}[a.AttributeType]
	}
	var out []connector.Column
	keys := map[string]bool{}
	for _, k := range d.KeySchema {
		n := aws.ToString(k.AttributeName)
		comment := "partition key"
		if k.KeyType == types.KeyTypeRange {
			comment = "sort key"
		}
		keys[n] = true
		out = append(out, connector.Column{Name: n, Type: typeOf[n], Comment: comment})
	}
	seen := map[string]string{}
	var err error
	if s.set.schemaItems > 0 {
		err = s.scan(ctx, region, d, scanPlan{rows: int64(s.set.schemaItems)}, func(item map[string]types.AttributeValue) error {
			for path, v := range flattenItem(item) {
				if !keys[path] && len(seen) < maxColumns {
					seen[path] = v.kind
				}
			}
			return nil
		}, nil)
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		out = append(out, connector.Column{Name: n, Type: seen[n], Nullable: true})
	}
	out = append(out, connector.Column{Name: columnOther, Type: "json", Nullable: true, Comment: "attributes that the sample did not show"})
	return out, err
}

// Discover lists the account, its regions, the tables and the copies of each.
// The cursor is the path of the last table that was done.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	account := awsaccount.AccountNode(s.account)
	if err := emit(connector.Object{Ref: s.ref(account, "", s.account), Kind: cloudstore.KindAccount, Name: s.account, State: connector.StatePresent}); err != nil {
		return err
	}
	regions := slices.Clone(s.set.regions)
	slices.Sort(regions)
	for _, region := range regions {
		node := connector.Object{Ref: s.ref(regionNode(s.account, region), region, s.account+"/"+region), Parent: account, Kind: cloudstore.KindRegion, Name: region, State: connector.StatePresent}
		names, err := s.tableNames(ctx, region, scope)
		switch {
		case errors.Is(err, connector.ErrDenied):
			node.State, node.StateNote = connector.StateDenied, "the tables may not be listed: "+err.Error()
		case err != nil:
			node.State, node.StateNote = connector.StateUnreadable, "the tables could not be listed"
		}
		if err := emit(node); err != nil {
			return err
		}
		for _, name := range names {
			path := region + "/" + name
			if cursor != "" && path <= cursor {
				continue
			}
			t, err := s.object(ctx, region, node.Ref.ID, name)
			if errors.Is(err, connector.ErrNotFound) {
				continue // deleted since the list
			}
			if err != nil {
				return err
			}
			if err := emit(t.object); err != nil {
				return err
			}
			if err := s.copies(ctx, t, emit); err != nil {
				return err
			}
			if err := checkpoint(path); err != nil {
				return err
			}
		}
	}
	return nil
}

// copies lists the on-demand backups and the exports of a table.
func (s *session) copies(ctx context.Context, t table, emit func(connector.Object) error) error {
	c, name := s.tables(t.region), t.object.Name
	child := func(kind, arn, label string, attrs map[string]string) error {
		return emit(connector.Object{Ref: s.ref(arn, t.region, t.object.Ref.Path+"/"+kind+"/"+label), Parent: t.object.Ref.ID, Kind: kind, Name: label,
			State: connector.StatePresent, Attributes: attrs})
	}
	backups, err := c.ListBackups(ctx, &ddb.ListBackupsInput{TableName: &name, Limit: aws.Int32(100), BackupType: types.BackupTypeFilterAll})
	switch {
	case err != nil && errors.Is(fail("dynamodb:ListBackups", err), connector.ErrDenied):
		s.note("backups may not be listed, so copies of the tables are unknown")
	case err != nil:
		return fail("dynamodb:ListBackups", err)
	default:
		for _, b := range backups.BackupSummaries {
			if err := child(kindBackup, aws.ToString(b.BackupArn), aws.ToString(b.BackupName), map[string]string{"type": string(b.BackupType), "status": string(b.BackupStatus)}); err != nil {
				return err
			}
		}
		if backups.LastEvaluatedBackupArn != nil {
			s.note("a table has more backups than are listed")
		}
	}
	if t.d == nil {
		return nil
	}
	arn := aws.ToString(t.d.TableArn)
	var token *string
	for n := 0; n < maxCopies; {
		r, err := c.ListExports(ctx, &ddb.ListExportsInput{TableArn: &arn, NextToken: token, MaxResults: aws.Int32(25)})
		if err != nil {
			if errors.Is(fail("dynamodb:ListExports", err), connector.ErrDenied) {
				s.note("exports may not be listed, so copies of the tables are unknown")
				return nil
			}
			return fail("dynamodb:ListExports", err)
		}
		for _, x := range r.ExportSummaries {
			n++
			attrs := map[string]string{"status": string(x.ExportStatus)}
			id := aws.ToString(x.ExportArn)
			d, err := c.DescribeExport(ctx, &ddb.DescribeExportInput{ExportArn: x.ExportArn})
			if err != nil {
				s.note("where some exports went could not be read")
			} else if e := d.ExportDescription; e != nil {
				attrs["bucket"], attrs["prefix"] = aws.ToString(e.S3Bucket), aws.ToString(e.S3Prefix)
				if o := aws.ToString(e.S3BucketOwner); o != "" && o != s.account {
					attrs["bucket_of_account"] = o
				}
			}
			if err := child(kindExport, id, id[strings.LastIndexByte(id, '/')+1:], attrs); err != nil {
				return err
			}
		}
		if token = r.NextToken; token == nil {
			return nil
		}
	}
	s.note("a table has more exports than are listed")
	return nil
}

// Estimate counts the tables and their bytes.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	e := connector.Estimate{ObjectsKnown: true, BytesKnown: true}
	for _, region := range s.set.regions {
		names, err := s.tableNames(ctx, region, scope)
		if err != nil {
			e.ObjectsKnown, e.BytesKnown = false, false
			continue
		}
		for _, n := range names {
			d, err := s.describe(ctx, region, n)
			if err != nil {
				e.BytesKnown = false
				continue
			}
			e.Objects, e.Bytes, e.Requests = e.Objects+1, e.Bytes+aws.ToInt64(d.TableSizeBytes), e.Requests+6
		}
	}
	return e, nil
}
