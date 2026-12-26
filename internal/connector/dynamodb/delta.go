package dynamodb

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodbstreams"
	streamtypes "github.com/aws/aws-sdk-go-v2/service/dynamodbstreams/types"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/awsaccount"
)

// Bounds of looking into a stream. Records are kept for 24 hours.
const (
	streamKept  = 23 * time.Hour
	maxShards   = 1000
	maxRecPages = 20
	maxEmpty    = 5
	clockSlack  = time.Minute // the time of a record is approximate
)

type feed struct {
	At     time.Time `json:"at"`
	Tables []string  `json:"tables"` // region/name
}

// changedSince tells whether a stream holds a record that is newer than a time.
// Records are looked at only for their time and are not kept. Where the bound
// is reached first, the answer is yes.
func (s *session) changedSince(ctx context.Context, region, arn string, since time.Time) (bool, error) {
	c := s.streams(region)
	var from *string
	for shards := 0; shards < maxShards; {
		d, err := c.DescribeStream(ctx, &dynamodbstreams.DescribeStreamInput{StreamArn: &arn, ExclusiveStartShardId: from})
		if err != nil {
			return false, fail("dynamodb:DescribeStream", err)
		}
		if d.StreamDescription == nil {
			return false, errors.New("dynamodb: a stream without a description")
		}
		for _, shard := range d.StreamDescription.Shards {
			shards++
			it, err := c.GetShardIterator(ctx, &dynamodbstreams.GetShardIteratorInput{StreamArn: &arn, ShardId: shard.ShardId, ShardIteratorType: streamtypes.ShardIteratorTypeTrimHorizon})
			if err != nil {
				return false, fail("dynamodb:GetShardIterator", err)
			}
			token, empty := it.ShardIterator, 0
			for page := 0; token != nil && empty < maxEmpty; page++ {
				if page == maxRecPages {
					return true, nil
				}
				r, err := c.GetRecords(ctx, &dynamodbstreams.GetRecordsInput{ShardIterator: token, Limit: aws.Int32(1000)})
				if err != nil {
					return false, fail("dynamodb:GetRecords", err)
				}
				for _, rec := range r.Records {
					if rec.Dynamodb != nil && aws.ToTime(rec.Dynamodb.ApproximateCreationDateTime).After(since.Add(-clockSlack)) {
						return true, nil
					}
				}
				if len(r.Records) == 0 {
					empty++
				} else {
					empty = 0
				}
				token = r.NextShardIterator
			}
		}
		if from = d.StreamDescription.LastEvaluatedShardId; from == nil {
			return false, nil
		}
	}
	return true, nil
}

// ReadDelta implements connector.DeltaReader: tables that are new or gone, and
// those whose stream holds a change since the cursor.
func (s *session) ReadDelta(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	now := time.Now().UTC()
	var old feed
	if cursor != "" {
		if err := json.Unmarshal([]byte(cursor), &old); err != nil || now.Sub(old.At) > streamKept {
			return "", connector.ErrCursorExpired
		}
	}
	next := feed{At: now, Tables: []string{}}
	for _, region := range s.set.regions {
		names, err := s.tableNames(ctx, region, scope)
		if err != nil {
			// What a region holds is not known, so nothing of it is gone.
			return "", err
		}
		for _, name := range names {
			path := region + "/" + name
			next.Tables = append(next.Tables, path)
			if cursor == "" {
				continue
			}
			changed := !slices.Contains(old.Tables, path)
			if !changed {
				d, err := s.describe(ctx, region, name)
				if errors.Is(err, connector.ErrNotFound) {
					continue
				}
				if err != nil {
					return "", err
				}
				if x := d.StreamSpecification; x == nil || !aws.ToBool(x.StreamEnabled) {
					s.note("tables without a stream show changes of their items only at a full scan")
					continue
				}
				if changed, err = s.changedSince(ctx, region, aws.ToString(d.LatestStreamArn), old.At); err != nil {
					return "", err
				}
			}
			if !changed {
				continue
			}
			t, err := s.object(ctx, region, regionNode(s.account, region), name)
			if errors.Is(err, connector.ErrNotFound) {
				continue
			}
			if err != nil {
				return "", err
			}
			if err := emit(connector.Change{Kind: "upsert", Object: t.object}); err != nil {
				return "", err
			}
		}
	}
	for _, path := range old.Tables {
		region, name, _ := strings.Cut(path, "/")
		if slices.Contains(next.Tables, path) || !slices.Contains(s.set.regions, region) {
			continue
		}
		arn := "arn:aws:dynamodb:" + region + ":" + s.account + ":table/" + name
		if err := emit(connector.Change{Kind: "delete", Object: connector.Object{Ref: s.ref(arn, region, path), Parent: awsaccount.AccountNode(s.account)}}); err != nil {
			return "", err
		}
	}
	out, err := json.Marshal(next)
	if err != nil {
		return "", errors.New("dynamodb: the position in the feed cannot be written")
	}
	return string(out), nil
}
