package dynamodb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	types "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
)

// Bounds of reading items.
const (
	sampleRows = 1000
	maxOther   = 4 << 10
	maxValue   = 64 << 10
	pageItems  = 200
	workers    = 4
	// segmentBytes is what one part of a sample holds, about.
	segmentBytes = 1 << 20
	maxSegments  = 1000
)

func digest(parts ...string) string {
	return strings.TrimPrefix(crypto.Digest([]byte(strings.Join(parts, "\x00"))), "sha256:")[:32]
}

type scanPlan struct {
	rows int64 // stop after this many items; 0 reads all
	seed int64
	full bool
}

var errEnough = errors.New("dynamodb: enough items")

// rate is how many read units a second reading may use of a table.
func (s *session) rate(d *types.TableDescription) float64 {
	if p := d.ProvisionedThroughput; p != nil && aws.ToInt64(p.ReadCapacityUnits) > 0 &&
		(d.BillingModeSummary == nil || d.BillingModeSummary.BillingMode != types.BillingModePayPerRequest) {
		return max(float64(aws.ToInt64(p.ReadCapacityUnits))*float64(s.set.percent)/100, 0.5)
	}
	return float64(s.set.onDemandRate)
}

// pacer is shared by everything that reads one table in this session.
func (s *session) pacer(d *types.TableDescription) *pacer {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn := aws.ToString(d.TableArn)
	if s.pacers[arn] == nil {
		s.pacers[arn] = &pacer{rate: s.rate(d)}
	}
	return s.pacers[arn]
}

// scan reads items. A sample takes parts of a parallel scan in an order that
// the seed fixes, so that it is spread over the table and repeatable. A full
// read takes all parts, several at a time. item is never called concurrently.
func (s *session) scan(ctx context.Context, region string, d *types.TableDescription, plan scanPlan, item func(map[string]types.AttributeValue) error, units *float64) error {
	segments := int(min(max(aws.ToInt64(d.TableSizeBytes)/segmentBytes, 1), maxSegments))
	parallel := 1
	order := make([]int, segments)
	for i := range order {
		order[i] = i
	}
	if plan.full {
		segments, parallel = max(min(segments, workers), 1), workers
		order = order[:segments]
	} else {
		seed := uint64(plan.seed)
		rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)).Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] }) //nolint:gosec // a repeatable sample
	}
	c, pace := s.tables(region), s.pacer(d)
	var mu sync.Mutex
	var count int64
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	one := func(segment int) error {
		var from map[string]types.AttributeValue
		for {
			if err := pace.wait(ctx); err != nil {
				return err
			}
			limit := int64(pageItems)
			if plan.rows > 0 {
				mu.Lock()
				limit = min(limit, max(plan.rows-count, 1))
				mu.Unlock()
			}
			r, err := c.Scan(ctx, &ddb.ScanInput{TableName: d.TableName, Segment: aws.Int32(int32(segment)), TotalSegments: aws.Int32(int32(len(order))),
				Limit: aws.Int32(int32(limit)), ExclusiveStartKey: from, ReturnConsumedCapacity: types.ReturnConsumedCapacityTotal})
			if err != nil {
				return fail("dynamodb:Scan", err)
			}
			mu.Lock()
			if x := r.ConsumedCapacity; x != nil {
				pace.used(aws.ToFloat64(x.CapacityUnits))
				if units != nil {
					*units += aws.ToFloat64(x.CapacityUnits)
				}
			}
			for _, it := range r.Items {
				if plan.rows > 0 && count >= plan.rows {
					break
				}
				count++
				if err := item(it); err != nil {
					mu.Unlock()
					return err
				}
			}
			enough := plan.rows > 0 && count >= plan.rows
			mu.Unlock()
			if enough {
				return errEnough
			}
			if from = r.LastEvaluatedKey; from == nil {
				return nil
			}
		}
	}
	work := make(chan int)
	var wg sync.WaitGroup
	var first error
	for range parallel {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for segment := range work {
				if parallel > 1 {
					if err := pause(ctx, jitter()); err != nil {
						continue
					}
				}
				if err := one(segment); err != nil {
					mu.Lock()
					if first == nil {
						first = err
					}
					mu.Unlock()
					cancel()
				}
			}
		}()
	}
	for _, segment := range order {
		select {
		case work <- segment:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(work)
	wg.Wait()
	if errors.Is(first, errEnough) {
		return nil
	}
	if first == nil {
		return ctx.Err()
	}
	return first
}

// ReadTable implements connector.TableReader.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	var stats connector.ReadStats
	_, name, ok := strings.Cut(ref.ID, ":table/")
	if !ok || strings.Contains(name, "/") {
		return stats, connector.ErrNotFound
	}
	d, err := s.describe(ctx, ref.Region, name)
	if err != nil {
		return stats, err
	}
	columns := plan.Columns
	known := map[string]bool{}
	if len(columns) == 0 {
		cols, err := s.columns(ctx, ref.Region, d)
		if err != nil {
			return stats, err
		}
		for _, c := range cols {
			columns = append(columns, c.Name)
		}
	}
	for _, c := range columns {
		known[c] = true
	}
	p := scanPlan{rows: plan.MaxRows, seed: plan.Seed, full: plan.Mode == "full"}
	if !p.full && p.rows <= 0 {
		p.rows = sampleRows
	}
	stop := errors.New("dynamodb: the bound on bytes")
	var units float64
	err = s.scan(ctx, ref.Region, d, p, func(item map[string]types.AttributeValue) error {
		if plan.MaxBytes > 0 && stats.Bytes >= plan.MaxBytes {
			return stop
		}
		values := rowOf(flattenItem(item), columns, known)
		for _, v := range values {
			if v != nil {
				stats.Bytes += int64(len(*v))
			}
		}
		stats.Rows++
		return emit(connector.Row{Number: stats.Rows, Values: values})
	}, &units)
	stats.Method = "parts of a parallel scan chosen by the seed"
	if p.full {
		stats.Method = "parallel scan"
	}
	stats.Note = fmt.Sprintf("about %.0f read capacity units", units)
	if errors.Is(err, stop) {
		return stats, nil
	}
	stats.Complete = err == nil && (p.full && (plan.MaxRows <= 0 || stats.Rows < plan.MaxRows))
	return stats, err
}

// value is one leaf of an item.
type value struct {
	kind string
	v    any // nil for a value that is not read as text
}

// flattenItem collects the leaves of an item under their paths. A map adds
// ".name" and a list adds "[]"; the elements of a list share one path.
func flattenItem(item map[string]types.AttributeValue) map[string]value {
	out := map[string]value{}
	var walk func(path string, a types.AttributeValue, depth int)
	put := func(path, kind string, v any) {
		old, ok := out[path]
		if !ok {
			out[path] = value{kind, v}
			return
		}
		if list, ok := old.v.(many); ok {
			old.v = append(list, v)
		} else {
			old.v = many{old.v, v}
		}
		out[path] = old
	}
	walk = func(path string, a types.AttributeValue, depth int) {
		switch x := a.(type) {
		case *types.AttributeValueMemberS:
			put(path, "string", x.Value)
		case *types.AttributeValueMemberN:
			put(path, "number", x.Value)
		case *types.AttributeValueMemberBOOL:
			put(path, "boolean", x.Value)
		case *types.AttributeValueMemberB:
			put(path, "binary", nil)
		case *types.AttributeValueMemberBS:
			put(path, "binary set", nil)
		case *types.AttributeValueMemberSS:
			put(path, "string set", x.Value)
		case *types.AttributeValueMemberNS:
			put(path, "number set", x.Value)
		case *types.AttributeValueMemberM:
			if depth < maxDepth {
				for k, v := range x.Value {
					walk(path+"."+k, v, depth+1)
				}
			}
		case *types.AttributeValueMemberL:
			if depth < maxDepth {
				for _, v := range x.Value {
					walk(path+"[]", v, depth+1)
				}
			}
		}
	}
	for k, v := range item {
		walk(k, v, 0)
	}
	return out
}

type many []any

func text(v any) *string {
	if v == nil {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		b, err := json.Marshal(v)
		if err != nil {
			return nil
		}
		s = string(b)
	}
	if len(s) > maxValue {
		s = strings.ToValidUTF8(s[:maxValue], "")
	}
	return &s
}

func rowOf(leaves map[string]value, columns []string, known map[string]bool) []*string {
	out := make([]*string, len(columns))
	for i, c := range columns {
		if c != columnOther {
			out[i] = text(leaves[c].v)
			continue
		}
		rest := map[string]any{}
		for path, l := range leaves {
			if !known[path] && l.v != nil {
				rest[path] = l.v
			}
		}
		if len(rest) > 0 {
			if v := text(rest); v != nil {
				cut := strings.ToValidUTF8((*v)[:min(len(*v), maxOther)], "")
				out[i] = &cut
			}
		}
	}
	return out
}
