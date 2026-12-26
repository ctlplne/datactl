package dynamodb

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/awsaccount"
)

// policy returns the resource policy of a table or stream, empty when there is
// none.
func (s *session) policy(ctx context.Context, region, arn string) (text, revision string, err error) {
	r, err := s.tables(region).GetResourcePolicy(ctx, &ddb.GetResourcePolicyInput{ResourceArn: &arn})
	if hasCode(err, "PolicyNotFoundException") {
		return "", "", nil
	}
	if err != nil {
		return "", "", fail("dynamodb:GetResourcePolicy", err)
	}
	return aws.ToString(r.Policy), aws.ToString(r.RevisionId), nil
}

// statements returns the statements of a policy document as they are written.
func statements(text string) (map[string]any, []map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, nil, errors.New("dynamodb: the resource policy is not JSON")
	}
	list, ok := doc["Statement"].([]any)
	if !ok {
		list = []any{doc["Statement"]}
	}
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		st, ok := x.(map[string]any)
		if !ok {
			return nil, nil, errors.New("dynamodb: the resource policy has a statement that is not an object")
		}
		out = append(out, st)
	}
	return doc, out, nil
}

// removable are the Sids that name exactly one statement of a table's policy.
func removable(text string) map[string]bool {
	out := map[string]bool{}
	_, list, err := statements(text)
	if err != nil {
		return out
	}
	seen := map[string]int{}
	for _, st := range list {
		if sid, ok := st["Sid"].(string); ok && sid != "" {
			seen[sid]++
		}
	}
	for sid, n := range seen {
		out[sid] = n == 1
	}
	return out
}

const refPrefix = "resourcepolicy:"

// ReadAccess implements connector.AccessReader with the evaluation of the
// account connector.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	var tables []awsaccount.DynamoTable
	var gaps []connector.Gap
	sids := map[string]map[string]bool{}
	for _, region := range s.set.regions {
		names, err := s.tableNames(ctx, region, scope)
		if errors.Is(err, connector.ErrDenied) {
			gaps = append(gaps, connector.Gap{Object: regionNode(s.account, region), Reason: "the tables of the region may not be listed"})
			continue
		}
		if err != nil {
			return errors.Join(connector.ErrIncomplete, err)
		}
		for _, name := range names {
			t := awsaccount.DynamoTable{Region: region, ARN: "arn:aws:dynamodb:" + region + ":" + s.account + ":table/" + name}
			stream := ""
			d, err := s.describe(ctx, region, name)
			switch {
			case errors.Is(err, connector.ErrNotFound):
				continue
			case errors.Is(err, connector.ErrDenied):
				t.Unread = true
			case err != nil:
				return errors.Join(connector.ErrIncomplete, err)
			default:
				t.ARN, stream = aws.ToString(d.TableArn), aws.ToString(d.LatestStreamArn)
				if d.StreamSpecification == nil || !aws.ToBool(d.StreamSpecification.StreamEnabled) {
					stream = ""
				}
			}
			for i, arn := range []string{t.ARN, stream} {
				if arn == "" || t.Unread {
					continue
				}
				text, _, err := s.policy(ctx, region, arn)
				switch {
				case errors.Is(err, connector.ErrNotFound):
				case errors.Is(err, connector.ErrDenied):
					t.Unread = true
				case err != nil:
					return errors.Join(connector.ErrIncomplete, err)
				case text != "":
					t.Policies = append(t.Policies, text)
					if i == 0 {
						sids[t.ARN] = removable(text)
					}
				}
			}
			tables = append(tables, t)
		}
	}
	err := awsaccount.TableAccess(ctx, s.base, s.account, tables, func(f connector.AccessFact) error {
		if g := f.Grant; g != nil && g.ChangeRef != "" {
			// Only a statement that a Sid names in the table's own policy can be
			// taken out precisely.
			sid, ok := strings.CutPrefix(g.ChangeRef, refPrefix+g.Resource+"#")
			if !ok || !sids[g.Resource][sid] {
				c := *g
				c.ChangeRef = ""
				f.Grant = &c
			}
		}
		return emit(f)
	})
	if err != nil {
		return err
	}
	slices.SortFunc(gaps, func(a, b connector.Gap) int { return strings.Compare(a.Object, b.Object) })
	for i := range gaps {
		if err := emit(connector.AccessFact{Gap: &gaps[i]}); err != nil {
			return err
		}
	}
	return nil
}
