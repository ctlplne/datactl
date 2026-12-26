package dynamodb

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/awsaccount"
)

// Check proves the reads and names what is missing and what is too much.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Reachable: true, Identity: s.arn, Product: "Amazon DynamoDB", Properties: map[string]string{"account": s.account}}
	missing := func(op string, err error) error {
		if !errors.Is(err, connector.ErrDenied) {
			return err
		}
		if m := op + ": " + err.Error(); !slices.Contains(rep.Missing, m) {
			rep.Missing = append(rep.Missing, m)
		}
		return nil
	}
	listed, read := 0, false
	for _, region := range s.set.regions {
		names, err := s.tableNames(ctx, region, connector.Scope{})
		if err != nil {
			if err := missing("discover", err); err != nil {
				return rep, err
			}
			continue
		}
		listed += len(names)
		if read || len(names) == 0 {
			continue
		}
		c, name := s.tables(region), names[0]
		d, err := s.describe(ctx, region, name)
		if err != nil {
			if err := missing("discover", err); err != nil {
				return rep, err
			}
			continue
		}
		if _, err := c.ListBackups(ctx, &ddb.ListBackupsInput{TableName: &name, Limit: aws.Int32(1)}); err != nil {
			if err := missing("discover", fail("dynamodb:ListBackups", err)); err != nil {
				return rep, err
			}
		}
		if _, err := c.Scan(ctx, &ddb.ScanInput{TableName: &name, Limit: aws.Int32(1)}); err != nil {
			if err := missing("sample", fail("dynamodb:Scan", err)); err != nil {
				return rep, err
			}
		} else {
			read = true
		}
		if _, _, err := s.policy(ctx, region, aws.ToString(d.TableArn)); err != nil {
			if err := missing("permissions", err); err != nil {
				return rep, err
			}
		}
	}
	rep.ReadProof = fmt.Sprintf("listed %d tables", listed)
	if read {
		rep.ReadProof += " and read one item of one of them"
	}
	if listed == 0 {
		rep.Warnings = append(rep.Warnings, "no table is in scope, so no item was read")
	}
	return rep, s.excess(ctx, &rep)
}

// self tells whether a principal is the identity that signed in.
func (s *session) self(id string) bool {
	arn, ok := strings.CutPrefix(id, "aws:arn:")
	if !ok {
		return false
	}
	if arn == s.arn {
		return true
	}
	// A session of a role: the role keeps its path, the session does not.
	_, rest, ok := strings.Cut(s.arn, ":assumed-role/")
	name, _, _ := strings.Cut(rest, "/")
	return ok && strings.Contains(arn, ":role/") && strings.HasSuffix(arn, "/"+name)
}

// excess names the rights of the scanning identity that change things, from the
// policies that the account evaluation reads.
func (s *session) excess(ctx context.Context, rep *connector.CheckReport) error {
	mine := map[string]bool{}
	var found []string
	err := awsaccount.TableAccess(ctx, s.base, s.account, nil, func(f connector.AccessFact) error {
		switch {
		case f.Membership != nil && s.self(f.Membership.Member):
			mine[f.Membership.Group] = true
		case f.Grant != nil && f.Grant.Effect == "allow" && (s.self(f.Grant.Principal) || mine[f.Grant.Principal]):
			if slices.Contains(strings.Fields(f.Grant.Attributes["store_types"]), "dynamodb_table") {
				for _, a := range f.Grant.Actions {
					if a == "write" || a == "delete" || a == "admin" {
						if e := a + " on every table"; !slices.Contains(found, e) {
							found = append(found, e)
						}
					}
				}
			}
		case f.Gap != nil:
			m := "permissions: " + f.Gap.Reason
			if !slices.Contains(rep.Missing, m) {
				rep.Missing = append(rep.Missing, m)
			}
		}
		return nil
	})
	slices.Sort(found)
	rep.Excess = found
	return err
}
