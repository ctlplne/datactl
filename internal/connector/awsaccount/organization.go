package awsaccount

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
)

// Bounds of the walk through an organisation.
const (
	maxUnits      = 2000
	maxUnitDepth  = 8 // AWS allows five levels of organisational units
	maxNamedRules = 10
)

func (s *session) organisation() *organizations.Client {
	return organizations.NewFromConfig(s.sdk(s.base, "us-east-1"), func(o *organizations.Options) { o.BaseEndpoint = aws.String("https://" + orgHost) })
}

// unitAccounts lists the accounts below an organisational unit. A part of the
// tree that cannot be listed fails the whole: it would look like all of it.
func (s *session) unitAccounts(ctx context.Context, root string) ([]orgtypes.Account, error) {
	c := s.organisation()
	var out []orgtypes.Account
	queue, units := []string{root}, 0
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		err := pages(ctx, func(token *string) (*string, error) {
			r, err := c.ListAccountsForParent(ctx, &organizations.ListAccountsForParentInput{ParentId: &parent, NextToken: token, MaxResults: aws.Int32(20)})
			if err != nil {
				return nil, err
			}
			if out = append(out, r.Accounts...); len(out) > maxAccounts {
				return nil, errors.New("too many accounts")
			}
			return r.NextToken, nil
		})
		if err != nil {
			return nil, s.failed("organizations:ListAccountsForParent", err)
		}
		err = pages(ctx, func(token *string) (*string, error) {
			r, err := c.ListOrganizationalUnitsForParent(ctx, &organizations.ListOrganizationalUnitsForParentInput{ParentId: &parent, NextToken: token, MaxResults: aws.Int32(20)})
			if err != nil {
				return nil, err
			}
			for _, u := range r.OrganizationalUnits {
				if units++; units > maxUnits {
					return nil, errors.New("too many organisational units")
				}
				queue = append(queue, aws.ToString(u.Id))
			}
			return r.NextToken, nil
		})
		if err != nil {
			return nil, s.failed("organizations:ListOrganizationalUnitsForParent", err)
		}
	}
	return out, nil
}

// guardrails are the service and resource control policies that apply to an
// account beyond the ones that AWS attaches everywhere. datactl does not
// evaluate them; it names them so that an answer under them stays open.
type guardrails struct {
	identity, resource string // the note for the principals of the account and for its resources
}

// guardrails reads them for one account. targets caches the policies of each
// account and unit.
func (s *session) guardrails(ctx context.Context, account string, targets map[string][2][]string) (guardrails, error) {
	c := s.organisation()
	var scps, rcps []string
	target := account
	for range maxUnitDepth {
		names, ok := targets[target]
		if !ok {
			for i, filter := range []orgtypes.PolicyType{orgtypes.PolicyTypeServiceControlPolicy, orgtypes.PolicyTypeResourceControlPolicy} {
				err := pages(ctx, func(token *string) (*string, error) {
					r, err := c.ListPoliciesForTarget(ctx, &organizations.ListPoliciesForTargetInput{TargetId: &target, Filter: filter, NextToken: token, MaxResults: aws.Int32(20)})
					if err != nil {
						return nil, err
					}
					for _, p := range r.Policies {
						// FullAWSAccess and RCPFullAWSAccess take nothing away.
						if !p.AwsManaged {
							names[i] = append(names[i], aws.ToString(p.Name))
						}
					}
					return r.NextToken, nil
				})
				// An organisation without this type of policy has nothing
				// of it to name.
				if err != nil && !hasCode(err, "PolicyTypeNotEnabledException") {
					return guardrails{}, s.failed("organizations:ListPoliciesForTarget", err)
				}
			}
			targets[target] = names
		}
		scps, rcps = append(scps, names[0]...), append(rcps, names[1]...)
		if strings.HasPrefix(target, "r-") {
			break
		}
		r, err := c.ListParents(ctx, &organizations.ListParentsInput{ChildId: &target})
		if err != nil {
			return guardrails{}, s.failed("organizations:ListParents", err)
		}
		if len(r.Parents) == 0 {
			break
		}
		target = aws.ToString(r.Parents[0].Id)
	}
	var out guardrails
	name := func(kind string, list []string) string {
		if len(list) == 0 {
			return ""
		}
		slices.Sort(list)
		list = slices.Compact(list)
		return kind + " " + strings.Join(list[:min(len(list), maxNamedRules)], ", ") + " is not evaluated and may take this away"
	}
	out.identity, out.resource = name("the service control policy", scps), name("the resource control policy", rcps)
	return out, nil
}

// accountNote is what the collection says when the policies of an account
// could not be listed.
const unlistedRules = "service and resource control policies could not be listed and may take this away"
