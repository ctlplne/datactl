package awsaccount

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

// The oracle below is written from the IAM User Guide, apart from the code
// under test: a request is allowed when an Allow statement matches its action
// and resource and no Deny statement does
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
// NotAction and NotResource match what none of their patterns matches. * stands
// for any text and ? for one character; action names ignore case.

type policyStatement struct {
	Effect      string   `json:"Effect"`
	Action      []string `json:"Action,omitempty"`
	NotAction   []string `json:"NotAction,omitempty"`
	Resource    []string `json:"Resource,omitempty"`
	NotResource []string `json:"NotResource,omitempty"`
}

func wildcard(pattern, s string) bool {
	re := strings.ReplaceAll(strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `.*`), `\?`, `.`)
	return regexp.MustCompile(`(?s)^` + re + `$`).MatchString(s)
}

func anyMatches(patterns []string, s string, fold bool) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		if fold {
			return wildcard(strings.ToLower(p), strings.ToLower(s))
		}
		return wildcard(p, s)
	})
}

func (p policyStatement) matches(action, resource string) bool {
	a := anyMatches(p.Action, action, true)
	if p.NotAction != nil {
		a = !anyMatches(p.NotAction, action, true)
	}
	r := anyMatches(p.Resource, resource, false)
	if p.NotResource != nil {
		r = !anyMatches(p.NotResource, resource, false)
	}
	return a && r
}

func oracle(policy []policyStatement, action, resource string) bool {
	allowed := false
	for _, st := range policy {
		if !st.matches(action, resource) {
			continue
		}
		if st.Effect == "Deny" {
			return false
		}
		allowed = true
	}
	return allowed
}

// requests are the actions of one class on one store, each with the resources
// that AWS would check it against.
func requests(kind, id, class string) [][2]string {
	var out [][2]string
	if kind == "s3_bucket" {
		for a, c := range s3.Actions(false) {
			if c == class {
				out = append(out, [2]string{a, id})
			}
		}
		for a, c := range s3.Actions(true) {
			if c == class {
				for _, key := range []string{"k", "reports/2026.csv", "zz"} {
					out = append(out, [2]string{a, id + "/" + key})
				}
			}
		}
		return out
	}
	for a, classes := range storeActions[kind] {
		if slices.Contains(classes, class) {
			out = append(out, [2]string{a, id})
		}
	}
	return out
}

func TestIdentityPoliciesNeverUnderReportAndNeverClaimWhatIsNotAllowed(t *testing.T) {
	stores := []found{
		{id: "arn:aws:s3:::b1", kind: "s3_bucket", account: acct, region: eu, name: "b1"},
		{id: "arn:aws:s3:::data", kind: "s3_bucket", account: acct, region: eu, name: "data"},
		{id: arn("dynamodb", "table/t1"), kind: "dynamodb_table", account: acct, region: eu, name: "t1"},
		{id: arn("sqs", "jobs"), kind: "sqs_queue", account: acct, region: eu, name: "jobs"},
	}
	actionPool := []string{"*", "s3:*", "s3:Get*", "s3:GetObject", "S3:getobject", "s3:ListBucket", "s3:GetObjectAcl", "s3:PutObject", "s3:Delete*", "s3:GetBucket?cl",
		"dynamodb:*", "dynamodb:*Item", "dynamodb:GetItem", "dynamodb:Query", "dynamodb:DeleteTable", "dynamodb:Describe*", "sqs:*", "sqs:ReceiveMessage", "sqs:Delete*", "iam:*", "ec2:RunInstances"}
	resourcePool := []string{"*", "arn:aws:s3:::b1", "arn:aws:s3:::b1/*", "arn:aws:s3:::b*", "arn:aws:s3:::*", "arn:aws:s3:::data/reports/*", "arn:aws:s3:::data/*",
		"arn:aws:s3:::other", stores[2].id, "arn:aws:dynamodb:*:*:table/*", "arn:aws:dynamodb:*:*:table/t?", stores[3].id, "arn:aws:sqs:*", "arn:aws:*"}
	classes := []string{"read", "write", "delete", "list", "admin"}
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(pool []string) []string {
		out := []string{pool[r.IntN(len(pool))]}
		for r.IntN(3) == 0 {
			out = append(out, pool[r.IntN(len(pool))])
		}
		return out
	}
	l := listing{objects: map[string]connector.Object{}}
	for _, f := range stores {
		l.objects[accountNode(acct)] = connector.Object{Ref: connector.Ref{ID: accountNode(acct)}, Kind: "cloud_account", Attributes: map[string]string{}}
		l.objects[f.id] = connector.Object{Ref: connector.Ref{ID: f.id}, Parent: accountNode(acct), Kind: "data_store", Attributes: map[string]string{"store_type": f.kind}}
	}
	rounds := 1500
	if testing.Short() {
		rounds = 150
	}
	claimed, asked := 0, 0
	for round := range rounds {
		var policy []policyStatement
		for range 1 + r.IntN(3) {
			st := policyStatement{Effect: "Allow"}
			if r.IntN(3) == 0 {
				st.Effect = "Deny"
			}
			if r.IntN(5) == 0 {
				st.NotAction = pick(actionPool)
			} else {
				st.Action = pick(actionPool)
			}
			if r.IntN(5) == 0 {
				st.NotResource = pick(resourcePool)
			} else {
				st.Resource = pick(resourcePool)
			}
			policy = append(policy, st)
		}
		document, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": policy})
		if err != nil {
			t.Fatal(err)
		}
		statements, err := s3.ParseStatements(string(document))
		if err != nil {
			t.Fatal(err)
		}
		var facts []connector.AccessFact
		c := &collector{seen: map[string]bool{}, emit: func(f connector.AccessFact) error { facts = append(facts, f); return nil }}
		id := identity{arn: userARN("u"), name: "u", kind: "user", statements: statements}
		if err := c.principal("aws:arn:"+id.arn, "user", "u", nil); err != nil {
			t.Fatal(err)
		}
		if err := c.policyOf(id, acct, stores); err != nil {
			t.Fatal(err)
		}
		g := build(t, l, facts)
		for _, f := range stores {
			for _, class := range classes {
				list := requests(f.kind, f.id, class)
				if len(list) == 0 {
					continue
				}
				truth := slices.ContainsFunc(list, func(q [2]string) bool { return oracle(policy, q[0], q[1]) })
				got := g.ask("aws:arn:"+id.arn, f.id, class).State
				asked++
				if got == access.Allowed {
					claimed++
				}
				if truth && got != access.Allowed && got != access.Possible || !truth && got == access.Allowed {
					t.Fatalf("round %d: %s on %s: reported %s, AWS would allow: %v\npolicy %s", round, class, f.name, got, truth, document)
				}
			}
		}
	}
	// The generator must reach both sides, or the test proves nothing.
	if claimed < asked/20 || claimed > asked*19/20 {
		t.Fatalf("%d of %d answers are allowed; the policies are too one-sided", claimed, asked)
	}
}

// FuzzPrefixMatch holds prefixMatch against the wildcard of the oracle.
func FuzzPrefixMatch(f *testing.F) {
	f.Add("arn:aws:s3:::b*", "arn:aws:s3:::b1/", "key")
	f.Add("a?c*", "abc", "")
	f.Add("*/reports/*", "arn/", "reports/x")
	f.Fuzz(func(t *testing.T, pattern, prefix, rest string) {
		if len(pattern) > 40 || len(prefix) > 40 || len(rest) > 20 || !isASCII(pattern+prefix+rest) {
			return
		}
		some, every := prefixMatch(pattern, prefix)
		full := wildcard(pattern, prefix+rest)
		if full && !some {
			t.Fatalf("%q matches %q and prefixMatch says nothing can", pattern, prefix+rest)
		}
		if every && !full {
			t.Fatalf("prefixMatch says %q matches everything after %q, but not %q", pattern, prefix, prefix+rest)
		}
	})
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > 126 || r < 32 })
}
