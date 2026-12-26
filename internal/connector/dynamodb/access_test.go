package dynamodb

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func policy(statements ...m) string {
	b, err := json.Marshal(m{"Version": "2012-10-17", "Statement": statements})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func allow(actions, resources any) m {
	return m{"Effect": "Allow", "Action": actions, "Resource": resources}
}

type facts struct {
	principals map[string]*connector.Principal
	member     map[string][]string
	grants     []connector.Grant
	gaps       map[string]string
}

func readFacts(t testing.TB, s *session) facts {
	t.Helper()
	out := facts{principals: map[string]*connector.Principal{}, member: map[string][]string{}, gaps: map[string]string{}}
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(x connector.AccessFact) error {
		switch {
		case x.Principal != nil:
			out.principals[x.Principal.Ref.ID] = x.Principal
		case x.Membership != nil:
			out.member[x.Membership.Member] = append(out.member[x.Membership.Member], x.Membership.Group)
		case x.Grant != nil:
			out.grants = append(out.grants, *x.Grant)
		case x.Gap != nil:
			out.gaps[x.Gap.Object] = x.Gap.Reason
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// can applies the rules of the product to the facts: an explicit denial without
// a condition wins; full means that nothing is left open.
func (f facts) can(who, table, action string) (yes, full bool) {
	held := map[string]bool{who: true}
	for _, g := range f.member[who] {
		held[g] = true
	}
	denied, maybeDenied, open := false, false, true
	for _, g := range f.grants {
		onIt := g.Resource == table || g.Resource == "aws:account:"+acct && slices.Contains(strings.Fields(g.Attributes["store_types"]), "dynamodb_table")
		if !held[g.Principal] || !onIt || !slices.Contains(g.Actions, action) {
			continue
		}
		switch g.Effect {
		case "deny":
			maybeDenied = true
			denied = denied || g.Condition == ""
		default:
			yes = true
			open = open && g.Condition != ""
		}
	}
	yes = yes && !denied
	return yes, yes && !open && !maybeDenied
}

// The oracle is written from the IAM documentation and shares nothing with the
// connector.
func like(pattern, s string) bool {
	switch {
	case pattern == "":
		return s == ""
	case pattern[0] == '*':
		return like(pattern[1:], s) || s != "" && like(pattern, s[1:])
	case s == "":
		return false
	}
	return (pattern[0] == '?' || pattern[0] == s[0]) && like(pattern[1:], s[1:])
}

type statement struct {
	effect           string
	actions, targets []string
}

var classes = map[string][]string{
	"read":   {"dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"},
	"write":  {"dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:BatchWriteItem"},
	"delete": {"dynamodb:DeleteItem", "dynamodb:DeleteTable"},
}

// allowed is the decision of IAM for one action on one table.
func allowed(list []statement, action, arn string) bool {
	yes := false
	for _, st := range list {
		if slices.ContainsFunc(st.actions, func(p string) bool { return like(p, action) }) && slices.ContainsFunc(st.targets, func(p string) bool { return like(p, arn) }) {
			if st.effect == "Deny" {
				return false
			}
			yes = true
		}
	}
	return yes
}

func TestAccessNeverUnderReportsAndNeverClaimsWhatIsNotAllowed(t *testing.T) {
	arn := tableARN("customers")
	actions := []string{"dynamodb:*", "dynamodb:Get*", "dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Delete*", "dynamodb:DescribeTable", "s3:*", "*"}
	resources := []string{"*", arn, "arn:aws:dynamodb:" + region + ":" + acct + ":table/*", "arn:aws:dynamodb:*:*:table/cust*", tableARN("orders"), "arn:aws:s3:::x"}
	for seed := range uint64(50) {
		r := rand.New(rand.NewPCG(seed, 5))
		pick := func(from []string) []string {
			return []string{from[r.IntN(len(from))], from[r.IntN(len(from))]}
		}
		random := func() statement {
			effect := "Allow"
			if r.IntN(4) == 0 {
				effect = "Deny"
			}
			return statement{effect, pick(actions), pick(resources)}
		}
		f := shop(t)
		identity := []statement{random(), random(), random()}
		group := []statement{random()}
		on := []statement{random()}
		asDoc := func(list []statement, principal string) string {
			var out []m
			for i, st := range list {
				x := m{"Sid": "s" + string(rune('a'+i)), "Effect": st.effect, "Action": st.actions, "Resource": st.targets}
				if principal != "" {
					x["Principal"] = m{"AWS": principal}
				}
				out = append(out, x)
			}
			return policy(out...)
		}
		user := "arn:aws:iam::" + acct + ":user/ann"
		f.users = []principal{{name: "ann", policies: []string{asDoc(identity, "")}, groups: []string{"team"}}}
		f.groups = []principal{{name: "team", policies: []string{asDoc(group, "")}}}
		// A resource policy is on its table whatever its Resource says.
		onTable := []statement{{on[0].effect, on[0].actions, []string{"*"}}}
		f.tables["customers"].policy = asDoc(onTable, user)
		got := readFacts(t, open(t, f, nil))
		if len(got.gaps) != 0 {
			t.Fatalf("seed %d: %v", seed, got.gaps)
		}
		all := slices.Concat(identity, group, onTable)
		for class, list := range classes {
			want := slices.ContainsFunc(list, func(a string) bool { return allowed(all, a, arn) })
			yes, full := got.can("aws:arn:"+user, arn, class)
			if want && !yes {
				t.Fatalf("seed %d: ann may %s and datactl says not: %+v", seed, class, all)
			}
			if full && !want {
				t.Fatalf("seed %d: datactl says without a doubt that ann may %s: %+v\n%+v", seed, class, all, got.grants)
			}
		}
	}
}

func TestConditionsStayOpenAndOnlyNamedStatementsCanBeTakenOut(t *testing.T) {
	f := shop(t)
	leading := m{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": tableARN("customers"),
		"Condition": m{"ForAllValues:StringEquals": m{"dynamodb:LeadingKeys": []string{"${aws:username}"}}}}
	f.users = []principal{{name: "ann", policies: []string{policy(leading)}}}
	f.tables["customers"].policy = policy(
		m{"Sid": "partner", "Effect": "Allow", "Principal": m{"AWS": "999999999999"}, "Action": "dynamodb:Scan", "Resource": "*"},
		m{"Effect": "Allow", "Principal": "*", "Action": "dynamodb:DescribeTable", "Resource": "*"})
	f.tables["customers"].streamPol = policy(m{"Sid": "consumer", "Effect": "Allow", "Principal": m{"AWS": "888888888888"}, "Action": "dynamodb:GetRecords", "Resource": "*"})
	got := readFacts(t, open(t, f, nil))
	var refs []string
	for _, g := range got.grants {
		if g.Principal == "aws:arn:arn:aws:iam::"+acct+":user/ann" && !strings.Contains(g.Condition, "LeadingKeys") {
			t.Errorf("the condition on the keys is lost: %+v", g)
		}
		if g.ChangeRef != "" {
			refs = append(refs, g.ChangeRef)
		}
	}
	slices.Sort(refs)
	if want := []string{refPrefix + tableARN("customers") + "#partner"}; !slices.Equal(slices.Compact(refs), want) {
		t.Errorf("%q", refs)
	}
	outside := false
	for _, p := range got.principals {
		outside = outside || p.Attributes["account"] == "888888888888"
	}
	if !outside {
		t.Error("who the stream's policy names is missing")
	}
}

func TestAStatementIsRemovedOnlyAtTheReviewedRevisionAndCanBePutBack(t *testing.T) {
	ctx := context.Background()
	f := shop(t)
	tbl := f.tables["customers"]
	partner := m{"Sid": "partner", "Effect": "Allow", "Principal": m{"AWS": "999999999999"}, "Action": "dynamodb:Scan", "Resource": "*"}
	other := m{"Sid": "other", "Effect": "Allow", "Principal": m{"AWS": "888888888888"}, "Action": "dynamodb:GetItem", "Resource": "*"}
	tbl.policy, tbl.revision = policy(partner, other), 4
	c, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if who, err := c.Identity(ctx); err != nil || !strings.HasSuffix(who, "datactl-change") {
		t.Fatalf("%q %v", who, err)
	}
	ref := refPrefix + tableARN("customers") + "#partner"
	was, err := c.Inspect(ctx, ref)
	if err != nil || was.Applied || was.Version != "4" {
		t.Fatalf("%+v %v", was, err)
	}
	tbl.revision = 5
	if err := c.Apply(ctx, ref, was); !errors.Is(err, connector.ErrConflict) {
		t.Fatalf("after another edit: %v", err)
	}
	if was, err = c.Inspect(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tbl.policy, "partner") || !strings.Contains(tbl.policy, "other") {
		t.Fatalf("%s", tbl.policy)
	}
	if err := c.Revert(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tbl.policy, "partner") || !strings.Contains(tbl.policy, "999999999999") {
		t.Fatalf("%s", tbl.policy)
	}
	if err := c.Revert(ctx, ref, was); !errors.Is(err, connector.ErrConflict) {
		t.Errorf("a second way back: %v", err)
	}
	// The only statement takes the policy with it, and comes back.
	tbl.policy = policy(partner)
	if was, err = c.Inspect(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, was); err != nil || tbl.policy != "" {
		t.Fatalf("%v %q", err, tbl.policy)
	}
	if err := c.Revert(ctx, ref, was); err != nil || !strings.Contains(tbl.policy, "partner") {
		t.Fatalf("%v %q", err, tbl.policy)
	}
	for _, bad := range []string{refPrefix + tableARN("customers") + "#", "resourcepolicy:arn:aws:dynamodb:" + region + ":999999999999:table/x#s", "nonsense"} {
		if _, err := c.Inspect(ctx, bad); !errors.Is(err, connector.ErrImpossible) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	same := f.config(map[string]string{"change_access_key_id": scanKey})
	same.Secrets = func(context.Context, string) (string, error) { return scanSecret, nil }
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, same); err == nil {
		t.Error("the key that scans was taken for changes")
	}
}

func TestCheckNamesWhatIsMissingAndWhatIsTooMuch(t *testing.T) {
	f := shop(t)
	f.users = []principal{{name: "datactl", policies: []string{policy(allow([]string{"dynamodb:Scan", "dynamodb:PutItem"}, "*"))}}}
	f.deny["GetResourcePolicy"] = true
	rep, err := open(t, f, nil).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rep.Excess, []string{"write on every table"}) || len(rep.Missing) != 1 || !strings.Contains(rep.Missing[0], "permissions") ||
		!strings.Contains(rep.ReadProof, "listed 3 tables and read one item") {
		t.Errorf("%+v", rep)
	}
}
