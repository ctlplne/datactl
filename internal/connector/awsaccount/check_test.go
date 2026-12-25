package awsaccount

import (
	"context"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/s3"
	"github.com/ctlplne/datactl/internal/netx"
)

// ownPolicy gives the signed-in user the policies that the test names.
func ownPolicy(f *fakeAWS, documents ...string) {
	var inlined []string
	for i, d := range documents {
		inlined = append(inlined, x("member", text("PolicyName", "p"+string(rune('a'+i))), text("PolicyDocument", enc(d))))
	}
	f.ops["iam:GetAccountAuthorizationDetails"] = func(call) reply {
		return queryOK("GetAccountAuthorizationDetails", x("UserDetailList", x("member", text("UserName", "datactl-scan"),
			text("Arn", "arn:aws:iam::"+acct+":user/datactl-scan"), x("UserPolicyList", inlined...)))+text("IsTruncated", "false"))
	}
}

func manifestPolicy(t *testing.T, without ...string) string {
	t.Helper()
	var actions []string
	for _, n := range needs {
		if n.orgOnly {
			continue
		}
		for _, a := range n.actions {
			if !slices.Contains(without, a) {
				actions = append(actions, `"`+a+`"`)
			}
		}
	}
	return doc(allow("["+strings.Join(actions, ",")+"]", `"*"`))
}

func TestCheckNamesEachMissingAndEachExcessPermission(t *testing.T) {
	f := world(t)
	// One permission is missing from the policy and refused by AWS, one is
	// only missing from the policy because no such store exists, and three are
	// more than needed.
	ownPolicy(f, manifestPolicy(t, "rds:DescribeDBClusters", "bedrock:GetDataSource"),
		doc(allow(`["s3:GetObject","rds:*"]`, `"*"`), allow(`"iam:CreateUser"`, `"*"`)))
	f.deny["*/*/memorydb:DescribeClusters"] = true
	s, _ := openFake(t, f, acct, nil)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Reachable || rep.Identity != "arn:aws:iam::"+acct+":user/datactl-scan" {
		t.Errorf("report: %+v", rep)
	}
	missing := strings.Join(rep.Missing, "\n")
	for _, want := range []string{"bedrock:GetDataSource: not allowed in " + acct, "memorydb:DescribeClusters: not allowed in " + acct} {
		if !strings.Contains(missing, want) {
			t.Errorf("missing does not name %q:\n%s", want, missing)
		}
	}
	// rds:* covers rds:DescribeDBClusters, so it is not missing.
	if strings.Contains(missing, "rds:DescribeDBClusters") || len(rep.Missing) != 2 {
		t.Errorf("missing:\n%s", missing)
	}
	want := []string{"iam:CreateUser on *", "rds:* on * (a wildcard, wider than the manifest)", "s3:GetObject on *"}
	if !slices.Equal(rep.Excess, want) {
		t.Errorf("excess = %q, want %q", rep.Excess, want)
	}
	onlyReads(t, f)
	// Check looks at one item of each list only.
	if n := f.count("dynamodb", "DescribeTable"); n != 1 {
		t.Errorf("DescribeTable was sent %d times", n)
	}
}

func TestCheckWithTheDocumentedPolicyHasNothingToSay(t *testing.T) {
	f := world(t)
	ownPolicy(f, manifestPolicy(t))
	s, _ := openFake(t, f, acct, nil)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Missing) != 0 || len(rep.Excess) != 0 || len(rep.Warnings) != 0 {
		t.Errorf("missing %v excess %v warnings %v", rep.Missing, rep.Excess, rep.Warnings)
	}
}

func TestARejectedCredentialFailsAndNamesNoSecret(t *testing.T) {
	f := world(t)
	s, _ := openFake(t, f, acct, nil)
	f.mu.Lock()
	f.keys = map[string]string{}
	f.mu.Unlock()
	_, err := s.Check(context.Background())
	if !errors.Is(err, connector.ErrDenied) {
		t.Errorf("error = %v", err)
	}
	derr := s.Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil })
	for _, e := range []error{err, derr} {
		if e == nil {
			t.Fatal("no error")
		}
		for _, v := range []string{testSecret, leakMarker, "arn:aws"} {
			if strings.Contains(e.Error(), v) {
				t.Errorf("the error holds %q: %v", v, e)
			}
		}
	}
}

// organisation answers for a management account with two members, one of which
// has no role for datactl, and one suspended account.
func organisation(f *fakeAWS) {
	f.ops["organizations:ListAccounts"] = jsonList("Accounts", "NextToken", "NextToken", []any{
		map[string]any{"Id": acct, "Name": "Management", "State": "ACTIVE"},
		map[string]any{"Id": other, "Name": "Production", "State": "ACTIVE"},
		map[string]any{"Id": "333333333333", "Name": "No role", "State": "ACTIVE"},
		map[string]any{"Id": "444444444444", "Name": "Closed", "State": "SUSPENDED"},
	})
	f.ops["sts:AssumeRole"] = func(c call) reply {
		role := c.form.Get("RoleArn")
		f.mu.Lock()
		f.assumed = append(f.assumed, role+" "+c.form.Get("ExternalId"))
		id := arnAccount(role)
		f.keys["ASIA"+id] = id
		f.mu.Unlock()
		if id == "333333333333" {
			return reply{status: 403, code: "AccessDenied"}
		}
		return queryOK("AssumeRole", x("Credentials", text("AccessKeyId", "ASIA"+id), text("SecretAccessKey", "temporary"), text("SessionToken", "token"),
			text("Expiration", "2031-01-01T00:00:00Z")))
	}
}

func TestAnOrganisationIsReadAccountByAccountWithRoles(t *testing.T) {
	f := world(t)
	organisation(f)
	s, _ := openFake(t, f, acct, map[string]string{"scope": ScopeOrganization, "external_id": "tenant-4711", "member_role_name": "datactl-inventory"})
	l := discover(t, s, connector.Scope{Include: []string{"*/*/dynamodb/**", "*/*/rds/**"}}, "")
	want := []string{"arn:aws:iam::" + other + ":role/datactl-inventory tenant-4711", "arn:aws:iam::333333333333:role/datactl-inventory tenant-4711"}
	f.mu.Lock()
	got := slices.Clone(f.assumed)
	f.mu.Unlock()
	slices.Sort(got)
	if !slices.Equal(slices.Compact(got), want) {
		t.Errorf("assumed %v, want %v", got, want)
	}
	for id, state := range map[string]connector.ObjectState{
		accountNode(acct): connector.StatePresent, accountNode(other): connector.StatePresent,
		accountNode("333333333333"): connector.StateDenied, accountNode("444444444444"): connector.StateDenied,
	} {
		if o := l.objects[id]; o.State != state {
			t.Errorf("%s: %q %q, want %s", id, o.State, o.StateNote, state)
		}
	}
	if note := l.objects[accountNode("333333333333")].StateNote; note != "access denied: sts:AssumeRole (AccessDenied)" {
		t.Errorf("note = %q", note)
	}
	// The member's requests are signed with the member's own credentials.
	accounts := map[string]bool{}
	for _, o := range l.objects {
		if o.Kind == cloudstore.KindService {
			accounts[o.Ref.Account] = true
		}
	}
	if !accounts[acct] || !accounts[other] || accounts["444444444444"] {
		t.Errorf("accounts with lists: %v", accounts)
	}
	onlyReads(t, f)
}

func TestAnOrganisationThatCannotBeListedFailsTheScan(t *testing.T) {
	f := world(t)
	organisation(f)
	f.deny["*/*/organizations:ListAccounts"] = true
	s, _ := openFake(t, f, acct, map[string]string{"scope": ScopeOrganization, "external_id": "x1", "member_role_name": "r"})
	err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		t.Errorf("emitted %s although the accounts are unknown", o.Ref.ID)
		return nil
	}, func(string) error { return nil })
	if !errors.Is(err, connector.ErrDenied) {
		t.Errorf("error = %v", err)
	}
}

func TestSettingsAndAllowedHosts(t *testing.T) {
	base := map[string]string{"credential_mode": "static", "access_key_id": "AKIDEXAMPLE", "regions": "eu-west-1"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for name, settings := range map[string]map[string]string{
		"a region that is a host":    with("regions", "evil.example.com/"),
		"another partition":          with("regions", "cn-north-1"),
		"a short external ID":        with("external_id", "x"),
		"an organisation without ID": with("scope", ScopeOrganization),
		"a role name that is a path": with("member_role_name", "a/b"),
	} {
		s := settings
		if name == "a role name that is a path" {
			s["scope"], s["external_id"] = ScopeOrganization, "tenant-4711"
		}
		if _, err := New().Endpoints(connector.Config{Settings: s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	rules, err := New().Endpoints(connector.Config{Settings: base})
	if err != nil {
		t.Fatal(err)
	}
	policy := netx.NewPolicy(rules...)
	for _, host := range []string{"rds.eu-west-1.amazonaws.com", "iam.amazonaws.com", "s3.eu-west-1.amazonaws.com", "a-bucket.s3.eu-west-1.amazonaws.com",
		acct + ".s3-control.eu-west-1.amazonaws.com", "s3.us-east-1.amazonaws.com", "sts.us-east-1.amazonaws.com", "memory-db.eu-west-1.amazonaws.com"} {
		if _, ok := policy.Check(host, 443); !ok {
			t.Errorf("%s is refused", host)
		}
	}
	for _, host := range []string{"rds.eu-central-1.amazonaws.com", "organizations.us-east-1.amazonaws.com", "amazonaws.com", "example.amazonaws.com",
		"s3.eu-west-1.amazonaws.com.example.com", "169.254.169.254"} {
		if _, ok := policy.Check(host, 443); ok {
			t.Errorf("%s is allowed", host)
		}
	}
	if _, ok := policy.Check("rds.eu-west-1.amazonaws.com", 80); ok {
		t.Error("plain http is allowed")
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	steps := (&conn{}).Leaving(connector.Config{Settings: map[string]string{"scope": ScopeOrganization, "member_role_name": "datactl-inventory",
		"credential_mode": "assume_role", "role_arn": "arn:aws:iam::" + acct + ":role/datactl-inventory", "access_key_id": "AKIDEXAMPLE"}}, "")
	var all []string
	for _, s := range steps {
		all = append(all, s.Title+"\n"+s.Script)
	}
	text := strings.Join(all, "\n")
	for _, want := range []string{"delete-stack-instances", "aws iam delete-role --role-name datactl-inventory", "--access-key-id 'AKIDEXAMPLE'"} {
		if !strings.Contains(text, want) {
			t.Errorf("the steps do not have %q:\n%s", want, text)
		}
	}
	// A name that could break out of the command is not put into it.
	hostile := (&conn{}).Leaving(connector.Config{Settings: map[string]string{"scope": ScopeOrganization, "member_role_name": "x; rm -rf /",
		"credential_mode": "assume_role", "role_arn": "arn:aws:iam::1:role/$(id)", "access_key_id": "a'b"}}, "")
	for _, s := range hostile {
		if strings.Contains(s.Script, "rm -rf") || strings.Contains(s.Script, "$(id)") || strings.Contains(s.Script, "'a'b'") {
			t.Errorf("unsafe script:\n%s", s.Script)
		}
	}
}

// TestThePublishedPolicyIsTheManifest keeps the policy on the operator page
// equal to what the connector asks for.
func TestThePublishedPolicyIsTheManifest(t *testing.T) {
	page, err := os.ReadFile("../../../docs/operators/sources/aws.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(page), "```json\n")
	if !ok {
		t.Fatal("the page has no policy")
	}
	block, _, _ := strings.Cut(rest, "```")
	statements, err := s3.ParseStatements(block)
	if err != nil {
		t.Fatal(err)
	}
	var published, want []string
	for _, st := range statements {
		if st.Effect != "Allow" {
			t.Errorf("statement %s is not an Allow", st.Sid)
		}
		published = append(published, st.Actions...)
	}
	for _, n := range needs {
		if !n.orgOnly {
			want = append(want, n.actions...)
		}
	}
	slices.Sort(published)
	slices.Sort(want)
	if !slices.Equal(published, want) {
		t.Errorf("published %v\nmanifest %v", published, want)
	}
	// No action of the manifest reads content or changes anything.
	read := regexp.MustCompile(`^[a-z0-9-]+:(Describe|List|Get|BatchGet)[A-Za-z0-9]+$`)
	content := []string{"s3:GetObject", "secretsmanager:GetSecretValue", "dynamodb:GetItem", "kinesis:GetRecords", "es:ESHttpGet"}
	for _, n := range needs {
		for _, a := range n.actions {
			if n.orgOnly && a == "sts:AssumeRole" {
				continue
			}
			if !read.MatchString(a) || slices.Contains(content, a) {
				t.Errorf("%s is not a read of metadata", a)
			}
		}
	}
}

// units answers for a root with one unit, which has one unit below it.
func units(f *fakeAWS) {
	tree := map[string][]any{"ou-ab12-cdefgh34": {map[string]any{"Id": acct, "State": "ACTIVE", "Name": "Own"}}, "ou-ab12-nested99": {map[string]any{"Id": other, "State": "ACTIVE", "Name": "Deeper"}}}
	f.ops["organizations:ListAccountsForParent"] = func(c call) reply {
		return jsonList("Accounts", "NextToken", "NextToken", tree[c.field("ParentId")])(c)
	}
	f.ops["organizations:ListOrganizationalUnitsForParent"] = func(c call) reply {
		var below []any
		if c.field("ParentId") == "ou-ab12-cdefgh34" {
			below = []any{map[string]any{"Id": "ou-ab12-nested99"}}
		}
		return jsonList("OrganizationalUnits", "NextToken", "NextToken", below)(c)
	}
	f.ops["organizations:ListParents"] = func(c call) reply {
		parent := map[string]string{acct: "ou-ab12-cdefgh34", other: "ou-ab12-nested99", "ou-ab12-nested99": "ou-ab12-cdefgh34", "ou-ab12-cdefgh34": "r-ab12"}[c.field("ChildId")]
		return js(map[string]any{"Parents": []any{map[string]any{"Id": parent}}})
	}
	f.ops["organizations:ListPoliciesForTarget"] = func(c call) reply {
		list := []any{map[string]any{"Name": "FullAWSAccess", "AwsManaged": true}}
		if c.field("TargetId") == "ou-ab12-nested99" && c.field("Filter") == "SERVICE_CONTROL_POLICY" {
			list = append(list, map[string]any{"Name": "no-data-export", "AwsManaged": false})
		}
		if c.field("Filter") == "RESOURCE_CONTROL_POLICY" && c.field("TargetId") == "r-ab12" {
			return reply{status: 400, code: "PolicyTypeNotEnabledException"}
		}
		return js(map[string]any{"Policies": list})
	}
}

func TestAUnitIsReadWithTheUnitsBelowItAndItsControlPoliciesAreNamed(t *testing.T) {
	f := world(t)
	organisation(f)
	units(f)
	identitiesPage(f)
	s, _ := openFake(t, f, acct, map[string]string{"scope": ScopeUnit, "organizational_unit_id": "ou-ab12-cdefgh34", "external_id": "tenant-4711", "member_role_name": "r"})
	l := discover(t, s, connector.Scope{Include: []string{"*/eu-west-1/dynamodb/**", "*/eu-west-1/rds/**"}}, "")
	if l.objects[accountNode(acct)].Name != "Own" || l.objects[accountNode(other)].Name != "Deeper" || f.count("organizations", "ListAccounts") != 0 {
		t.Errorf("accounts: %+v %+v", l.objects[accountNode(acct)], l.objects[accountNode(other)])
	}
	facts, err := collect(t, s)
	if err != nil {
		t.Fatal(err)
	}
	// bo of each account may use every table; only the account below the unit
	// with the policy has it named.
	named := map[string]bool{}
	for _, x := range facts {
		if g := x.Grant; g != nil && strings.Contains(g.Principal, "user/bo") && g.Effect == "allow" {
			account := strings.TrimPrefix(g.Resource, "aws:account:")
			named[account] = strings.Contains(g.Condition, "no-data-export")
		}
	}
	if named[acct] || !named[other] {
		t.Errorf("named: %v", named)
	}
	onlyReads(t, f)

	// A unit that cannot be listed fails the scan.
	f.deny["*/*/organizations:ListOrganizationalUnitsForParent"] = true
	s, _ = openFake(t, f, acct, map[string]string{"scope": ScopeUnit, "organizational_unit_id": "ou-ab12-cdefgh34", "external_id": "tenant-4711", "member_role_name": "r"})
	err = s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { t.Errorf("emitted %s", o.Ref.ID); return nil }, func(string) error { return nil })
	if !errors.Is(err, connector.ErrDenied) {
		t.Errorf("error = %v", err)
	}
	for _, bad := range []string{"", "ou-x", "ou-ab12-cdefgh34/..", "123456789012"} {
		if _, err := New().Endpoints(connector.Config{Settings: map[string]string{"scope": ScopeUnit, "organizational_unit_id": bad, "external_id": "tenant-4711",
			"member_role_name": "r", "credential_mode": "static", "access_key_id": "k"}}); err == nil {
			t.Errorf("unit %q accepted", bad)
		}
	}
}
