package awsaccount

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
)

func enc(doc string) string { return url.PathEscape(doc) }

func doc(statements ...string) string {
	return `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
}

func allow(action, resource string) string {
	return `{"Effect":"Allow","Action":` + action + `,"Resource":` + resource + `}`
}

func deny(action, resource string) string {
	return `{"Effect":"Deny","Action":` + action + `,"Resource":` + resource + `}`
}

func inline(list, name, document string) string {
	return x(list, x("member", text("PolicyName", name), text("PolicyDocument", enc(document))))
}

func userARN(n string) string { return "arn:aws:iam::" + acct + ":user/" + n }
func roleARN(n string) string { return "arn:aws:iam::" + acct + ":role/" + n }

// identitiesPage answers GetAccountAuthorizationDetails in two pages.
func identitiesPage(f *fakeAWS) {
	users := []string{
		x("member", text("UserName", "ana"), text("Arn", userARN("ana")), x("GroupList", x("member", "analysts"))),
		x("member", text("UserName", "bo"), text("Arn", userARN("bo")),
			inline("UserPolicyList", "p", doc(allow(`"dynamodb:*"`, `"*"`), deny(`"dynamodb:DeleteTable"`, `"*"`),
				deny(`["dynamodb:GetItem","dynamodb:BatchGetItem","dynamodb:Query","dynamodb:Scan","dynamodb:PartiQLSelect","dynamodb:GetRecords","dynamodb:ExportTableToPointInTime","dynamodb:ConditionCheckItem"]`, `"`+arn("dynamodb", "table/customers")+`"`)))),
		x("member", text("UserName", "cy"), text("Arn", userARN("cy")), x("PermissionsBoundary", text("PermissionsBoundaryArn", "arn:aws:iam::"+acct+":policy/limit")),
			inline("UserPolicyList", "p", doc(allow(`"s3:GetObject"`, `"arn:aws:s3:::private-data/reports/*"`),
				`{"Effect":"Allow","Action":"sqs:ReceiveMessage","Resource":"`+arn("sqs", "jobs")+`","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}`))),
	}
	groups := []string{x("member", text("GroupName", "analysts"), text("Arn", "arn:aws:iam::"+acct+":group/analysts"),
		x("AttachedManagedPolicies", x("member", text("PolicyArn", "arn:aws:iam::"+acct+":policy/read-secrets"))))}
	trust := doc(`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com","AWS":"arn:aws:iam::` + other + `:root"},"Action":"sts:AssumeRole"}`)
	roles := []string{x("member", text("RoleName", "etl"), text("Arn", roleARN("etl")), text("AssumeRolePolicyDocument", enc(trust)),
		inline("RolePolicyList", "p", doc(allow(`["rds-db:connect","ec2:CreateVolume"]`, `"*"`))))}
	policies := []string{x("member", text("Arn", "arn:aws:iam::"+acct+":policy/read-secrets"), x("PolicyVersionList",
		x("member", text("IsDefaultVersion", "true"), text("Document", enc(doc(allow(`"secretsmanager:GetSecretValue"`, `"arn:aws:secretsmanager:*:*:secret:db-*"`))))),
		x("member", text("IsDefaultVersion", "false"), text("Document", enc(doc(allow(`"*"`, `"*"`)))))))}
	f.ops["iam:GetAccountAuthorizationDetails"] = func(c call) reply {
		if c.form.Get("Marker") == "" {
			return queryOK("GetAccountAuthorizationDetails", x("UserDetailList", users...)+x("GroupDetailList", groups...)+text("IsTruncated", "true")+text("Marker", "m1"))
		}
		return queryOK("GetAccountAuthorizationDetails", x("RoleDetailList", roles...)+x("Policies", policies...)+text("IsTruncated", "false"))
	}
}

func collect(t *testing.T, s *session) ([]connector.AccessFact, error) {
	t.Helper()
	var facts []connector.AccessFact
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error {
		facts = append(facts, f)
		return nil
	})
	return facts, err
}

func TestAccessThroughIdentityAndResourcePolicies(t *testing.T) {
	f := world(t)
	identitiesPage(f)
	s, _ := openFake(t, f, acct, nil)
	l := discover(t, s, connector.Scope{}, "")
	facts, err := collect(t, s)
	if err != nil {
		t.Fatal(err)
	}
	g := build(t, l, facts)
	secret := arn("secretsmanager", "secret:db-password-AbCdEf")
	cases := []struct {
		who, object, action string
		want                access.State
		open                string
	}{
		// A policy that a group has attached, its default version only.
		{"aws:arn:" + userARN("ana"), secret, "read", access.Allowed, ""},
		{"aws:arn:" + userARN("ana"), secret, "admin", access.None, ""},
		{"aws:arn:" + userARN("ana"), arn("dynamodb", "table/customers"), "read", access.None, ""},
		// Every read action of one table is denied, DeleteTable everywhere.
		{"aws:arn:" + userARN("bo"), arn("dynamodb", "table/sessions"), "read", access.Allowed, ""},
		{"aws:arn:" + userARN("bo"), arn("dynamodb", "table/customers"), "read", access.Blocked, ""},
		{"aws:arn:" + userARN("bo"), arn("dynamodb", "table/customers"), "write", access.Allowed, ""},
		// Only one of the delete actions is denied, so the answer stays open.
		{"aws:arn:" + userARN("bo"), arn("dynamodb", "table/sessions"), "delete", access.Possible, "denies only some"},
		{"aws:arn:" + userARN("bo"), secret, "read", access.None, ""},
		// A part of a bucket, a boundary and a condition leave it open.
		{"aws:arn:" + userARN("cy"), "arn:aws:s3:::private-data", "read", access.Possible, "only for the objects"},
		{"aws:arn:" + userARN("cy"), "arn:aws:s3:::private-data", "read", access.Possible, "permission boundary"},
		{"aws:arn:" + userARN("cy"), "arn:aws:s3:::public-site", "read", access.Allowed, ""}, // what anyone may, this user may too
		{"aws:arn:" + userARN("cy"), arn("sqs", "jobs"), "read", access.Possible, "SourceIp"},
		// Actions whose resource is not the store.
		{"aws:arn:" + roleARN("etl"), arn("rds", "db:shop-db"), "write", access.Allowed, ""},
		{"aws:arn:" + roleARN("etl"), arn("ec2", "snapshot/snap-1"), "read", access.Allowed, ""},
		// Another account may take the role, and so reaches what the role does.
		{"aws:account:" + other, arn("rds", "db:shop-db"), "read", access.Possible, "switch to etl"},
		{"aws:service:lambda.amazonaws.com", arn("rds", "db:shop-db"), "read", access.Possible, "switch to etl"},
		// Resource policies.
		{"aws:anonymous", "arn:aws:s3:::public-site", "read", access.Allowed, ""},
		{"aws:anonymous", arn("sns", "alerts"), "write", access.Allowed, ""},
		{"aws:account:" + other, arn("dynamodb", "table/customers"), "read", access.Possible, "identity policy in account " + other},
		// Snapshots that others were given, and the default file system policy.
		{"aws:account:" + other, arn("redshift", "snapshot:warehouse/warehouse-copy"), "read", access.Allowed, ""},
		{"aws:anonymous", arn("ec2", "snapshot/snap-1"), "read", access.Possible, "needs an AWS account"},
		{"aws:anonymous", arn("elasticfilesystem", "file-system/fs-1"), "write", access.Possible, "mount target"},
	}
	for _, c := range cases {
		got := g.ask(c.who, c.object, c.action)
		if got.State != c.want {
			t.Errorf("%s %s %s: %s, want %s (%+v)", c.who, c.action, c.object, got.State, c.want, openNotes(got))
		}
		if c.open != "" && !strings.Contains(openNotes(got), c.open) {
			t.Errorf("%s %s %s: open %q does not name %q", c.who, c.action, c.object, openNotes(got), c.open)
		}
		if !strings.Contains(got.Missing, "Service and resource control policies") {
			t.Errorf("the answer does not say what was not evaluated: %q", got.Missing)
		}
	}
	// The account of a role's trust policy is shown as somebody outside.
	p := g.principals["aws:account:"+other]
	if p == nil || !p.Outside() || !p.Opaque() {
		t.Errorf("the other account is %+v", p)
	}
	onlyReads(t, f)
}

func openNotes(a access.Access) string {
	var out []string
	for _, p := range a.Paths {
		out = append(out, p.Open...)
	}
	return strings.Join(out, "; ")
}

func TestUnreadIdentitiesAndPoliciesMakeTheCollectionIncomplete(t *testing.T) {
	for name, set := range map[string]func(*fakeAWS){
		"identities denied":      func(f *fakeAWS) { f.deny["*/*/iam:GetAccountAuthorizationDetails"] = true },
		"resource policy denied": func(f *fakeAWS) { f.deny["*/*/secretsmanager:GetResourcePolicy"] = true },
		"bucket policy denied":   func(f *fakeAWS) { f.deny["*/*/s3:policy"] = true },
		"policy that cannot be parsed": func(f *fakeAWS) {
			f.ops["iam:GetAccountAuthorizationDetails"] = func(call) reply {
				return queryOK("GetAccountAuthorizationDetails", x("UserDetailList", x("member", text("UserName", "u"), text("Arn", userARN("u")),
					inline("UserPolicyList", "p", "{broken")))+text("IsTruncated", "false"))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := world(t)
			identitiesPage(f)
			set(f)
			s, _ := openFake(t, f, acct, nil)
			_, err := collect(t, s)
			if !errors.Is(err, connector.ErrIncomplete) {
				t.Errorf("error = %v, want incomplete", err)
			}
			if err != nil && (strings.Contains(err.Error(), leakMarker) || strings.Contains(err.Error(), testSecret)) {
				t.Errorf("the error leaks: %v", err)
			}
		})
	}
}
