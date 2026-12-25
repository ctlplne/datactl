package s3

import (
	"context"
	"errors"
	"fmt"
	"github.com/ctlplne/datactl/internal/netx"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const stsIdentity = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/Auditor/session1</Arn><UserId>AROAEXAMPLE:session1</UserId><Account>123456789012</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>r1</RequestId></ResponseMetadata></GetCallerIdentityResponse>`

func xmlOK(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/xml")
	_, _ = fmt.Fprint(w, body)
}

func TestCheckOnAWSReportsIdentityPermissionsAndExcess(t *testing.T) {
	var simulated string
	s, _ := awsSession(t, map[string]keySource{
		"readable": sliceSource{{Key: "a", Size: 1, ETag: strings.Repeat("1", 32), Body: []byte("x")}},
		"nolist":   simpleKeys(1), "noget": sliceSource{{Key: "k", Size: 1, ETag: strings.Repeat("2", 32), Body: []byte("y")}},
		"empty": sliceSource{},
	}, nil, func(f *fakeStore) {
		f.sts = func(w http.ResponseWriter, r *http.Request) { xmlOK(w, stsIdentity) }
		f.iam = func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			simulated = r.Form.Get("PolicySourceArn")
			xmlOK(w, `<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><SimulatePrincipalPolicyResult><EvaluationResults>
<member><EvalActionName>s3:PutObject</EvalActionName><EvalResourceName>arn:aws:s3:::readable/*</EvalResourceName><EvalDecision>allowed</EvalDecision></member>
<member><EvalActionName>s3:DeleteObject</EvalActionName><EvalResourceName>arn:aws:s3:::readable/*</EvalResourceName><EvalDecision>implicitDeny</EvalDecision></member>
</EvaluationResults><IsTruncated>false</IsTruncated></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>`)
		}
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			switch {
			case strings.HasPrefix(r.URL.Path, "/nolist") && r.URL.Query().Get("list-type") == "2":
				xmlError(w, 403, "AccessDenied", "Access Denied")
				return true
			case r.URL.Path == "/noget/k":
				xmlError(w, 403, "AccessDenied", "Access Denied")
				return true
			}
			return false
		}
	})
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Identity != "arn:aws:sts::123456789012:assumed-role/Auditor/session1" || !rep.Reachable {
		t.Fatalf("report %+v", rep)
	}
	joined := strings.Join(rep.Missing, "\n")
	if !strings.Contains(joined, "bucket nolist: s3:ListBucket denied") || !strings.Contains(joined, "bucket noget: s3:GetObject denied") ||
		strings.Contains(joined, "readable") || strings.Contains(joined, "empty") {
		t.Fatalf("missing = %q", joined)
	}
	if rep.Properties["bucket.empty"] != "list ok; get not verified (bucket is empty)" || rep.Properties["bucket.readable"] != "list ok; get ok" {
		t.Fatalf("props %v", rep.Properties)
	}
	if len(rep.Excess) != 1 || rep.Excess[0] != "s3:PutObject on arn:aws:s3:::readable/*" {
		t.Fatalf("excess %v", rep.Excess)
	}
	if simulated != "arn:aws:iam::123456789012:role/Auditor" {
		t.Fatalf("simulated %q", simulated)
	}
	if !strings.HasPrefix(rep.Properties["transport_security"], "https, TLS 1.") {
		t.Fatalf("transport %q", rep.Properties["transport_security"])
	}
	if !strings.Contains(rep.ReadProof, "ListBuckets") {
		t.Fatalf("read proof %q", rep.ReadProof)
	}
}

func TestCheckExcessUnknownWithoutSimulationPermission(t *testing.T) {
	s, _ := awsSession(t, map[string]keySource{"a": simpleKeys(0)}, nil, func(f *fakeStore) {
		f.sts = func(w http.ResponseWriter, r *http.Request) { xmlOK(w, stsIdentity) }
		f.iam = func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			xmlOK(w, `<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error><RequestId>r</RequestId></ErrorResponse>`)
		}
	})
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Excess) != 0 || !strings.HasPrefix(rep.Properties["excess_permissions"], "unknown:") {
		t.Fatalf("excess %v props %v", rep.Excess, rep.Properties)
	}
}

func TestCheckPlaintextTransportIsFlagged(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rep.Properties["transport_security"], "none: plain http") || !strings.HasPrefix(rep.Properties["excess_permissions"], "unknown") {
		t.Fatalf("props %v", rep.Properties)
	}
	if rep.Identity != "access key AKXXXXXX" {
		t.Fatalf("identity %q", rep.Identity)
	}
}

func TestCheckListBucketsDeniedNeedsBucketList(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/" {
			xmlError(w, 403, "AccessDenied", "Access Denied")
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	rep, err := s.Check(context.Background())
	if err != nil || len(rep.Missing) != 1 || !strings.Contains(rep.Missing[0], "ListAllMyBuckets") {
		t.Fatalf("rep %+v err %v", rep, err)
	}
}

const bucketPolicy = `{"Version":"2012-10-17","Statement":[
{"Sid":"Pub","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::a/public/*"},
{"Sid":"Partners","Effect":"Allow","Principal":{"AWS":["arn:aws:iam::222222222222:role/Reader","333333333333","arn:aws:iam::444444444444:root"]},"Action":["s3:Get*","s3:ListBucket"],"Resource":["arn:aws:s3:::a","arn:aws:s3:::a/*"],"Condition":{"IpAddress":{"aws:SourceIp":["203.0.113.0/24"]}}},
{"Sid":"TLS","Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::a","arn:aws:s3:::a/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}},
{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::a/*"},
{"Sid":"NotMe","Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::123456789012:user/admin"},"Action":"s3:DeleteObject","Resource":"arn:aws:s3:::a/*"},
{"Sid":"Other","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::someotherbucket/*"},
{"Sid":"Svc","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::a/AWSLogs/*"}
]}`

func TestReadAccessOnAWS(t *testing.T) {
	s, _ := awsSession(t, map[string]keySource{"a": simpleKeys(1)}, nil, func(f *fakeStore) {
		f.sts = func(w http.ResponseWriter, r *http.Request) { xmlOK(w, stsIdentity) }
		f.control = func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/configuration/publicAccessBlock"):
				xmlOK(w, `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>`)
			case strings.HasSuffix(r.URL.Path, "/accesspoint"):
				xmlOK(w, `<ListAccessPointsResult><AccessPointList><AccessPoint><Name>ap1</Name><NetworkOrigin>Internet</NetworkOrigin><Bucket>a</Bucket><AccessPointArn>arn:aws:s3:us-east-1:123456789012:accesspoint/ap1</AccessPointArn></AccessPoint></AccessPointList></ListAccessPointsResult>`)
			case strings.HasSuffix(r.URL.Path, "/accesspoint/ap1/policy"):
				xmlOK(w, `<GetAccessPointPolicyResult><Policy>{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::555555555555:user/ext"},"Action":"s3:GetObject","Resource":"arn:aws:s3:us-east-1:123456789012:accesspoint/ap1/object/reports/*"}]}</Policy></GetAccessPointPolicyResult>`)
			default:
				xmlError(w, 404, "NoSuchPublicAccessBlockConfiguration", "none")
			}
		}
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			q := r.URL.Query()
			switch {
			case q.Has("policy"):
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, bucketPolicy)
			case q.Has("acl"):
				xmlOK(w, `<AccessControlPolicy><Owner><ID>owner1</ID></Owner><AccessControlList>
<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant>
<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AuthenticatedUsers</URI></Grantee><Permission>WRITE</Permission></Grant>
</AccessControlList></AccessControlPolicy>`)
			case q.Has("publicAccessBlock"):
				xmlOK(w, `<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>`)
			case q.Has("policyStatus"):
				xmlOK(w, `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`)
			default:
				return false
			}
			return true
		}
	})
	var principals = map[string]connector.Principal{}
	var grants []connector.Grant
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error {
		if f.Principal != nil {
			principals[f.Principal.Ref.ID] = *f.Principal
		}
		if f.Grant != nil {
			grants = append(grants, *f.Grant)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	find := func(principal, native string) *connector.Grant {
		for i := range grants {
			if grants[i].Principal == principal && strings.Contains(grants[i].Native, native) {
				return &grants[i]
			}
		}
		return nil
	}
	pub := find("s3:anonymous", "s3:GetObject on arn:aws:s3:::a/public/*")
	if pub == nil || pub.Effect != "allow" || strings.Join(pub.Actions, ",") != "read" || pub.Resource != "s3://a" ||
		pub.Attributes["key_pattern"] != "public/*" || pub.Attributes["policy_status_public"] != "true" ||
		pub.Attributes["bucket_public_access_block"] != "block_public_acls=false,ignore_public_acls=false,block_public_policy=false,restrict_public_buckets=false" ||
		pub.Attributes["account_public_access_block"] != "block_public_acls=true,ignore_public_acls=true,block_public_policy=false,restrict_public_buckets=false" {
		t.Fatalf("public grant %+v", pub)
	}
	partner := find("s3:arn:arn:aws:iam::222222222222:role/Reader", "s3:Get*,s3:ListBucket on arn:aws:s3:::a/*")
	if partner == nil || strings.Join(partner.Actions, ",") != "list,read" || !strings.Contains(partner.Condition, "203.0.113.0/24") ||
		partner.Attributes["cond.IpAddress.aws:SourceIp"] != "203.0.113.0/24" || partner.Attributes["sid"] != "Partners" {
		t.Fatalf("partner grant %+v", partner)
	}
	if g := find("s3:account:333333333333", "on arn:aws:s3:::a"); g == nil || strings.Join(g.Actions, ",") != "list" {
		t.Fatalf("account bucket-level grant %+v", g)
	}
	if p := principals["s3:account:444444444444"]; p.Kind != "group" || p.Attributes["same_account"] != "false" || p.Attributes["outside"] != "true" || p.Attributes["members"] != connector.MembersUnknown {
		t.Fatalf("root principal %+v", p)
	}
	if p := principals["s3:arn:arn:aws:iam::222222222222:role/Reader"]; p.Kind != "role" || p.Attributes["outside"] != "true" || p.Attributes["members"] != connector.MembersUnknown {
		t.Fatalf("a role of another account %+v", p)
	}
	deny := find("s3:anonymous", "s3:* on arn:aws:s3:::a/*")
	if deny == nil || deny.Effect != "deny" || strings.Join(deny.Actions, ",") != "admin,delete,list,read,write" || deny.Attributes["cond.Bool.aws:SecureTransport"] != "false" {
		t.Fatalf("deny grant %+v", deny)
	}
	if g := find("s3:federated:cognito-identity.amazonaws.com", "s3:GetObject"); g == nil || principals[g.Principal].Kind != "external" {
		t.Fatalf("federated %+v", g)
	}
	notp := find("s3:not-principal:s3:arn:arn:aws:iam::123456789012:user/admin", "s3:DeleteObject")
	if notp == nil || notp.Effect != "deny" || principals[notp.Principal].Attributes["principal_type"] != "not_principal" || principals[notp.Principal].Kind != "anonymous" || !strings.Contains(notp.Attributes["notes"], "without the account") {
		t.Fatalf("not-principal %+v", notp)
	}
	if find("s3:anonymous", "someotherbucket") != nil {
		t.Fatal("statement for another bucket produced a grant")
	}
	if g := find("s3:service:cloudtrail.amazonaws.com", "s3:PutObject"); g == nil || strings.Join(g.Actions, ",") != "write" {
		t.Fatalf("service %+v", g)
	}
	acl := find("s3:anonymous", "ACL READ")
	if acl == nil || strings.Join(acl.Actions, ",") != "list" || principals["s3:anonymous"].Kind != "anonymous" {
		t.Fatalf("acl %+v", acl)
	}
	if g := find("s3:authenticated-users", "ACL WRITE"); g == nil || principals["s3:authenticated-users"].Kind != "everyone" {
		t.Fatalf("authenticated users %+v", g)
	}
	ap := find("s3:arn:arn:aws:iam::555555555555:user/ext", "accesspoint/ap1/object/reports/*")
	if ap == nil || ap.Attributes["access_point"] != "ap1" || ap.Attributes["key_pattern"] != "reports/*" {
		t.Fatalf("access point %+v", ap)
	}
	for _, g := range grants {
		if g.Resource == "" || g.Principal == "" || len(g.Actions) == 0 || g.Native == "" {
			t.Fatalf("incomplete grant %+v", g)
		}
		if _, ok := principals[g.Principal]; !ok {
			t.Fatalf("grant principal %s was not emitted", g.Principal)
		}
	}
}

func TestReadAccessUnreadablePolicyIsAnError(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Has("policy") {
			xmlError(w, 403, "AccessDenied", "Access Denied")
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "bucket a policy") {
		t.Fatalf("err = %v", err)
	}
}

func TestMalformedPolicyIsAnError(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Has("policy") {
			_, _ = fmt.Fprint(w, `{"Statement":[{"Effect":"Maybe","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::a/*"},{"Effect":"Allow","Principal":{"Weird":"x"},"Action":"s3:GetObject","Resource":"*"}]}`)
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	n := 0
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error {
		if f.Grant != nil {
			n++
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "effect") || !strings.Contains(err.Error(), "Weird") || n != 1 {
		t.Fatalf("err = %v grants=%d", err, n)
	}
}

func TestExpandActions(t *testing.T) {
	cases := []struct {
		in     []string
		negate bool
		lvl    level
		want   string
	}{
		{[]string{"s3:*"}, false, levelObject, "admin,delete,list,read,write"},
		{[]string{"s3:GetObject"}, false, levelObject, "read"},
		{[]string{"s3:GetObject"}, false, levelBucket, ""},
		{[]string{"s3:ListBucket"}, false, levelBucket, "list"},
		{[]string{"s3:Put*"}, false, levelObject, "admin,write"},
		{[]string{"s3:DeleteObject*"}, false, levelObject, "delete,write"},
		{[]string{"iam:*"}, false, levelObject, ""},
		{[]string{"s3:GetObject"}, true, levelObject, "admin,delete,list,read,write"},
		{[]string{"s3:Get*", "s3:List*"}, true, levelObject, "admin,delete,write"},
		{[]string{"s3:getobject"}, false, levelObject, "read"},
		{[]string{"s3:FutureThing"}, false, levelObject, "admin"},
	}
	for _, c := range cases {
		got, _ := expandActions(c.in, c.negate, c.lvl)
		if strings.Join(got, ",") != c.want {
			t.Errorf("%v negate=%v lvl=%d: got %v want %q", c.in, c.negate, c.lvl, got, c.want)
		}
	}
}

func TestCredentialModesAndNoAmbientConfiguration(t *testing.T) {
	// Ambient credentials, profiles and endpoint overrides must be ignored.
	t.Setenv("AWS_ACCESS_KEY_ID", "AMBIENTKEY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
	t.Setenv("AWS_PROFILE", "ambient")
	t.Setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:1")
	t.Setenv("AWS_ENDPOINT_URL_S3", "http://127.0.0.1:1")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent")

	var seenAuth atomic.Value
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		seenAuth.Store(r.Header.Get("Authorization") + " token=" + r.Header.Get("X-Amz-Security-Token"))
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	if _, err := s.buckets(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a, _ := seenAuth.Load().(string); !strings.Contains(a, "Credential=AKXXXXXX/") || strings.Contains(a, "AMBIENT") {
		t.Fatalf("authorization %q", a)
	}

	// Assume role with an external ID.
	tokenFile := t.TempDir() + "/token"
	if err := os.WriteFile(tokenFile, []byte("jwt-placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stsForms []map[string]string
	var stsAuth []string
	creds := func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form := map[string]string{}
		for k := range r.Form {
			form[k] = r.Form.Get(k)
		}
		stsForms = append(stsForms, form)
		stsAuth = append(stsAuth, r.Header.Get("Authorization"))
		exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		resp := "AssumeRole"
		if form["Action"] == "AssumeRoleWithWebIdentity" {
			resp = "AssumeRoleWithWebIdentity"
		}
		xmlOK(w, fmt.Sprintf(`<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>ASIATEMPKEY</AccessKeyId><SecretAccessKey>temp-secret</SecretAccessKey><SessionToken>temp-token</SessionToken><Expiration>%[2]s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`, resp, exp))
	}
	sts := newFakeStore(t, nil)
	sts.hook = func(w http.ResponseWriter, r *http.Request) bool { creds(w, r); return true }
	for _, tc := range []struct {
		name  string
		extra map[string]string
		check func(t *testing.T)
	}{
		{"assume_role", map[string]string{"credential_mode": ModeAssumeRole, "role_arn": "arn:aws:iam::123456789012:role/Scan", "external_id": "ext-1", "sts_endpoint": sts.srv.URL},
			func(t *testing.T) {
				last := stsForms[len(stsForms)-1]
				if last["Action"] != "AssumeRole" || last["ExternalId"] != "ext-1" || last["RoleArn"] != "arn:aws:iam::123456789012:role/Scan" || !strings.Contains(stsAuth[len(stsAuth)-1], "Credential=AKXXXXXX/") {
					t.Fatalf("sts request %v auth %q", last, stsAuth[len(stsAuth)-1])
				}
			}},
		{"web_identity", map[string]string{"credential_mode": ModeWebIdentity, "role_arn": "arn:aws:iam::123456789012:role/Scan", "web_identity_token_file": tokenFile, "sts_endpoint": sts.srv.URL},
			func(t *testing.T) {
				last := stsForms[len(stsForms)-1]
				if last["Action"] != "AssumeRoleWithWebIdentity" || last["WebIdentityToken"] != "jwt-placeholder" || stsAuth[len(stsAuth)-1] != "" {
					t.Fatalf("sts request %v auth %q", last, stsAuth[len(stsAuth)-1])
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSession(t, f.srv.URL, tc.extra, connector.Budget{})
			if _, err := s.buckets(context.Background()); err != nil {
				t.Fatal(err)
			}
			if a, _ := seenAuth.Load().(string); !strings.Contains(a, "Credential=ASIATEMPKEY/") || !strings.Contains(a, "token=temp-token") {
				t.Fatalf("S3 request not signed with the assumed credentials: %q", a)
			}
			tc.check(t)
		})
	}

	// Container credentials.
	cont := newFakeStore(t, nil)
	var contAuth string
	cont.hook = func(w http.ResponseWriter, r *http.Request) bool {
		contAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"AccessKeyId":"ASIACONTAINER","SecretAccessKey":"c-secret","Token":"c-token","Expiration":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		return true
	}
	cfg := map[string]string{"credential_mode": ModeContainer, "container_credentials_uri": cont.srv.URL + "/creds"}
	cs := testSession(t, f.srv.URL, cfg, connector.Budget{})
	cs.cfg.Secrets = func(_ context.Context, k string) (string, error) {
		if k == "container_authorization_token" {
			return "tok-1", nil
		}
		return "", fmt.Errorf("none")
	}
	// Credentials are resolved at construction, so rebuild with the token available.
	set := cs.set
	cs2, err := newSession(context.Background(), cs.cfg, set)
	if err != nil {
		t.Fatal(err)
	}
	cs2.cfg.Net = cs.cfg.Net
	if _, err := cs2.buckets(context.Background()); err != nil {
		t.Fatal(err)
	}
	if contAuth != "tok-1" {
		t.Fatalf("container authorization %q", contAuth)
	}
	if a, _ := seenAuth.Load().(string); !strings.Contains(a, "Credential=ASIACONTAINER/") {
		t.Fatalf("authorization %q", a)
	}
}

func TestPagerBoundedMemoryOnAMillionKeys(t *testing.T) {
	const total = 1_000_000
	f := newFakeStore(t, map[string]keySource{"big": genSource{total}})
	s := testSession(t, f.srv.URL, nil, connector.Budget{RequestsPerSecond: 100000, MaxConcurrency: 4})
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
			}
		}
	}()
	count, last, ordered, checkpoints := 0, "", true, 0
	err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		if o.Kind != "file" {
			return nil
		}
		count++
		if o.Ref.Path <= last {
			ordered = false
		}
		last = o.Ref.Path
		return nil
	}, func(string) error { checkpoints++; return nil })
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if count != total || !ordered {
		t.Fatalf("count=%d ordered=%v", count, ordered)
	}
	if checkpoints < total/1000 {
		t.Fatalf("checkpoints=%d", checkpoints)
	}
	growth := int64(peak.Load()) - int64(base.HeapAlloc)
	t.Logf("1,000,000 keys, %d checkpoints, requests=%d, peak heap growth %d MiB", checkpoints, s.Requests(), growth>>20)
	if growth > 96<<20 {
		t.Fatalf("heap grew by %d MiB; the pager is not bounded", growth>>20)
	}
}

func TestInstanceRoleUsesOnlyTheMetadataEndpoint(t *testing.T) {
	var paths []string
	imds := newFakeStore(t, nil)
	imds.hook = func(w http.ResponseWriter, r *http.Request) bool {
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodPut:
			_, _ = fmt.Fprint(w, "imds-token")
		case strings.HasSuffix(r.URL.Path, "security-credentials/"):
			_, _ = fmt.Fprint(w, "scan-role")
		default:
			_, _ = fmt.Fprintf(w, `{"Code":"Success","AccessKeyId":"ASIAINSTANCE","SecretAccessKey":"i-secret","Token":"i-token","Expiration":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		}
		return true
	}
	old := imdsURL
	imdsURL = imds.srv.URL
	t.Cleanup(func() { imdsURL = old })
	var auth atomic.Value
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		auth.Store(r.Header.Get("Authorization"))
		return false
	}
	cfg := connector.Config{Settings: map[string]string{"endpoint": f.srv.URL, "flavor": "other", "credential_mode": ModeInstanceRole}}
	set, err := parseSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var rules []netx.Rule
	for _, u := range []string{f.srv.URL, imds.srv.URL} {
		p, _ := url.Parse(u)
		port, _ := strconv.Atoi(p.Port())
		rules = append(rules, netx.Rule{Host: p.Hostname(), Port: port})
	}
	cfg.Net = netx.NewPolicy(rules...)
	s, err := newSession(context.Background(), cfg, set)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.buckets(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a, _ := auth.Load().(string); !strings.Contains(a, "Credential=ASIAINSTANCE/") || len(paths) == 0 {
		t.Fatalf("auth %q paths %v", a, paths)
	}
}

func TestMinIOAdminFactsFromGroupsAndUsers(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"data": simpleKeys(1), "other": simpleKeys(1)})
	adminJSON := map[string]string{
		"/minio/admin/v3/groups":               `["analysts"]`,
		"/minio/admin/v3/group":                `{"name":"analysts","status":"enabled","members":["alice"],"policy":"readdata"}`,
		"/minio/admin/v3/user-info":            `{"secretKey":"must-not-be-read","policyName":"readdata,writeother","memberOf":["analysts"],"status":"enabled"}`,
		"/minio/admin/v3/list-canned-policies": `{"readdata":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::data","arn:aws:s3:::data/*"]},{"Effect":"Allow","Action":["admin:*"]}]},"writeother":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::other/*"}]}}`,
	}
	var queries []string
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if body, ok := adminJSON[r.URL.Path]; ok {
			if !strings.Contains(r.Header.Get("Authorization"), "Credential=ADMINKEY/") {
				w.WriteHeader(http.StatusForbidden)
				return true
			}
			queries = append(queries, r.URL.Path+"?"+r.URL.RawQuery)
			_, _ = fmt.Fprint(w, body)
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, map[string]string{"flavor": "minio", "admin_access_key_id": "ADMINKEY", "admin_extra_users": "bob"}, connector.Budget{})
	s.cfg.Secrets = func(_ context.Context, k string) (string, error) { return "secret-" + k, nil }
	var grants []connector.Grant
	var members []connector.Membership
	principals := map[string]connector.Principal{}
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(fa connector.AccessFact) error {
		switch {
		case fa.Grant != nil:
			grants = append(grants, *fa.Grant)
		case fa.Membership != nil:
			members = append(members, *fa.Membership)
		case fa.Principal != nil:
			principals[fa.Principal.Ref.ID] = *fa.Principal
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if principals["minio:user:alice"].Kind != "user" || principals["minio:user:bob"].Kind != "user" || principals["minio:group:analysts"].Kind != "group" {
		t.Fatalf("principals %v", principals)
	}
	if e := principals["minio:user:alice"].Enabled; e == nil || !*e {
		t.Fatal("enabled state lost")
	}
	if len(members) != 2 || members[0].Group != "minio:group:analysts" {
		t.Fatalf("memberships %+v", members)
	}
	count := map[string]int{}
	for _, g := range grants {
		if strings.HasPrefix(g.Principal, "minio:") {
			count[g.Principal+" "+g.Resource+" "+strings.Join(g.Actions, ",")]++
		}
	}
	for _, want := range []string{"minio:group:analysts s3://data list", "minio:group:analysts s3://data read", "minio:user:alice s3://data read", "minio:user:alice s3://other write"} {
		if count[want] == 0 {
			t.Errorf("missing grant %q in %v", want, count)
		}
	}
	for k := range count {
		if strings.Contains(k, "admin") {
			t.Errorf("non-S3 statement became a grant: %s", k)
		}
	}
	if len(queries) < 5 {
		t.Fatalf("queries %v", queries)
	}
}

func TestCheckRejectsABadCredential(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		xmlError(w, http.StatusForbidden, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records.")
		return true
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	rep, err := s.Check(context.Background())
	if err == nil || errors.Is(err, connector.ErrDenied) {
		t.Fatalf("err = %v (a rejected credential is not a permission gap)", err)
	}
	if rep.ReadProof == "" {
		t.Fatal("the report names no read")
	}
}
