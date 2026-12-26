package awsaccount

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

func dump(l listing) string {
	var b strings.Builder
	for _, id := range l.order {
		o := l.objects[id]
		fmt.Fprintf(&b, "%s %s %s public=%s enc=%s backup=%s %s %s\n", id, o.Kind, o.State, o.Attributes["public"], o.Attributes["encrypted"], o.Attributes["backup"], o.StateNote, o.Attributes["unread"])
	}
	return b.String()
}

func TestDiscoverFindsEveryKindOfStoreWithItsFacts(t *testing.T) {
	f := world(t)
	s, _ := openFake(t, f, acct, nil)
	l := discover(t, s, connector.Scope{}, "")
	t.Log(dump(l))
	for _, o := range l.objects {
		if o.State != connector.StatePresent || o.Attributes[cloudstore.AttrUnread] != "" && o.Attributes["store_type"] != "ami" {
			t.Errorf("%s: state %s %s unread %q", o.Ref.ID, o.State, o.StateNote, o.Attributes["unread"])
		}
	}
	// store, then public, encrypted, backup
	want := map[string][3]string{
		"arn:aws:s3:::private-data":                          {"no", "yes", "yes"},
		"arn:aws:s3:::public-site":                           {"yes", "unknown", "unknown"},
		arn("rds", "db:shop-db"):                             {"yes", "yes", "yes"}, // a manual snapshot exists
		arn("rds", "cluster:orders"):                         {"no", "no", "yes"},
		arn("rds", "cluster:events"):                         {"no", "no", "yes"},
		arn("rds", "cluster:graph"):                          {"no", "no", "yes"},
		arn("rds", "snapshot:shop-db-export"):                {"yes", "no", "yes"},
		arn("redshift", "cluster:warehouse"):                 {"no", "yes", "yes"},
		arn("redshift", "snapshot:warehouse/warehouse-copy"): {"no", "yes", "yes"},
		arn("dynamodb", "table/customers"):                   {"no", "yes", "yes"},
		arn("dynamodb", "table/sessions"):                    {"no", "yes", "no"},
		arn("es", "domain/logs"):                             {"yes", "no", "unknown"},
		arn("elasticache", "replicationgroup:sessions"):      {"no", "yes", "yes"},
		arn("elasticache", "serverlesscache:edge"):           {"yes", "yes", "no"},
		arn("elasticache", "snapshot:sessions-keep"):         {"no", "unknown", "yes"},
		arn("memorydb", "cluster/ledger"):                    {"no", "yes", "no"},
		arn("elasticfilesystem", "file-system/fs-1"):         {"no", "yes", "yes"},
		arn("fsx", "file-system/fs-2"):                       {"no", "yes", "yes"},
		arn("fsx", "backup/backup-1"):                        {"no", "unknown", "yes"},
		arn("ec2", "volume/vol-1"):                           {"no", "no", "yes"},
		arn("ec2", "volume/vol-2"):                           {"no", "yes", "no"},
		arn("ec2", "snapshot/snap-1"):                        {"yes", "no", "yes"},
		arn("ec2", "image/ami-1"):                            {"yes", "no", "yes"},
		arn("sqs", "jobs"):                                   {"no", "yes", "unknown"},
		arn("sns", "alerts"):                                 {"yes", "unknown", "yes"},
		arn("kinesis", "stream/clicks"):                      {"no", "no", "unknown"},
		arn("kafka", "cluster/bus/abc"):                      {"yes", "yes", "unknown"},
		arn("secretsmanager", "secret:db-password-AbCdEf"):   {"no", "yes", "unknown"},
		arn("bedrock", "knowledge-base/KB1"):                 {"no", "unknown", "unknown"},
		arn("sagemaker", "notebook-instance/research"):       {"no", "unknown", "unknown"},
		arn("redshift-serverless", "namespace/n1"):           {"no", "yes", "yes"},
		arn("redshift-serverless", "snapshot/s1"):            {"no", "unknown", "yes"},
		arn("aoss", "collection/c1"):                         {"yes", "yes", "unknown"},
		arn("backup", "backup-vault:main"):                   {"no", "yes", "yes"},
	}
	stores := 0
	for _, o := range l.objects {
		if o.Kind == cloudstore.KindStore {
			stores++
		}
	}
	if stores != len(want) {
		t.Errorf("found %d stores, want %d", stores, len(want))
	}
	for id, w := range want {
		got := [3]string{l.attr(t, id, "public"), l.attr(t, id, "encrypted"), l.attr(t, id, "backup")}
		if got != w {
			t.Errorf("%s: public, encrypted, backup = %v, want %v", id, got, w)
		}
	}
	for id, w := range map[string]map[string]string{
		arn("rds", "db:shop-db"):                           {"shared_with": other, "public_copy": "yes", "endpoints": "shop-db.abc.eu-west-1.rds.amazonaws.com:3306", "tag.team": "shop", "engine": "mysql", "engine_version": "8.0.40"},
		"arn:aws:s3:::private-data":                        {"shared_with": other, "versioning": "yes"},
		arn("dynamodb", "table/customers"):                 {"shared_with": other, "tag.class": "personal"},
		arn("ec2", "volume/vol-1"):                         {"attached": "no", "public_copy": "yes"},
		arn("bedrock", "knowledge-base/KB1"):               {"reads_from": "arn:aws:s3:::private-data"},
		arn("ec2", "image/ami-1"):                          {"shared_with": other + " arn:aws:organizations::" + acct + ":organization/o-abc"},
		arn("sns", "alerts"):                               {"backup_note": "AWS Backup holds a recovery point"},
		arn("backup", "backup-vault:main"):                 {"recovery_points": "2"},
		arn("redshift-serverless", "namespace/n1"):         {"shared_with": other, "endpoints": "w.lake.eu-west-1.redshift-serverless.amazonaws.com:5439"},
		arn("elasticfilesystem", "file-system/fs-1"):       {"anonymous_in_network": "yes"},
		arn("secretsmanager", "secret:db-password-AbCdEf"): {"last_used": "2023-11-14T00:00:00Z"},
		arn("rds", "cluster:orders"):                       {"endpoints": "orders.cluster-abc.eu-west-1.rds.amazonaws.com:3306 orders-1.abc.eu-west-1.rds.amazonaws.com:3306"},
		arn("rds", "snapshot:shop-db-export"):              {"copy_of": arn("rds", "db:shop-db")},
	} {
		for k, v := range w {
			if got := l.attr(t, id, k); got != v {
				t.Errorf("%s: %s = %q, want %q", id, k, got, v)
			}
		}
	}
	// Nothing of a secret or a password reaches the inventory.
	all := fmt.Sprintf("%+v", l.objects)
	for _, secret := range []string{fsxPassword, secretDescription, testSecret} {
		if strings.Contains(all, secret) {
			t.Errorf("a secret value is in the inventory")
		}
	}
}

// readOperations are the documented read operations. A request for any other
// operation fails the test.
var readOperations = []string{
	"aoss:BatchGetCollection", "aoss:GetAccessPolicy", "aoss:GetSecurityPolicy", "aoss:ListAccessPolicies", "aoss:ListCollections", "aoss:ListSecurityPolicies",
	"backup:GetBackupVaultAccessPolicy", "backup:ListBackupVaults", "backup:ListRecoveryPointsByBackupVault",
	"ec2:DescribeImageAttribute", "redshift-serverless:ListNamespaces", "redshift-serverless:ListSnapshots", "redshift-serverless:ListWorkgroups",
	"bedrock:GetDataSource", "bedrock:ListDataSources", "bedrock:ListKnowledgeBases",
	"dynamodb:DescribeContinuousBackups", "dynamodb:DescribeTable", "dynamodb:GetResourcePolicy", "dynamodb:ListBackups", "dynamodb:ListTables", "dynamodb:ListTagsOfResource",
	"ec2:DescribeImages", "ec2:DescribeRegions", "ec2:DescribeSecurityGroups", "ec2:DescribeSnapshotAttribute", "ec2:DescribeSnapshots", "ec2:DescribeVolumes",
	"elasticache:DescribeCacheClusters", "elasticache:DescribeReplicationGroups", "elasticache:DescribeServerlessCaches", "elasticache:DescribeSnapshots",
	"elasticfilesystem:DescribeBackupPolicy", "elasticfilesystem:DescribeFileSystemPolicy", "elasticfilesystem:DescribeFileSystems",
	"es:DescribeDomains", "es:ListDomainNames", "fsx:DescribeBackups", "fsx:DescribeFileSystems",
	"iam:GetAccountAuthorizationDetails", "kafka:GetClusterPolicy", "kafka:ListClustersV2",
	"kinesis:DescribeStreamSummary", "kinesis:GetResourcePolicy", "kinesis:ListStreams", "memorydb:DescribeClusters", "memorydb:DescribeSnapshots", "organizations:ListAccounts", "organizations:ListAccountsForParent", "organizations:ListOrganizationalUnitsForParent", "organizations:ListParents", "organizations:ListPoliciesForTarget",
	"rds:DescribeDBClusterSnapshotAttributes", "rds:DescribeDBClusterSnapshots", "rds:DescribeDBClusters", "rds:DescribeDBInstances", "rds:DescribeDBSnapshotAttributes", "rds:DescribeDBSnapshots",
	"redshift:DescribeClusterSnapshots", "redshift:DescribeClusters",
	"s3:ListBuckets", "s3:acl", "s3:encryption", "s3:policy", "s3:policyStatus", "s3:publicAccessBlock", "s3:replication", "s3:tagging", "s3:versioning",
	"s3control:GetAccessPointPolicy", "s3control:GetPublicAccessBlock", "s3control:ListAccessPoints",
	"sagemaker:DescribeNotebookInstance", "sagemaker:ListNotebookInstances", "secretsmanager:GetResourcePolicy", "secretsmanager:ListSecrets",
	"sns:GetTopicAttributes", "sns:ListTopics", "sqs:GetQueueAttributes", "sqs:ListQueues", "sts:AssumeRole", "sts:GetCallerIdentity",
}

func onlyReads(t *testing.T, f *fakeAWS) {
	t.Helper()
	for _, op := range f.operations() {
		if !slices.Contains(readOperations, op) {
			t.Errorf("an operation that is not on the read list was sent: %s", op)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		// S3 is read with GET only, and nothing asks for an object.
		if c.service == "s3" && (c.method != "GET" || c.op == "" || strings.Count(c.path, "/") > 1) {
			t.Errorf("S3 request %s %s %s", c.method, c.host, c.path)
		}
		if c.method != "GET" && c.method != "POST" {
			t.Errorf("%s %s was sent with %s", c.service, c.op, c.method)
		}
	}
}

func TestDiscoverPagesRetriesThrottlingAndSendsOnlyReads(t *testing.T) {
	f := world(t)
	// Every list is refused twice before it answers.
	for _, op := range []string{"rds:DescribeDBInstances", "ec2:DescribeVolumes", "dynamodb:ListTables", "s3:ListBuckets", "sqs:ListQueues"} {
		f.throttle[op] = 2
	}
	s, _ := openFake(t, f, acct, nil)
	l := discover(t, s, connector.Scope{}, "")
	for _, o := range l.objects {
		if o.State != connector.StatePresent {
			t.Errorf("%s: %s %s", o.Ref.ID, o.State, o.StateNote)
		}
	}
	for op, n := range map[string]int{"DescribeDBInstances": 4, "ListBuckets": 4} {
		service := map[string]string{"DescribeDBInstances": "rds", "ListBuckets": "s3"}[op]
		if got := f.count(service, op); got != n {
			t.Errorf("%s was sent %d times, want %d: two refusals and two pages", op, got, n)
		}
	}
	l.attr(t, arn("ec2", "volume/vol-2"), "public") // the second page
	l.attr(t, "arn:aws:s3:::public-site", "public")
	l.attr(t, arn("dynamodb", "table/sessions"), "public")
	onlyReads(t, f)
}

func TestRetryAfterIsHonoured(t *testing.T) {
	old := retryMax
	retryMax = 40 * time.Millisecond
	t.Cleanup(func() { retryMax = old })
	f := world(t)
	f.retryWait = "3600" // capped at retryMax
	f.throttle["sqs:ListQueues"] = 2
	s, _ := openFake(t, f, acct, nil)
	start := time.Now()
	discover(t, s, connector.Scope{Include: []string{acct + "/eu-west-1/sqs/**"}}, "")
	if d := time.Since(start); d < 2*retryMax {
		t.Errorf("two refusals with Retry-After took %s, want at least %s", d, 2*retryMax)
	}
}

func TestARefusedServiceIsDeniedAndNeverEmpty(t *testing.T) {
	f := world(t)
	f.deny[acct+"/"+eu+"/rds:DescribeDBInstances"] = true
	f.deny["*/*/dynamodb:DescribeContinuousBackups"] = true
	f.deny["*/*/ec2:DescribeSecurityGroups"] = true
	f.throttle["sns:ListTopics"] = 100
	f.ops["kinesis:ListStreams"] = func(call) reply { return reply{status: 500, code: "InternalFailure"} }
	s, _ := openFake(t, f, acct, map[string]string{"regions": "eu-west-1,us-east-1"})
	l := discover(t, s, connector.Scope{}, "")
	for node, want := range map[string]connector.ObjectState{
		"aws:" + acct + ":eu-west-1:rds":     connector.StateDenied,
		"aws:" + acct + ":us-east-1:rds":     connector.StatePresent,
		"aws:" + acct + ":eu-west-1:sns":     connector.StateThrottled,
		"aws:" + acct + ":eu-west-1:kinesis": connector.StateUnreadable,
	} {
		o, ok := l.objects[node]
		if !ok || o.State != want {
			t.Errorf("%s: state %q note %q, want %s", node, o.State, o.StateNote, want)
		}
		if strings.Contains(o.StateNote, leakMarker) || strings.Contains(o.StateNote, "arn:") {
			t.Errorf("the note carries the provider's message: %q", o.StateNote)
		}
	}
	if note := l.objects["aws:"+acct+":eu-west-1:rds"].StateNote; note != "access denied: rds:DescribeDBInstances (AccessDenied)" {
		t.Errorf("note = %q", note)
	}
	// A detail that could not be read is named on the store and stays unknown.
	id := arn("dynamodb", "table/sessions")
	if got := l.attr(t, id, "backup"); got != "unknown" {
		t.Errorf("backup = %q", got)
	}
	if got := l.attr(t, id, "unread"); got != "denied: dynamodb:DescribeContinuousBackups" {
		t.Errorf("unread = %q", got)
	}
	// Without the security groups a public address leaves the answer open.
	if got := l.attr(t, arn("elasticache", "serverlesscache:edge"), "public"); got != "unknown" {
		t.Errorf("public = %q with unread security groups", got)
	}
	objects, _ := gapsOf(t, s)
	for _, node := range []string{"aws:" + acct + ":eu-west-1:rds", "aws:" + acct + ":eu-west-1:sns", "aws:" + acct + ":eu-west-1:kinesis"} {
		if !slices.Contains(objects, node) {
			t.Errorf("no gap on %s: %v", node, objects)
		}
	}
	if slices.Contains(objects, "aws:"+acct+":us-east-1:rds") {
		t.Error("a gap on a list that was read")
	}
}

func TestListingResumesAfterTheCheckpoint(t *testing.T) {
	f := world(t)
	s, _ := openFake(t, f, acct, nil)
	whole := discover(t, s, connector.Scope{}, "")
	for _, at := range []int{0, len(whole.checkpoints) / 2, len(whole.checkpoints) - 1} {
		cursor := whole.checkpoints[at]
		rest := discover(t, s, connector.Scope{}, cursor)
		if !slices.Equal(rest.checkpoints, whole.checkpoints[at+1:]) {
			t.Errorf("after %s: checkpoints %v, want %v", cursor, rest.checkpoints, whole.checkpoints[at+1:])
		}
		for id, o := range whole.objects {
			if o.Kind == cloudstore.KindStore && strings.Compare(o.Attributes["provider"]+"", "aws") == 0 {
				unit := o.Ref.Path[:strings.LastIndexByte(o.Ref.Path, '/')]
				if _, ok := rest.objects[id]; !ok && unit > cursor && !strings.Contains(o.Ref.Path, "/notebook-instance/") {
					t.Errorf("after %s: %s (%s) is missing", cursor, id, o.Ref.Path)
				}
			}
		}
	}
}

func TestScopeKeepsListsOutOfOtherRegions(t *testing.T) {
	f := world(t)
	s, _ := openFake(t, f, acct, map[string]string{"regions": "eu-west-1,us-east-1"})
	l := discover(t, s, connector.Scope{Include: []string{acct + "/eu-west-1/**"}}, "")
	for id, o := range l.objects {
		if o.Ref.Region != "" && o.Ref.Region != "eu-west-1" {
			t.Errorf("%s is outside the scope", id)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c.region == "us-east-1" && c.service != "iam" && c.service != "s3" {
			t.Errorf("%s:%s was sent to a region outside the scope", c.service, c.op)
		}
	}
}

func TestVaultsAndImagePermissionsThatCannotBeReadStayUnknown(t *testing.T) {
	f := world(t)
	f.deny["*/*/backup:ListBackupVaults"] = true
	f.deny["*/*/ec2:DescribeImageAttribute"] = true
	s, _ := openFake(t, f, acct, nil)
	l := discover(t, s, connector.Scope{}, "")
	// Without the vaults, "no backup" is not claimed.
	if got := l.attr(t, arn("dynamodb", "table/sessions"), "backup"); got != "unknown" {
		t.Errorf("backup = %q although the vaults could not be read", got)
	}
	if got := l.attr(t, arn("dynamodb", "table/sessions"), "unread"); got != "denied: backup:ListBackupVaults" {
		t.Errorf("unread = %q", got)
	}
	if o := l.objects["aws:"+acct+":eu-west-1:backup"]; o.State != connector.StateDenied {
		t.Errorf("the list of vaults: %q", o.State)
	}
	if got := l.attr(t, arn("ec2", "image/ami-1"), "unread"); !strings.Contains(got, "ec2:DescribeImageAttribute") {
		t.Errorf("unread = %q", got)
	}
}

func TestAServiceThatIsNotSubscribedAndARegionThatIsNotEnabledAreOff(t *testing.T) {
	f := world(t)
	f.ops["ec2:DescribeRegions"] = func(c call) reply {
		if c.form.Get("AllRegions") != "true" {
			t.Error("the regions that are not enabled were not asked for")
		}
		return ec2OK("DescribeRegions", x("regionInfo",
			x("item", text("regionName", eu), text("optInStatus", "opt-in-not-required")),
			x("item", text("regionName", "me-south-1"), text("optInStatus", "not-opted-in"))))
	}
	f.ops["memorydb:DescribeClusters"] = func(call) reply { return reply{status: 400, code: "SubscriptionRequiredException"} }
	f.ops["redshift:DescribeClusters"] = func(call) reply { return reply{status: 403, code: "OptInRequired"} }
	f.deny["*/*/rds:DescribeDBInstances"] = true
	s, _ := openFake(t, f, acct, map[string]string{"regions": ""})
	l := discover(t, s, connector.Scope{}, "")
	for node, want := range map[string]connector.ObjectState{
		regionNode(acct, "me-south-1"):        connector.StateOff,
		"aws:" + acct + ":eu-west-1:memorydb": connector.StateOff,
		"aws:" + acct + ":eu-west-1:redshift": connector.StateOff,
		"aws:" + acct + ":eu-west-1:rds":      connector.StateDenied,
	} {
		if o := l.objects[node]; o.State != want {
			t.Errorf("%s: %q %q, want %s", node, o.State, o.StateNote, want)
		}
	}
	off := map[string]bool{}
	facts, err := collect(t, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range facts {
		if g := x.Gap; g != nil {
			off[g.Object] = g.Off
		}
	}
	want := map[string]bool{regionNode(acct, "me-south-1"): true, "aws:" + acct + ":eu-west-1:memorydb": true, "aws:" + acct + ":eu-west-1:redshift": true, "aws:" + acct + ":eu-west-1:rds": false}
	if !maps.Equal(off, want) {
		t.Errorf("gaps and whether they are off: %v", off)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c.region == "me-south-1" {
			t.Errorf("%s:%s was sent to a region that is not enabled", c.service, c.op)
		}
	}
}
