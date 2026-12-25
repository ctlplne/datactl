package activity_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/netx"
)

func TestMySQLAndMariaDBAuditLogs(t *testing.T) {
	w := newWorld(t)
	src := w.source(w.tenant, "mysql", "store")
	app := w.account(w.tenant, src, "user", "my:u:app@10.1.%25", "'app'@'10.1.%'")
	other := w.account(w.tenant, src, "user", "my:u:app@%25", "'app'@'%'")
	table := w.object(w.tenant, src, "my:t:shop/cards", "shop", "shop/cards", "restricted")
	// MariaDB server_audit with table and query events of the same statement.
	maria := strings.Join([]string{
		"20260302 08:00:00,db1,app,10.1.4.4,7,100,READ,shop,cards,",
		"20260302 08:00:00,db1,app,10.1.4.4,7,100,QUERY,shop,'SELECT * FROM cards WHERE holder = \\'" + marker + ", yes\\'',0",
		"20260302 08:00:01,db1,app,192.0.2.9,8,101,WRITE,shop,cards,",
		"20260302 08:00:01,db1,app,192.0.2.9,8,101,QUERY,shop,'DELETE FROM cards WHERE n = \\'" + marker + "\\'',0",
		"20260302 08:00:02,db1,intruder,192.0.2.66,9,102,QUERY,shop,'select * from cards',1142",
		"20260302 08:00:03,db1,intruder,192.0.2.66,9,103,FAILED_CONNECT,,,1045",
		"20260302 08:00:04,db1,app,10.1.4.4,7,104,QUERY,shop,'select * from nosuchtable',1146",
		"garbage",
		"",
	}, "\n")
	w.write("maria/server_audit.log", maria)
	feed := w.folderFeed(src, activity.FeedMariaDB, "maria")
	w.collect(feed)
	a := w.timeline(activity.Query{Source: src})
	same(t, observed(a), map[string]int{
		"'app'@'10.1.%' shop/cards read success":     1,
		"'app'@'%' shop/cards delete success":        1,
		"intruder@192.0.2.66 shop/cards read denied": 1,
		"intruder@192.0.2.66  admin denied":          1,
	}, "maria")
	// MySQL Enterprise (an array) and Percona (one object on a line).
	w.write("mysql/audit.log", `[
 {"timestamp":"2026-03-02 08:10:00","id":0,"class":"table_access","event":"read","connection_id":5,"account":{"user":"app","host":"10.1.%"},"login":{"user":"app","ip":"10.1.9.9"},"table_access_data":{"db":"shop","table":"cards","query":"SELECT * FROM cards WHERE holder='`+marker+`'","sql_command":"select"}},
 {"timestamp":"2026-03-02 08:10:01","id":1,"class":"general","event":"status","connection_id":5,"account":{"user":"app","host":"10.1.%"},"general_data":{"command":"Query","sql_command":"select","query":"SELECT '`+marker+`'","status":0}},
 {"audit_record":{"name":"Query","record":"1_2026-03-02T08:11:00","timestamp":"2026-03-02T08:11:00 UTC","command_class":"select","connection_id":"9","status":0,"sqltext":"SELECT * FROM shop.cards INTO OUTFILE '/tmp/`+marker+`'","user":"app[app] @ h [10.1.2.3]","host":"10.1.2.3","ip":"","db":""}}
]
`)
	feed2 := w.folderFeed(src, activity.FeedMySQLJSON, "mysql")
	w.collect(feed2)
	a = w.timeline(activity.Query{Object: table})
	if n := count(a, func(e activity.Entry) bool { return e.Principal != "" && e.Action == "read" && e.Outcome == "success" }); n != 3 {
		t.Errorf("%d reads of cards, want 3 (one maria, two mysql): %s", n, jsonText(a.Items))
	}
	if n := count(a, func(e activity.Entry) bool { return e.Transferred }); n != 1 {
		t.Errorf("an export into a file is a transfer: %d", n)
	}
	if n := count(a, func(e activity.Entry) bool { return e.Principal == ids.Format("prn", app) }); n != 3 {
		t.Errorf("the most specific host pattern wins: %d", n)
	}
	if n := w.int1("SELECT count(*) FROM activity WHERE principal_id = $1", other.String()); n != 1 {
		t.Errorf("a client outside the pattern is the account for any host: %d", n)
	}
	if s := w.everything() + w.logs.String(); strings.Contains(s, marker) {
		t.Error("a literal value reached the database or the logs")
	}
}

// bucket stands for an S3 source whose session reads log files.
type bucket struct {
	files  map[string][]byte
	at     map[string]time.Time
	denied bool
}

func (b *bucket) Descriptor() connector.Descriptor {
	return connector.Descriptor{Kind: "s3", Title: "bucket", Family: "object"}
}
func (b *bucket) Endpoints(connector.Config) ([]netx.Rule, error) { return nil, nil }
func (b *bucket) Open(context.Context, connector.Config) (connector.Session, error) {
	return &bucketSession{b}, nil
}

type bucketSession struct{ b *bucket }

func (s *bucketSession) Check(context.Context) (connector.CheckReport, error) {
	return connector.CheckReport{}, nil
}
func (s *bucketSession) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}
func (s *bucketSession) Discover(context.Context, connector.Scope, string, func(connector.Object) error, func(string) error) error {
	return nil
}
func (s *bucketSession) Close() error { return nil }
func (s *bucketSession) LogFiles(_ context.Context, name, prefix string, limit int) ([]connector.LogFile, bool, error) {
	if s.b.denied {
		return nil, false, connector.ErrDenied
	}
	var out []connector.LogFile
	for k, v := range s.b.files {
		if strings.HasPrefix(k, name+"/"+prefix) {
			out = append(out, connector.LogFile{Name: strings.TrimPrefix(k, name+"/"), Size: int64(len(v)), Modified: s.b.at[k], Version: "v"})
		}
	}
	slices.SortFunc(out, func(a, b connector.LogFile) int { return strings.Compare(a.Name, b.Name) })
	return out, false, nil
}
func (s *bucketSession) OpenLog(_ context.Context, bucket, name string) (io.ReadCloser, error) {
	if s.b.denied {
		return nil, connector.ErrDenied
	}
	return io.NopCloser(bytes.NewReader(s.b.files[bucket+"/"+name])), nil
}

var logBucket = &bucket{files: map[string][]byte{}, at: map[string]time.Time{}}

func init() { connector.Register(logBucket) }

func gz(s string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(s))
	_ = z.Close()
	return b.Bytes()
}

func accessLine(at time.Time, requester, op, key, status, id string, sent int) string {
	return "owner0 shop-data [" + at.Format("02/Jan/2006:15:04:05 -0700") + "] 192.0.2.4 " + requester + " " + id + " " + op + " " + key +
		` "GET /shop-data/x?X-Amz-Signature=` + marker + ` HTTP/1.1" ` + status + " - " + itoa(sent) + ` 900 5 4 "-" "aws-cli/2" - hostid SigV4 cipher AuthHeader host TLSv1.3` + "\n"
}

func TestS3AccessLogsAndCloudTrail(t *testing.T) {
	w := newWorld(t)
	logBucket.files, logBucket.at = map[string][]byte{}, map[string]time.Time{}
	logBucket.denied = false
	src := w.source(w.tenant, "s3", "lake")
	role := w.account(w.tenant, src, "role", "s3:arn:arn:aws:iam::111:role/team/analyst", "arn:aws:iam::111:role/team/analyst")
	user := w.account(w.tenant, src, "user", "s3:arn:arn:aws:iam::111:user/kim", "arn:aws:iam::111:user/kim")
	obj := w.object(w.tenant, src, "s3://shop-data/exports/people%3F.csv", "shop-data", "exports/people?.csv", "restricted")
	at := start.Add(-time.Hour)
	session := "arn:aws:sts::111:assumed-role/analyst/kims-laptop"
	logBucket.files["audit/logs/2026-03-02-08-a"] = []byte(
		accessLine(at, "arn:aws:iam::111:user/kim", "REST.GET.OBJECT", "exports/people%253F.csv", "200", "REQ1", 900) +
			accessLine(at.Add(time.Second), session, "REST.GET.OBJECT", "exports/people%3F.csv", "206", "REQ2", 100) +
			accessLine(at.Add(2*time.Second), "-", "REST.GET.OBJECT", "exports/people%3F.csv", "403", "REQ3", 0) +
			accessLine(at.Add(3*time.Second), session, "REST.PUT.ACL", "exports/people%3F.csv", "200", "REQ4", 0) +
			"broken line\n")
	logBucket.at["audit/logs/2026-03-02-08-a"] = at
	trail := `{"Records":[` +
		`{"eventTime":"2026-03-02T08:30:00Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","eventID":"e-1","userIdentity":{"type":"AssumedRole","arn":"` + session + `","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111:role/team/analyst"}}},"sourceIPAddress":"198.51.100.7","requestParameters":{"bucketName":"shop-data","key":"exports/people?.csv"},"additionalEventData":{"bytesTransferredOut":900}},` +
		`{"eventTime":"2026-03-02T08:30:01Z","eventSource":"s3.amazonaws.com","eventName":"DeleteObject","eventID":"e-2","errorCode":"AccessDenied","errorMessage":"` + marker + `","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111:user/kim"},"requestParameters":{"bucketName":"shop-data","key":"exports/people?.csv"}},` +
		`{"eventTime":"2026-03-02T08:30:02Z","eventSource":"kms.amazonaws.com","eventName":"Decrypt","eventID":"e-3","userIdentity":{}}]}`
	logBucket.files["audit/trail/2026/03/02/x.json.gz"] = gz(trail)
	logBucket.at["audit/trail/2026/03/02/x.json.gz"] = at
	create := func(kind, prefix string) {
		_, err := w.svc.CreateFeed(context.Background(), w.who(w.tenant, "tenant_admin"), src, activity.FeedInput{Kind: kind, Name: kind, Settings: activity.FeedSettings{Bucket: "audit", Prefix: prefix}})
		if err != nil {
			t.Fatal(err)
		}
		w.work()
	}
	create(activity.FeedS3Access, "logs/")
	create(activity.FeedCloudTrail, "trail/")
	a := w.timeline(activity.Query{Object: obj})
	want := map[string]int{
		"arn:aws:iam::111:user/kim exports/people?.csv read success":           1,
		"arn:aws:iam::111:role/team/analyst exports/people?.csv read success":  2,
		"anonymous exports/people?.csv read denied":                            1,
		"arn:aws:iam::111:role/team/analyst exports/people?.csv share success": 1,
		"arn:aws:iam::111:user/kim exports/people?.csv delete denied":          1,
	}
	same(t, observed(a), want, "s3")
	if n := count(a, func(e activity.Entry) bool { return e.Transferred && *e.Volume > 0 }); n != 3 {
		t.Errorf("%d transfers, want 3", n)
	}
	if n := w.int1("SELECT count(*) FROM activity WHERE principal_id = $1", role.String()); n != 3 {
		t.Errorf("the assumed role resolved %d events", n)
	}
	if n := w.int1("SELECT count(*) FROM activity WHERE principal_id = $1", user.String()); n != 2 {
		t.Errorf("the user resolved %d events", n)
	}
	if n := w.int1("SELECT unreadable::int FROM activity_feeds WHERE kind = 's3_access_log'"); n != 1 {
		t.Errorf("the broken line: %d", n)
	}
	// Reading again adds nothing; a new file arriving late with an earlier name is found.
	logBucket.files["audit/logs/2026-03-02-07-late"] = []byte(accessLine(at.Add(-time.Hour), "arn:aws:iam::111:user/kim", "REST.DELETE.OBJECT", "exports/people%3F.csv", "204", "REQ9", 0))
	logBucket.at["audit/logs/2026-03-02-07-late"] = at.Add(time.Minute)
	w.work()
	w.clock = w.clock.Add(10 * time.Minute)
	if _, err := w.svc.Schedule(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	w.work()
	if n := w.int1("SELECT count(*) FROM activity"); n != 7 {
		t.Errorf("%d events after a late file, want 7", n)
	}
	if n := w.int1("SELECT late::int FROM activity_feeds WHERE kind = 's3_access_log'"); n != 1 {
		t.Errorf("late records: %d", n)
	}
	logBucket.denied = true
	w.clock = w.clock.Add(10 * time.Minute)
	if _, err := w.svc.Schedule(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	w.work()
	if n := w.int1("SELECT count(*) FROM activity_feeds WHERE state = 'blind' AND state_code = 'access_lost'"); n != 2 {
		t.Errorf("%d feeds say that access was lost", n)
	}
	if n := w.int1("SELECT count(*) FROM cases WHERE rule = 'coverage.activity' AND closed_at IS NULL"); n != 1 {
		t.Errorf("%d cases for lost access", n)
	}
	if s := w.everything() + w.logs.String(); strings.Contains(s, marker) {
		t.Error("a signature or an error message reached the database or the logs")
	}
}
func itoa(i int) string { return strconv.Itoa(i) }
