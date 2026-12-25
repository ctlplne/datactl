package activity_test

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// counting stands for a PostgreSQL source whose session reports statement
// counters.
type counting struct{ calls, rows int64 }

func (c *counting) Descriptor() connector.Descriptor {
	return connector.Descriptor{Kind: "postgres", Title: "counting", Family: "relational"}
}
func (c *counting) Endpoints(connector.Config) ([]netx.Rule, error) { return nil, nil }
func (c *counting) Open(context.Context, connector.Config) (connector.Session, error) {
	return &countingSession{bucketSession{}, c}, nil
}

type countingSession struct {
	bucketSession
	c *counting
}

func (s *countingSession) ReadActivity(_ context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	return since, emit(connector.Activity{Principal: "pg:1:role:10", Resource: "pg:1:5", Action: "read", Native: "SELECT", Volume: s.c.rows,
		Attributes: map[string]string{"calls": strconv.FormatInt(s.c.calls, 10), "queryid": "77"}})
}

var statements = &counting{}

func init() { connector.Register(statements) }

func TestStatementCountersAreEventsOnlyWhenTheyGrow(t *testing.T) {
	w := newWorld(t)
	s := w.shop(w.tenant)
	w.object(w.tenant, s.source, "pg:1:5", "app", "app", "")
	statements.calls, statements.rows = 100, 1000
	_, err := w.svc.CreateFeed(context.Background(), w.who(w.tenant, "tenant_admin"), s.source, activity.FeedInput{Kind: activity.FeedStatements, Name: "counters"})
	if err != nil {
		t.Fatal(err)
	}
	read := func() {
		w.clock = w.clock.Add(10 * time.Minute)
		if _, err := w.svc.Schedule(context.Background(), w.tenant); err != nil {
			t.Fatal(err)
		}
		w.work()
	}
	read()
	if n := w.int1("SELECT count(*) FROM activity"); n != 0 {
		t.Errorf("the first reading is a starting point, not use: %d events", n)
	}
	statements.calls, statements.rows = 103, 1090
	read()
	read()
	a := w.timeline(activity.Query{Principal: s.alice})
	if len(a.Items) != 1 || *a.Items[0].Volume != 90 || a.Items[0].Attributes["calls"] != "3" {
		t.Fatalf("events: %s", jsonText(a.Items))
	}
	// Counters are no evidence about a window of time.
	if got := uncoveredReasons(a); got != "no_feed" {
		t.Errorf("coverage with counters only: %s", got)
	}
	statements.calls, statements.rows = 2, 5 // the statistics were reset
	read()
	if n := w.int1("SELECT sum(volume)::int FROM activity"); n != 95 {
		t.Errorf("rows after a reset: %d, want 95", n)
	}
}

func TestALargeCloudTrailFileIsReadRecordByRecord(t *testing.T) {
	w := newWorld(t)
	logBucket.files, logBucket.at, logBucket.denied = map[string][]byte{}, map[string]time.Time{}, false
	src := w.source(w.tenant, "s3", "lake")
	const n = 2500
	var b strings.Builder
	b.WriteString(`{"Records":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"eventTime":"2026-03-02T08:%02d:%02dZ","eventSource":"s3.amazonaws.com","eventName":"GetObject","eventID":"big-%d","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111:user/kim"},"requestParameters":{"bucketName":"shop-data","key":"k%d"}}`, i/60%60, i%60, i, i)
	}
	b.WriteString(`]}`)
	if b.Len() < activity.MaxRecord {
		t.Fatalf("the file is only %d bytes", b.Len())
	}
	logBucket.files["audit/t/big.json.gz"] = gz(b.String())
	logBucket.at["audit/t/big.json.gz"] = start
	w.svc.BatchSize = 300
	stop := 0
	w.svc.Interrupt = func() error {
		if stop++; stop == 2 {
			return fmt.Errorf("killed")
		}
		return nil
	}
	f, err := w.svc.CreateFeed(context.Background(), w.who(w.tenant, "tenant_admin"), src, activity.FeedInput{Kind: activity.FeedCloudTrail, Name: "trail", Settings: activity.FeedSettings{Bucket: "audit", Prefix: "t/"}})
	if err != nil {
		t.Fatal(err)
	}
	id := feedID(t, f)
	if _, err := w.svc.Collect(context.Background(), w.tenant, id, nil); err == nil {
		t.Fatal("the reader was to be stopped")
	}
	w.svc.Interrupt = nil
	w.collect(id)
	if got := w.int1("SELECT count(*) FROM activity"); got != n {
		t.Errorf("%d events, want %d", got, n)
	}
}
