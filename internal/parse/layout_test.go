package parse

import (
	"bytes"
	"context"
	"slices"
	"testing"
)

type seg struct {
	kind   Kind
	field  string
	text   string
	record int64
}

func segmentsOf(t *testing.T, name, src string) []seg {
	t.Helper()
	var out []seg
	_, err := Parse(context.Background(), name, bytes.NewReader([]byte(src)), DefaultLimits(), func(s Segment) error {
		out = append(out, seg{s.Kind, s.Field, s.Text, s.Record})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func find(segs []seg, text string) (seg, bool) {
	for _, s := range segs {
		if s.text == text {
			return s, true
		}
	}
	return seg{}, false
}

func TestJSONColumnsAndRowsAreReadAsATable(t *testing.T) {
	src := `{"columns":["Full name","Work mail","Notes"],"rows":[["Anna Berger","anna@example.org","call back"],["Ben Okafor","ben@example.org",""]]}`
	segs := segmentsOf(t, "export.json", src)
	a, ok := find(segs, "anna@example.org")
	b, ok2 := find(segs, "ben@example.org")
	if !ok || !ok2 || a.field != "work_mail" || b.field != "work_mail" || a.kind != KindCell {
		t.Fatalf("cells are not under their column: %+v %+v", a, b)
	}
	if a.record == 0 || a.record == b.record {
		t.Errorf("every row is a record of its own: %d %d", a.record, b.record)
	}
	if n, _ := find(segs, "Anna Berger"); n.field != "full_name" || n.record != a.record {
		t.Errorf("the name is not in the row of the address: %+v", n)
	}
	if h, ok := find(segs, "Work mail"); !ok || h.kind != KindHeader {
		t.Errorf("the column names are headers: %+v", h)
	}
	// A list that is not a table keeps its paths.
	other := segmentsOf(t, "tags.json", `{"rows":[["a","b"]],"title":"x"}`)
	if s, _ := find(other, "a"); s.kind == KindCell {
		t.Errorf("rows without columns became cells: %+v", s)
	}
}

func TestJSONRecordsUnderAWrapperKey(t *testing.T) {
	segs := segmentsOf(t, "tickets.json", `{"tickets":[{"who":"anna@example.org","text":"hi"},{"who":"ben@example.org","text":"yo"}]}`)
	a, _ := find(segs, "anna@example.org")
	b, _ := find(segs, "ben@example.org")
	if a.record == 0 || a.record == b.record {
		t.Errorf("elements of a list under a key are records: %d %d", a.record, b.record)
	}
	if a.field != "tickets.who" || b.field != a.field {
		t.Errorf("field paths changed: %q %q", a.field, b.field)
	}
}

func TestJSONMapKeyedByPersonName(t *testing.T) {
	src := `{"Aarav Deshmukh":{"Tel":"+91 5261770710","Mail":"a@example.org"},"Anna Berger":{"Tel":"+49 30 23125870","Mail":"b@example.org"}}`
	segs := segmentsOf(t, "people.json", src)
	n, ok := find(segs, "Aarav Deshmukh")
	if !ok || n.field != "*" {
		t.Fatalf("the name is not content: %+v", n)
	}
	a, _ := find(segs, "a@example.org")
	b, _ := find(segs, "b@example.org")
	if a.field != b.field || a.field != "*.mail" || a.record != n.record {
		t.Errorf("records are not read by column: %+v %+v %+v", a, b, n)
	}
	// Keys that are written like identifiers or sentences are keys.
	plain := segmentsOf(t, "cfg.json", `{"server name":{"host":"h1"},"Db":{"host":"h2"},"Total of all Orders":{"host":"h3"}}`)
	for _, c := range []struct{ v, want string }{{"h1", "server_name.host"}, {"h2", "db.host"}, {"h3", "total_of_all_orders.host"}} {
		if s, _ := find(plain, c.v); s.field != c.want {
			t.Errorf("%s: field %q, want %q", c.v, s.field, c.want)
		}
	}
}

func TestLogLinesBeforeJSONAreNotJSON(t *testing.T) {
	log := "[2025-10-01 12:00:09] INFO token refreshed for ab12 jwt=x\n[2025-10-01 12:00:10] WARN retry\n"
	segs := segmentsOf(t, "service.log", log)
	if _, ok := find(segs, "2025"); ok {
		t.Fatalf("a bracketed timestamp was read as a JSON number: %+v", segs)
	}
	if len(segs) == 0 || segs[0].kind != KindText {
		t.Errorf("the log is text: %+v", segs)
	}
	for _, lead := range []string{"[node1] up\n[node2] up\n", "[true story] today\n", "[-5 degrees] cold\n"} {
		if got := segmentsOf(t, "x.txt", lead); len(got) == 0 || got[0].kind != KindText {
			t.Errorf("%q was not read as text: %+v", lead, got)
		}
	}
	// A real array still is one.
	if got := segmentsOf(t, "n.json", "[1, 2, 3]"); len(got) != 3 || got[0].kind != KindField {
		t.Errorf("a JSON array of numbers: %+v", got)
	}
}

func TestLogWithJSONEventsKeepsEveryLine(t *testing.T) {
	log := `{"t":"2025-10-01T00:00:01Z","who":"anna@example.org"}` + "\n" +
		"2025-10-01 13:00:00 INFO build healthy; contact Anna Berger\n" +
		`{"t":"2025-10-01T00:00:02Z","who":"ben@example.org"}` + "\n"
	segs := segmentsOf(t, "service.log", log)
	for _, want := range []string{"anna@example.org", "ben@example.org", "2025-10-01 13:00:00 INFO build healthy; contact Anna Berger"} {
		if _, ok := find(segs, want); !ok {
			t.Errorf("%q was lost: %+v", want, segs)
		}
	}
	if s, _ := find(segs, "ben@example.org"); s.kind != KindField || s.field != "who" {
		t.Errorf("the JSON event is not read as fields: %+v", s)
	}
}

func TestConfigLinesWithoutAssignmentAreText(t *testing.T) {
	src := "hostname edge-rtr-03\nenable password S3cret-Value\ninterface Loopback0\nsnmp-server contact ops\n"
	segs := segmentsOf(t, "router.cfg", src)
	if s, ok := find(segs, "enable password S3cret-Value"); !ok || s.kind != KindText || s.field != "" {
		t.Errorf("a command line is text, not a field named line: %+v", s)
	}
	if slices.ContainsFunc(segs, func(s seg) bool { return s.field == "line" }) {
		t.Errorf("a field named line remains: %+v", segs)
	}
}

func TestABrokenEventLineIsReadAndReportedAsPartial(t *testing.T) {
	status := func(src string) (Status, bool) {
		read := false
		res, err := Parse(context.Background(), "events.ndjson", bytes.NewReader([]byte(src)), DefaultLimits(), func(s Segment) error {
			read = read || bytes.Contains([]byte(s.Text), []byte("ben@example.org"))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.Status, read
	}
	good := `{"who":"anna@example.org"}` + "\n"
	if st, read := status(good + `{"who":"ben@example.org"` + "\n" + good); st != StatusPartial || !read {
		t.Errorf("a truncated event: status %s, read %v", st, read)
	}
	if st, read := status(good + "[12:00:00] retry for ben@example.org\n" + good); st == StatusPartial || !read {
		t.Errorf("a plain log line: status %s, read %v", st, read)
	}
}
