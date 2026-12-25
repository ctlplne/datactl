package activity

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func relations(sql string, d dialect) string {
	st := readStatement(sql, d)
	out := st.verb + ":"
	for _, r := range st.relations {
		if r.schema != "" {
			out += r.schema + "."
		}
		out += r.name + ","
	}
	if st.leaves {
		out += "leaves"
	}
	return out
}

// The expected relations are written here by hand, not derived from the reader.
func TestStatementsGiveRelationsAndNeverValues(t *testing.T) {
	for _, c := range []struct {
		sql  string
		d    dialect
		want string
	}{
		{"SELECT * FROM public.customers WHERE email = 'x@example.test'", dialectPostgres, "SELECT:public.customers,"},
		{`select c.name from Customers c join "Order Items" as i on i.c = c.id`, dialectPostgres, "SELECT:customers,Order Items,"},
		{"SELECT 1 FROM a x, b y, c WHERE z", dialectPostgres, "SELECT:a,b,c,"},
		{"SELECT * FROM generate_series(1,3)", dialectPostgres, "SELECT:"},
		{"/* from secret_a /* nested */ from secret_b */ select * from t -- from secret_c\n", dialectPostgres, "SELECT:t,"},
		{"SELECT 'from secret_d', E'it\\'s from secret_e', $q$ from secret_f $q$, $$from secret_g$$ FROM t WHERE a=$1", dialectPostgres, "SELECT:t,"},
		{"INSERT INTO t (a, b) VALUES ('from s', 2)", dialectPostgres, "INSERT:t,"},
		{"UPDATE ONLY hr.salaries SET amount = 1", dialectPostgres, "UPDATE:hr.salaries,"},
		{"DELETE FROM t WHERE x", dialectPostgres, "DELETE:t,"},
		{"TRUNCATE TABLE a, b", dialectPostgres, "TRUNCATE:a,b,"},
		{"COPY public.customers TO STDOUT", dialectPostgres, "COPY:public.customers,leaves"},
		{"COPY public.customers FROM STDIN", dialectPostgres, "COPY:public.customers,"},
		{"COPY (SELECT * FROM customers) TO '/tmp/x'", dialectPostgres, "COPY:customers,leaves"},
		{"GRANT SELECT ON public.customers TO bob", dialectPostgres, "GRANT:public.customers,"},
		{"select * from `shop`.`orders` where note = \"from secret_h\" # from secret_i", dialectMySQL, "SELECT:shop.orders,"},
		{"SELECT * FROM t INTO OUTFILE '/tmp/dump'", dialectMySQL, "SELECT:t,leaves"},
		{"select 'a\\'from secret_j' from t", dialectMySQL, "SELECT:t,"},
		{"select 'unterminated from secret_k", dialectPostgres, "SELECT:"},
	} {
		if got := relations(c.sql, c.d); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.sql, got, c.want)
		}
	}
}

func TestSplitterKeepsWholeRecordsAndSkipsHostileOnes(t *testing.T) {
	long := strings.Repeat("x", MaxRecord+10)
	deep := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	for _, c := range []struct {
		name string
		mode framing
		in   string
		want []string // the record, or !problem
		rest int      // bytes of an unfinished record left for later
	}{
		{"lines", frameLines, "a\nbb\nhalf", []string{"a", "bb"}, 4},
		{"huge line", frameLines, "a\n" + long + "\nb\n", []string{"a", "!too_large", "b"}, 0},
		{"wrong encoding", frameLines, "a\n\xff\xfe\n", []string{"a", "!wrong_encoding"}, 0},
		{"csv with breaks", frameCSV, "1,\"two\nlines\"\n2,b\n3,\"open", []string{"1,\"two\nlines\"", "2,b"}, 7},
		{"objects in an array", frameJSON, "[\n{\"a\":\"}{\"},\n{\"b\":1}\n]\n{\"c\":", []string{`{"a":"}{"}`, `{"b":1}`}, 8},
		{"deep", frameJSON, "{\"a\":" + deep + "}\n{}\n", []string{"!too_deep", "{}"}, 0},
		{"junk and broken string", frameJSON, "garbage\n{\"a\":\"x\n{}\n", []string{"!malformed", "!malformed", "{}"}, 0},
		{"huge object", frameJSON, `{"a":"` + long + `"}{}`, []string{"!too_large", "{}"}, 0},
	} {
		sp := newSplitter(strings.NewReader(c.in), c.mode, 0, false)
		var got []string
		var end int64
		for {
			rec, err := sp.next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(c.name, err)
			}
			end = rec.end
			if rec.problem != "" {
				got = append(got, "!"+string(rec.problem))
			} else {
				got = append(got, string(rec.data))
			}
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if left := len(c.in) - int(end); left != c.rest && (c.mode != frameJSON || left > c.rest+1) {
			t.Errorf("%s: %d bytes left, want %d", c.name, left, c.rest)
		}
	}
}

func FuzzParsers(f *testing.F) {
	for _, s := range []string{`2026-01-02 03:04:05.000 UTC,"u","d",1,"h:1",s,1,"SELECT",2026-01-02 03:04:05 UTC,1/1,0,LOG,00000,"AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.t,""select 1"",<not logged>",,,,,,,,,"app"`,
		`{"audit_record":{"name":"Query","record":"1","timestamp":"2026-01-02T03:04:05","sqltext":"select * from t","user":"u[u]","db":"d"}}`,
		`20260102 03:04:05,h,u,1.2.3.4,1,2,QUERY,d,'select * from t',0`,
		`o b [06/Feb/2026:00:00:38 +0000] 1.1.1.1 arn:aws:iam::1:user/a R REST.GET.OBJECT k "GET /b/k HTTP/1.1" 200 - 10 10 1 1 "-" "ua" -`,
		`{"eventTime":"2026-01-02T03:04:05Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","eventID":"e"}`,
		`{"id":"1","time":"2026-01-02T03:04:05Z","actor":{"name":"a"},"action":"read","outcome":"success","object":{}}`,
		`{"class_uid":6005,"activity_id":1,"time":1,"metadata":{"uid":"1"},"actor":{"user":{"name":"a"}}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxRecord {
			return
		}
		for _, k := range []string{FeedPostgresCSV, FeedPostgresJSON, FeedMySQLJSON, FeedMariaDB, FeedS3Access, FeedCloudTrail, FeedImportDatactl, FeedImportOCSF} {
			_, err := (FeedSettings{}).parser(k)(b)
			var p RecordProblem
			if err != nil && (!errors.As(err, &p) || strings.Contains(err.Error(), string(b)) && len(b) > 12) {
				t.Fatalf("%s: the error must be a fixed code: %v", k, err)
			}
		}
		sp := newSplitter(bytes.NewReader(b), frameJSON, 0, true)
		for {
			if _, err := sp.next(); err != nil {
				break
			}
		}
		readStatement(string(b), dialectPostgres)
		readStatement(string(b), dialectMySQL)
	})
}
