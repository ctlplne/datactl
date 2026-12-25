package parse

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func avroFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "avro", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestAvroCodecs reads files written by another implementation.
func TestAvroCodecs(t *testing.T) {
	for _, codec := range []string{"null", "deflate", "snappy", "zstandard", "bzip2", "xz"} {
		t.Run(codec, func(t *testing.T) {
			p := parseBytes(t, "people.avro", avroFile(t, "people-"+codec+".avro"))
			if p.res.Status != StatusComplete || p.res.MediaType != "application/avro" || p.res.Properties["rows"] != "40" {
				t.Fatalf("status %s media %s properties %v %v", p.res.Status, p.res.MediaType, p.res.Properties, p.res.Reasons)
			}
			for _, c := range []struct{ field, text string }{
				{"full_name", "Person 40"}, {"nick", "nick2"}, {"born", "1980-02-02"}, {"seen_at", "2025-10-01T09:00:01Z"}, {"balance", "-1.05"}, {"balance", "-40.05"},
				{"score", "1.5"}, {"level", "GOLD"}, {"address.city", "Oslo"}, {"previous.city", "Lyon"}, {"phones", "555-0102"}, {"contacts.backup", "home"},
				// an address that indexes a map is content, not a field name
				{"contacts.*", "person7@customer.example"}, {"contacts.*", "work"},
			} {
				if !p.has(KindCell, c.field, c.text) {
					t.Errorf("missing %s=%s", c.field, c.text)
				}
			}
			for field, n := range map[string]int{"nick": 20, "previous.city": 13, "digest": 0, "active": 0} {
				if got := len(p.find(KindCell, field)); got != n {
					t.Errorf("%s has %d values, want %d", field, got, n)
				}
			}
		})
	}
	p := parseBytes(t, "chain.avro", avroFile(t, "chain-apache.avro"))
	if p.res.Status != StatusComplete || !p.has(KindCell, "next.next.label", "third") {
		t.Errorf("a schema that refers to itself: %s %v %+v", p.res.Status, p.res.Reasons, p.segs)
	}
}

// container builds a file around a schema and one block.
func container(schema string, count, size int64, data []byte) []byte {
	var b bytes.Buffer
	long := func(n int64) {
		u := uint64(n)<<1 ^ uint64(n>>63) //nolint:gosec // zigzag encoding
		for u >= 0x80 {
			b.WriteByte(byte(u) | 0x80)
			u >>= 7
		}
		b.WriteByte(byte(u))
	}
	b.WriteString("Obj\x01")
	long(1)
	long(11)
	b.WriteString("avro.schema")
	long(int64(len(schema)))
	b.WriteString(schema)
	long(0)
	b.WriteString("0123456789abcdef")
	long(count)
	long(size)
	b.Write(data)
	b.WriteString("0123456789abcdef")
	return b.Bytes()
}

// TestAvroHostileCounts replays the published attacks on Avro readers: counts
// and sizes that promise far more than the file holds.
func TestAvroHostileCounts(t *testing.T) {
	huge := []byte{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}  // MaxInt64
	least := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01} // MinInt64
	over := bytes.Repeat([]byte{0xff}, 11)
	list := `{"type":"array","items":"%"}`
	for name, data := range map[string][]byte{
		"array of nulls without end":   container(strings.Replace(list, "%", "null", 1), 1, 10, huge),
		"map without end":              container(`{"type":"map","values":"null"}`, 1, 10, huge),
		"records without size":         container(`{"type":"record","name":"E","fields":[]}`, 1<<62, 0, nil),
		"negative count of the least":  container(strings.Replace(list, "%", "string", 1), 1, 10, least),
		"string longer than the file":  container(`"string"`, 1, 10, huge),
		"number of more than 64 bits":  container(`"long"`, 1, 11, over),
		"block larger than the file":   container(`"string"`, 1, 1<<40, nil),
		"negative block size":          container(`"string"`, 1, -5, nil),
		"negative object count":        container(`"string"`, -1, 0, nil),
		"union option that is missing": container(`["null","string"]`, 1, 1, []byte{8}),
		"schema that is only itself":   container(`{"type":"record","name":"A","fields":[{"name":"a","type":"A"}]}`, 1, 0, nil),
		"unknown type":                 container(`"strin"`, 1, 0, nil),
		"nested without end":           container(strings.Repeat(`{"type":"array","items":`, 5000)+`"null"`+strings.Repeat("}", 5000), 1, 0, nil),
	} {
		t.Run(name, func(t *testing.T) {
			begin := time.Now()
			p := parseBytes(t, "x.avro", data)
			if d := time.Since(begin); d > 20*time.Second {
				t.Errorf("took %s", d)
			}
			if p.res.Status == StatusComplete {
				t.Errorf("a damaged file was reported as complete")
			}
		})
	}
	cut := avroFile(t, "people-deflate.avro")
	if p := parseBytes(t, "x.avro", cut[:len(cut)-20]); p.res.Status != StatusPartial || !p.has(KindCell, "full_name", "Person 1") {
		t.Errorf("a truncated file: %s, %d segments", p.res.Status, len(p.segs))
	}
}

// TestKeysThatAreValues checks that a value used as a key is classified as
// content and never becomes part of a stored field name.
func TestKeysThatAreValues(t *testing.T) {
	for name, src := range map[string]string{
		"a.json": `{"accounts":{"nora.lind@customer.example":{"plan":"gold"},"+49 30 23125 001":{"plan":"basic"}},"status":"ok"}`,
		"a.yaml": "accounts:\n  nora.lind@customer.example:\n    plan: gold\n  \"+49 30 23125 001\":\n    plan: basic\nstatus: ok\n",
		"a.ini":  "[accounts]\nnora.lind@customer.example = gold\n+49 30 23125 001 = basic\nstatus = ok\n",
	} {
		p := parseBytes(t, name, []byte(src))
		found := false
		for _, s := range p.segs {
			if strings.Contains(s.Field, "nora") || strings.Contains(s.Field, "23125") {
				t.Errorf("%s: the field path %q holds a value", name, s.Field)
			}
			found = found || strings.HasPrefix(s.Field, "accounts.*") && s.Text == "nora.lind@customer.example"
		}
		if !found {
			t.Errorf("%s: the key was not classified as content: %+v", name, p.segs)
		}
	}
	p := parseBytes(t, "a.csv", []byte("name,nora.lind@customer.example,plan\nJonas,yes,gold\nPriya,no,basic\n"))
	for _, s := range p.segs {
		if strings.Contains(s.Field, "nora") {
			t.Errorf("the column name %q holds a value", s.Field)
		}
	}
}
