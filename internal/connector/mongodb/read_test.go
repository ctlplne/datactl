//go:build connectors

package mongodb

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
)

// scanner opens a session of an account that holds only the least-privilege
// role on one database and discovers one collection.
func scanner(t testing.TB, e *env, db, coll string, extra ...string) (connector.Session, connector.Object) {
	t.Helper()
	user, pw := e.scanUser(db)
	s := open(t, e.settings(user, append([]string{"databases", db}, extra...)...), pw)
	return s, mustFind(t, discoverAll(t, s, connector.Scope{}), db+"/"+coll)
}

func TestNestedDocumentsAreReadAsFlatRows(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "customers",
		bson.D{{Key: "_id", Value: 1}, {Key: "customer", Value: bson.D{{Key: "name", Value: "Nora Quill"}, {Key: "addresses", Value: bson.A{
			bson.D{{Key: "street", Value: "1 Test Lane"}}, bson.D{{Key: "street", Value: "2 Sample Road"}}}}}}, {Key: "age", Value: int32(41)}},
		bson.D{{Key: "_id", Value: 2}, {Key: "customer", Value: bson.D{{Key: "name", Value: "Omar Vance"}}}, {Key: "age", Value: "unknown"}, {Key: "nick", Value: nil}},
	)
	s, o := scanner(t, e, app, "customers")
	rows, st := readAll(t, s, o, connector.ReadPlan{Mode: "full"})
	if len(rows) != 2 || !st.Complete || st.Rows != 2 {
		t.Fatalf("rows %d stats %+v", len(rows), st)
	}
	if rows[0]["customer.addresses[].street"] != "1 Test Lane\n2 Sample Road" || rows[0]["customer.name"] != "Nora Quill" || rows[0]["age"] != "41" || rows[0]["_id"] != "1" {
		t.Errorf("row 0 = %v", rows[0])
	}
	if _, ok := rows[1]["nick"]; ok || rows[1]["age"] != "unknown" {
		t.Errorf("row 1 = %v", rows[1])
	}
	var ageType string
	for _, c := range o.Columns {
		if c.Name == "age" {
			ageType = c.Type
		}
	}
	if ageType != "int|string" {
		t.Errorf("mixed type column = %q", ageType)
	}
	// Without plan.Columns the connector finds the columns itself.
	var n int
	stats, err := s.(connector.TableReader).ReadTable(context.Background(), o.Ref, connector.ReadPlan{Mode: "full"}, func(connector.Row) error { n++; return nil })
	if err != nil || n != 2 || !stats.Complete {
		t.Errorf("read without columns: %d rows %+v %v", n, stats, err)
	}
}

func mixedKeyDocs(n int) []any {
	docs := make([]any, 0, n)
	for i := range n {
		var id any
		switch i % 4 {
		case 0:
			id = int32(i)
		case 1:
			id = fmt.Sprintf("key-%06d", i)
		case 2:
			id = float64(i) + 0.5
		default:
			id = bson.D{{Key: "a", Value: int32(i)}}
		}
		docs = append(docs, bson.D{{Key: "_id", Value: id}, {Key: "n", Value: int32(i)}, {Key: "pad", Value: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}})
	}
	return docs
}

func TestACompleteReadPagesByKeyAcrossMixedKeyTypesAndResumes(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	const total = 3500
	e.insert(app, "mixed", mixedKeyDocs(total)...)
	s, o := scanner(t, e, app, "mixed")

	seen := map[string]int{}
	collect := func(rows []map[string]string) {
		for _, r := range rows {
			seen[r["n"]]++
		}
	}
	rows, st := readAll(t, s, o, connector.ReadPlan{Mode: "full"})
	collect(rows)
	if len(rows) != total || !st.Complete || st.Resume == "" || !strings.Contains(st.Method, "resumable") {
		t.Fatalf("rows %d stats %+v", len(rows), st)
	}
	for n, c := range seen {
		if c != 1 {
			t.Fatalf("document %s was read %d times", n, c)
		}
	}

	// Stop after 1234 rows, then continue from the token: nothing missing, nothing twice.
	seen = map[string]int{}
	rows, st1 := readAll(t, s, o, connector.ReadPlan{Mode: "full", MaxRows: 1234})
	collect(rows)
	if len(rows) != 1234 || st1.Complete || st1.Resume == "" {
		t.Fatalf("first part: %d rows %+v", len(rows), st1)
	}
	rows, st2 := readAll(t, s, o, connector.ReadPlan{Mode: "full", Since: st1.Resume})
	collect(rows)
	if !st2.Complete || len(rows) != total-1234 {
		t.Fatalf("second part: %d rows %+v", len(rows), st2)
	}
	if len(seen) != total {
		t.Errorf("%d distinct documents, want %d", len(seen), total)
	}
	for n, c := range seen {
		if c != 1 {
			t.Fatalf("document %s was read %d times", n, c)
		}
	}
	// A token of another collection is ignored with a note, never trusted.
	e.insert(app, "other", bson.D{{Key: "_id", Value: 1}, {Key: "n", Value: 1}})
	s2, o2 := scanner(t, e, app, "other")
	rows, st3 := readAll(t, s2, o2, connector.ReadPlan{Mode: "full", Since: st1.Resume})
	if len(rows) != 1 || !strings.Contains(st3.Note, "ignored") {
		t.Errorf("foreign token: %d rows, note %q", len(rows), st3.Note)
	}
	if _, _, err := tryRead(s, o, connector.ReadPlan{Mode: "full", Since: "nonsense"}); err == nil {
		t.Error("a token that is not one was accepted")
	}
}

func TestASampleRepresentsTheCollectionAndSaysWhatItCovers(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	const total = 6000
	docs := make([]any, total)
	for i := range docs {
		docs[i] = bson.D{{Key: "_id", Value: int32(i)}, {Key: "bucket", Value: int32(i * 10 / total)}}
	}
	e.insert(app, "big", docs...)
	e.insert(app, "small", docs[:50]...)
	s, o := scanner(t, e, app, "big")
	rows, st := readAll(t, s, o, connector.ReadPlan{Mode: "sample", MaxRows: 500})
	if len(rows) != 500 || st.Complete || !strings.Contains(st.Method, "$sample") || !strings.Contains(st.Note, "random sample") {
		t.Fatalf("rows %d stats %+v", len(rows), st)
	}
	ids, buckets := map[string]bool{}, map[string]int{}
	for _, r := range rows {
		ids[r["_id"]] = true
		buckets[r["bucket"]]++
	}
	if len(ids) != 500 {
		t.Errorf("the sample holds duplicates: %d distinct", len(ids))
	}
	// A uniform sample of 500 from ten equal buckets: each holds about 50.
	for b := range 10 {
		if c := buckets[fmt.Sprint(b)]; c < 20 || c > 85 {
			t.Errorf("bucket %d has %d of 500 sampled documents; the sample is not spread over the collection", b, c)
		}
	}
	// A collection no larger than the sample is read completely and is called complete.
	s2, o2 := scanner(t, e, app, "small")
	rows, st = readAll(t, s2, o2, connector.ReadPlan{Mode: "sample", MaxRows: 500})
	if len(rows) != 50 || !st.Complete {
		t.Errorf("small: %d rows %+v", len(rows), st)
	}
	// The byte limit stops a read and says so.
	_, st = readAll(t, s, o, connector.ReadPlan{Mode: "full", MaxBytes: 10_000})
	if st.Complete || !strings.Contains(st.Note, "stopped") || st.Rows == 0 || st.Rows > 400 {
		t.Errorf("byte limit: %+v", st)
	}
}

func TestACompleteReadSeesInsertsAheadAndDeletesAheadAndSaysWhatItMisses(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	docs := make([]any, 4000)
	for i := range docs {
		docs[i] = bson.D{{Key: "_id", Value: int32(i * 2)}, {Key: "n", Value: int32(i)}}
	}
	e.insert(app, "live", docs...)
	s, o := scanner(t, e, app, "live")
	coll := e.root.Database(app).Collection("live")
	seen := map[string]int{}
	var count int
	stats, err := s.(connector.TableReader).ReadTable(context.Background(), o.Ref, connector.ReadPlan{Mode: "full", Columns: []string{"_id", "n"}}, func(r connector.Row) error {
		count++
		seen[*r.Values[0]]++
		if count == 1500 {
			// While the read is in progress: delete documents ahead, insert ahead and behind.
			var del bson.A
			for i := 2500; i < 2600; i++ {
				del = append(del, int32(i*2))
			}
			if _, err := coll.DeleteMany(context.Background(), bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: del}}}}); err != nil {
				t.Error(err)
			}
			ahead := []any{bson.D{{Key: "_id", Value: int32(100001)}, {Key: "n", Value: -1}}, bson.D{{Key: "_id", Value: int32(100003)}, {Key: "n", Value: -1}}}
			behind := []any{bson.D{{Key: "_id", Value: int32(-7)}, {Key: "n", Value: -2}}}
			if _, err := coll.InsertMany(context.Background(), append(ahead, behind...)); err != nil {
				t.Error(err)
			}
		}
		return nil
	})
	if err != nil || !stats.Complete {
		t.Fatalf("stats %+v err %v", stats, err)
	}
	for id, c := range seen {
		if c != 1 {
			t.Fatalf("_id %s was read %d times", id, c)
		}
	}
	missingStable := 0
	for i := range 4000 {
		id := fmt.Sprint(i * 2)
		deleted := i >= 2500 && i < 2600
		switch {
		case deleted && seen[id] != 0:
			t.Errorf("_id %s was deleted before the read reached it and was still emitted", id)
		case !deleted && seen[id] != 1:
			missingStable++
		}
	}
	if missingStable != 0 {
		t.Errorf("%d documents that existed throughout were not read", missingStable)
	}
	if seen["100001"] != 1 || seen["100003"] != 1 {
		t.Error("documents inserted ahead of the read were not read")
	}
	if seen["-7"] != 0 {
		t.Error("a document inserted behind the read position cannot be emitted by a paged read; the documented limit changed")
	}
}

func TestEncryptedBinaryAndHostileValuesAreReportedNeverClean(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	cipher := "ciphertext-looks-like-card-4111111111111111"
	bad := "caf\xe9 is not utf-8"
	e.insert(app, "vault",
		bson.D{{Key: "_id", Value: 1}, {Key: "ssn", Value: bson.Binary{Subtype: bson.TypeBinaryEncrypted, Data: []byte(cipher)}}, {Key: "photo", Value: bson.Binary{Subtype: 0, Data: []byte("\x89PNG....")}},
			{Key: "note", Value: bad}, {Key: "id", Value: bson.Binary{Subtype: bson.TypeBinaryUUID, Data: []byte("0123456789abcdef")}}},
		bson.D{{Key: "_id", Value: 2}, {Key: "ssn", Value: bson.Binary{Subtype: bson.TypeBinaryEncrypted, Data: []byte(cipher)}}, {Key: "note", Value: "plain"}},
	)
	s, o := scanner(t, e, app, "vault")
	byName := map[string]connector.Column{}
	for _, c := range o.Columns {
		byName[c.Name] = c
	}
	if byName["ssn"].Type != "encrypted" || byName["ssn"].Masked == "" || byName["photo"].Type != "binary" || byName["photo"].Masked == "" || byName["id"].Type != "uuid" {
		t.Errorf("columns = %+v", o.Columns)
	}
	if !strings.Contains(o.Protection["field_level_encryption"], "ssn") {
		t.Errorf("protection = %v", o.Protection)
	}
	rows, st := readAll(t, s, o, connector.ReadPlan{Mode: "full"})
	for _, r := range rows {
		for k, v := range r {
			if strings.Contains(v, "ciphertext") || strings.Contains(v, "PNG") {
				t.Errorf("a value that must not be read as text reached column %s", k)
			}
		}
		if _, ok := r["ssn"]; ok {
			t.Error("ssn has a value")
		}
	}
	if !strings.Contains(st.Note, "3 encrypted values were not read") && !strings.Contains(st.Note, "2 encrypted values were not read") {
		t.Errorf("note = %q", st.Note)
	}
	if !strings.Contains(st.Note, "1 binary values") {
		t.Errorf("note = %q", st.Note)
	}
	if strings.Contains(st.Note, cipher) {
		t.Error("the note quotes a value")
	}
	if !strings.Contains(rows[0]["note"], "caf") || !strings.Contains(rows[0]["note"], "�") || !strings.Contains(st.Note, "not valid UTF-8") {
		t.Errorf("invalid UTF-8: %q note %q", rows[0]["note"], st.Note)
	}
}

func TestFieldsOutsideTheDiscoveredColumnsMakeTheReadIncomplete(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	docs := make([]any, 0, 700)
	for i := range 700 {
		d := bson.D{{Key: "_id", Value: int32(i)}, {Key: "a", Value: "x"}}
		if i == 650 {
			d = append(d, bson.E{Key: "rare", Value: "a field that only one document has"})
		}
		docs = append(docs, d)
	}
	e.insert(app, "sparse", docs...)
	// Discovery looks at the newest 50 documents too, so 650 is seen: use a narrow schema budget and a document in the middle.
	s, o := scanner(t, e, app, "sparse", "schema_documents", "100")
	hasRare := slices.ContainsFunc(o.Columns, func(c connector.Column) bool { return c.Name == "rare" })
	_, st := readAll(t, s, o, connector.ReadPlan{Mode: "full"})
	if hasRare {
		if !st.Complete {
			t.Errorf("every field is a column, the read is complete: %+v", st)
		}
		return
	}
	if st.Complete || !strings.Contains(st.Note, "not columns") {
		t.Errorf("an unseen field must make the read incomplete: %+v", st)
	}
	if !strings.Contains(o.Attributes["schema"], "sampled") {
		t.Errorf("schema = %q", o.Attributes["schema"])
	}
}

func TestAVeryLargeDocumentIsReadWithBoundedMemory(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	big := strings.Repeat("0123456789abcdef", 900_000) // 14.4 MB, near the document limit
	e.insert(app, "huge", bson.D{{Key: "_id", Value: 1}, {Key: "payload", Value: big}, {Key: "small", Value: "kept"}})
	e.insert(app, "huge", bson.D{{Key: "_id", Value: 2}, {Key: "small", Value: "second"}})
	s, o := scanner(t, e, app, "huge")
	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak.Load() {
					peak.Store(m.HeapInuse)
				}
			}
		}
	}()
	runtime.GC()
	rows, st := readAll(t, s, o, connector.ReadPlan{Mode: "full"})
	close(stop)
	if len(rows) != 2 || rows[0]["small"] != "kept" {
		t.Fatalf("rows = %d", len(rows))
	}
	if len(rows[0]["payload"]) != maxCellText || !strings.Contains(st.Note, "cut at 256 KiB") {
		t.Errorf("payload %d bytes, note %q", len(rows[0]["payload"]), st.Note)
	}
	if mb := peak.Load() >> 20; mb > 150 {
		t.Errorf("heap in use peaked at %d MiB reading a 14 MiB document", mb)
	} else {
		t.Logf("peak heap in use while reading a 14 MiB document: %d MiB", mb)
	}
}

func TestViewsTimeSeriesAndCappedCollectionsAreRead(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "people", bson.D{{Key: "_id", Value: 1}, {Key: "name", Value: "Nora Quill"}, {Key: "ssn", Value: "078-05-1120"}}, bson.D{{Key: "_id", Value: 2}, {Key: "name", Value: "Omar Vance"}, {Key: "ssn", Value: "219-09-9999"}})
	e.run(app, bson.D{{Key: "create", Value: "names"}, {Key: "viewOn", Value: "people"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$project", Value: bson.D{{Key: "name", Value: 1}}}}}}})
	e.run(app, bson.D{{Key: "create", Value: "log"}, {Key: "capped", Value: true}, {Key: "size", Value: 100000}})
	e.insert(app, "log", bson.D{{Key: "msg", Value: "one"}}, bson.D{{Key: "msg", Value: "two"}})
	e.run(app, bson.D{{Key: "create", Value: "metrics"}, {Key: "timeseries", Value: bson.D{{Key: "timeField", Value: "t"}}}})
	e.insert(app, "metrics", bson.D{{Key: "t", Value: time.Now()}, {Key: "v", Value: 1.5}}, bson.D{{Key: "t", Value: time.Now()}, {Key: "v", Value: 2.5}})
	user, pw := e.scanUser(app)
	s := open(t, e.settings(user, "databases", app), pw)
	objs := discoverAll(t, s, connector.Scope{})
	v := mustFind(t, objs, app+"/names")
	rows, st := readAll(t, s, v, connector.ReadPlan{Mode: "full"})
	if len(rows) != 2 || st.Resume != "" || !strings.Contains(st.Method, "not resumable") || !st.Complete {
		t.Errorf("view: %d rows %+v", len(rows), st)
	}
	for _, r := range rows {
		if _, ok := r["ssn"]; ok {
			t.Error("the view exposed a field it projects away")
		}
	}
	rows, st = readAll(t, s, mustFind(t, objs, app+"/log"), connector.ReadPlan{Mode: "full"})
	if len(rows) != 2 || !st.Complete {
		t.Errorf("capped: %d rows %+v", len(rows), st)
	}
	rows, st = readAll(t, s, mustFind(t, objs, app+"/metrics"), connector.ReadPlan{Mode: "full"})
	if len(rows) != 2 || !st.Complete || st.Resume != "" {
		t.Errorf("timeseries: %d rows %+v", len(rows), st)
	}
}

func TestACallerErrorEndsTheReadAndIsReturnedAsIs(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", mixedKeyDocs(50)...)
	s, o := scanner(t, e, app, "c")
	boom := fmt.Errorf("stop here")
	_, err := s.(connector.TableReader).ReadTable(context.Background(), o.Ref, connector.ReadPlan{Mode: "full", Columns: []string{"n"}}, func(connector.Row) error { return boom })
	if !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.(connector.TableReader).ReadTable(ctx, o.Ref, connector.ReadPlan{Mode: "full"}, func(connector.Row) error { return nil }); err == nil {
		t.Error("a cancelled context did not stop the read")
	}
}
