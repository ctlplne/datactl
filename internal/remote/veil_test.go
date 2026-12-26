package remote

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/reader"
)

func veil(t *testing.T) *Veil {
	t.Helper()
	k, _ := crypto.GenerateKey()
	return NewVeil(k)
}

// filler puts a text of its own into every text that a structure can hold.
type filler struct {
	text func(path string) string
	put  map[string]string // text to the field that holds it
}

func (f *filler) fill(v reflect.Value, path string) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		f.fill(v.Elem(), path)
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
			return
		}
		for i := range v.NumField() {
			f.fill(v.Field(i), strings.TrimPrefix(path+"."+v.Type().Field(i).Name, "."))
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			s := f.text(path)
			f.put[s] = path
			v.SetBytes([]byte(s))
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		f.fill(v.Index(0), path)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		f.fill(k, path+"[key]")
		f.fill(e, path+"[value]")
		v.SetMapIndex(k, e)
	case reflect.Interface:
		s := f.text(path)
		f.put[s] = path
		v.Set(reflect.ValueOf(s))
	case reflect.String:
		s := f.text(path)
		f.put[s] = path
		v.SetString(s)
	case reflect.Int, reflect.Int64:
		v.SetInt(7)
	case reflect.Float64:
		v.SetFloat(0.5)
	case reflect.Bool:
		v.SetBool(true)
	}
}

// line is an answer as it goes over the line, without escapes that would hide a
// name from this test.
func line(t *testing.T, f Frame) string {
	t.Helper()
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(f); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// holds looks for a text, also where bytes are sent as base64.
func holds(raw, s string) bool {
	return strings.Contains(raw, s) || strings.Contains(raw, base64.StdEncoding.EncodeToString([]byte(s)))
}

// leaves fills every field of an answer and returns the ones whose text is still
// there after the veil.
func leaves(t *testing.T, kind string, text func(path string) string) []string {
	t.Helper()
	v := veil(t)
	f := &filler{text: text, put: map[string]string{}}
	var frame Frame
	f.fill(reflect.ValueOf(&frame).Elem(), "")
	raw := line(t, frame)
	for s, path := range f.put {
		if !holds(raw, s) {
			t.Errorf("%s is not sent at all: the test would not notice it", path)
		}
	}
	frame.Found[0].Report.Findings[0].Class = "personal.email"
	if err := v.Frame(&frame, Source{Kind: kind}, []reader.Item{{ID: frame.Found[0].ID}}); err != nil {
		t.Fatal(err)
	}
	raw = line(t, frame)
	var out []string
	for s, path := range f.put {
		if holds(raw, s) {
			out = append(out, path)
		}
	}
	slices.Sort(out)
	return out
}

// TestEveryFieldThatLeavesOpenIsNamed fills every field of an answer with a word
// that could be a word of datactl. What still reads the same after the veil is
// the list of fields that leave a site open. A new field of a connector shows up
// here, sealed or not, before anybody finds it in a database.
func TestEveryFieldThatLeavesOpenIsNamed(t *testing.T) {
	n := 0
	got := leaves(t, "files", func(string) string { n++; return fmt.Sprintf("word_%04d_x", n) })
	want := []string{
		"Worker", // this process, made at its start
		"Changes.Kind", "Changes.Object.Kind", "Changes.Object.State", "Changes.Object.Attributes[key]", "Changes.Object.Protection[key]",
		"Objects.Kind", "Objects.State", "Objects.Attributes[key]", "Objects.Protection[key]",
		"Facts.Principal.Kind", "Facts.Principal.Attributes[key]", "Facts.Membership.Attributes[key]",
		"Facts.Grant.Actions", "Facts.Grant.Effect", "Facts.Grant.Attributes[key]",
		"Uses.Action", "Uses.Outcome", "Uses.Attributes[key]", "Labels.Source",
		"Found.ID", // of datactl
		"Found.State", "Found.Reason", "Found.Detail[key]", "Found.Engine",
		"Found.Report.Possible[key]", "Found.Report.Engine", "Found.Report.Findings.Tier", "Found.Report.Findings.State", "Found.Report.Findings.Detectors",
		"Found.Report.Findings.Signals.Kind", "Found.Report.Findings.Contrary.Kind",
		"End.Engine", "End.Check.Properties[key]", "End.Failure.Kind", "End.Failure.Code",
	}
	slices.Sort(want)
	for _, p := range got {
		if !slices.Contains(want, p) {
			t.Errorf("%s leaves the site as it is", p)
		}
	}
	for _, p := range want {
		if !slices.Contains(got, p) {
			t.Errorf("%s is listed as open and is sealed or missing", p)
		}
	}
}

// No text that looks like a name gets through anywhere, whatever field a
// connector puts it into.
func TestNoNameLeavesInAnyField(t *testing.T) {
	for i, shape := range []string{"Ilse Brandtner %04d", "/srv/Personal %04d/list.csv", "ilse.%04d@firma.example", "Müller&Co %04d", "PAYROLL%04d", "10.20.30.%04d x"} {
		n := 0
		got := leaves(t, "postgres", func(string) string { n++; return fmt.Sprintf(shape, 100*i+n) })
		// The words that this server and this worker made themselves.
		for _, p := range got {
			if !slices.Contains([]string{"Worker", "Found.ID", "Found.Engine", "End.Engine", "Found.Report.Engine", "Found.Report.Findings.Detectors", "Found.Report.Findings.Tier", "Found.Report.Findings.State", "End.Failure.Kind", "End.Failure.Code"}, p) {
				t.Errorf("%q gets through in %s", shape, p)
			}
		}
	}
}

// What a step sends back opens to what the source knows, and only with the key
// of the site.
func TestASealedObjectIsFoundAgain(t *testing.T) {
	v, other := veil(t), veil(t)
	o := connector.Object{Ref: connector.Ref{Namespace: "/srv/share", ID: "66306:1048", Path: "HR/2026/Liste Ärzte.csv", Revision: "17:3"}, Parent: "66306:7", Kind: "file", Name: "Liste Ärzte.csv", State: "present",
		Columns: []connector.Column{{Name: "e_mail", Type: "character varying(200)"}, {Name: "mood", Type: "hr.mood"}}}
	f := Frame{Objects: []connector.Object{o}, Cursor: `{"root":"/srv/share","at":"HR"}`}
	if err := v.Frame(&f, Source{Kind: "files"}, nil); err != nil {
		t.Fatal(err)
	}
	s := f.Objects[0]
	if n := strings.Count(s.Ref.Path, "/"); n != 2 || s.Name != s.Ref.Path[strings.LastIndex(s.Ref.Path, "/")+1:] || s.Columns[0].Type != "character varying(200)" || !strings.HasPrefix(s.Columns[1].Type, crypto.SealMark) {
		t.Fatalf("%+v", s)
	}
	call := func() *Call {
		return &Call{Method: MethodInspect, Source: Source{Kind: "files"}, Args: Args{Cursor: f.Cursor, Objects: []connector.Ref{s.Ref},
			Items: []reader.Item{{ID: "obj_1", Ref: s.Ref, Name: s.Name, Columns: slices.Clone(s.Columns), Revision: s.Ref.Revision}}}}
	}
	c := call()
	if err := v.Open(c); err != nil {
		t.Fatal(err)
	}
	it := c.Args.Items[0]
	if it.Ref != o.Ref || it.Name != o.Name || !reflect.DeepEqual(it.Columns, o.Columns) || it.Revision != o.Ref.Revision || c.Args.Objects[0] != o.Ref || c.Args.Cursor != `{"root":"/srv/share","at":"HR"}` {
		t.Errorf("came back as %+v", c.Args)
	}
	if err := other.Open(call()); err == nil {
		t.Error("another key opens a step")
	}
	c = call()
	c.Method = MethodChangeApply
	if err := v.Open(c); err == nil {
		t.Error("a change is taken on")
	}
	c = call()
	c.Source.Kind = "s3"
	if err := v.Open(c); err == nil {
		t.Error("a kind of source whose rules read names is taken on")
	}
	// A clear name where a seal should be: the server does not get to point at
	// things that the site never showed it.
	c = call()
	c.Args.Items[0].Ref.ID = "66306:2"
	if err := v.Open(c); err == nil {
		t.Error("the server may name an object that it was never told of")
	}
}

// Whoever holds the key reads the inventory again, long names included.
func TestSealsFitWhereTheyAreStored(t *testing.T) {
	v := veil(t)
	for _, limit := range []int{150, 200, 300, 320, 500, 1000, 2000, 4000} {
		n := room(limit)
		for _, l := range []int{1, n - 1, n, n + 1, 3 * limit} {
			s := v.name(strings.Repeat("ä", l)[:l], limit)
			if len(s) > limit {
				t.Fatalf("a name of %d bytes needs %d characters and has %d", l, len(s), limit)
			}
			if got := v.Reveal(s, nil); l <= n && got != strings.Repeat("ä", l)[:l] || l > n && !strings.Contains(got, "too long") {
				t.Fatalf("a name of %d bytes in %d characters is revealed as %.40q", l, limit, got)
			}
		}
	}
	a, b := strings.Repeat("a", 3000)+"1", strings.Repeat("a", 3000)+"2"
	if first, again := v.name(a, 2000), v.name(a, 2000); first != again || first == v.name(b, 2000) {
		t.Error("long names are not told apart")
	}
	long := strings.Repeat("folder with a longer name/", 300) + "file.txt"
	if p := v.path("files", long); len(p) > limPath {
		t.Errorf("a path of %d characters", len(p))
	}
}
