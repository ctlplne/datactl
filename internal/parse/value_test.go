package parse

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

// hostileValues are what somebody who may write to a column can put there.
func hostileValues() map[string]string {
	deep := strings.Repeat("[", MaxValueBytes/2) + strings.Repeat("]", MaxValueBytes/2)
	var keys strings.Builder
	keys.WriteString("{")
	for i := 0; keys.Len() < MaxValueBytes-64; i++ {
		keys.WriteString(`"k":1,`)
	}
	keys.WriteString(`"k":1}`)
	return map[string]string{
		"nested as deep as fits":   deep,
		"nested and never closed":  strings.Repeat(`{"a":`, MaxValueBytes/5),
		"one key as long as fits":  `{"` + strings.Repeat("k", MaxValueBytes-16) + `":"v"}`,
		"long keys at every level": strings.Repeat(`{"`+strings.Repeat("k", 4000)+`":`, 12) + `1` + strings.Repeat("}", 12),
		"as many keys as fit":      keys.String(),
		"as many elements as fit":  "[" + strings.Repeat("1,", MaxValueBytes/2-2) + "1]",
		"a number without end":     "[" + strings.Repeat("9", MaxValueBytes-2) + "]",
		"lines nested very deep":   `{"a":1}` + "\n" + `{"a":2}` + "\n" + strings.Repeat("[", 100_000),
		"rich text in braces":      `{\rtf1 hello}`,
		"a message in braces":      "{\nfrom: a@b.example\nto: c@d.example\n}",
		"broken text":              "{\"a\": \"\xff\xfe\"}",
		"nothing but brackets":     "{}",
	}
}

// TestHostileValuesStayWithinTheirBounds: no value may cost more time or memory
// than its size allows, and nothing but the JSON readers may see it.
func TestHostileValuesStayWithinTheirBounds(t *testing.T) {
	for name, text := range hostileValues() {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		var segments, bytes int
		res, ok, err := JSONValue(context.Background(), text, func(s Segment) error {
			segments++
			bytes += len(s.Text)
			return nil
		})
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		lim := valueLimits()
		if int64(segments) > lim.MaxSegments || int64(bytes) > lim.MaxExtractedBytes {
			t.Errorf("%s: %d segments of %d bytes", name, segments, bytes)
		}
		for _, r := range res.Reasons {
			if r.Code == "parser_panic" {
				t.Errorf("%s: the parser panicked", name)
			}
		}
		if ok && !strings.Contains(res.MediaType, "json") {
			t.Errorf("%s: read as %s", name, res.MediaType)
		}
		if !ok && segments > 0 {
			t.Errorf("%s: segments of a value that was not taken", name)
		}
		// Allocated in all, not held: generous, and far below what a value
		// that grew with its depth or its square would need.
		if got := after.TotalAlloc - before.TotalAlloc; got > 128<<20 {
			t.Errorf("%s: allocated %d MiB", name, got>>20)
		}
		if took > valueTimeout+5*time.Second {
			t.Errorf("%s: took %s", name, took)
		}
	}
}

func TestDeepAndOverlongValuesAreNotCalledRead(t *testing.T) {
	for name, text := range map[string]string{
		"deeper than the limit": strings.Repeat(`{"a":`, 13) + `"x"` + strings.Repeat("}", 13),
		"never closed":          `{"a":"x"`,
	} {
		res, ok, err := JSONValue(context.Background(), text, func(Segment) error { return nil })
		if err != nil || !ok || res.Status == StatusComplete {
			t.Errorf("%s: %v %s %v", name, ok, res.Status, err)
		}
	}
	long := `{"a":"` + strings.Repeat("x", MaxValueBytes) + `"}`
	if _, ok, _ := JSONValue(context.Background(), long, nil); ok {
		t.Error("a value over the limit was taken")
	}
}

// What is read here is what the parser process would have read.
func TestAValueReadsAsTheDocumentWould(t *testing.T) {
	for _, text := range []string{
		`{"contact":{"email":"ann@people.example","age":41},"tags":["a","b"]}`,
		`[{"n":1},{"n":2}]`,
		"{\"a\":1}\n{\"a\":2}\n{\"a\":3}",
		`{"ann@people.example":{"role":"admin"}}`,
		`{"rows":[["a","b"]],"columns":["x","y"]}`,
	} {
		collect := func(out *[]string) Sink {
			return func(s Segment) error {
				*out = append(*out, string(s.Kind)+"|"+s.Field+"|"+s.Text)
				return nil
			}
		}
		var here, there []string
		a, ok, err := JSONValue(context.Background(), text, collect(&here))
		b, err2 := Parse(context.Background(), valueName, strings.NewReader(text), DefaultLimits(), collect(&there))
		if err != nil || err2 != nil || !ok {
			t.Fatal(ok, err, err2)
		}
		if a.Status != b.Status || a.MediaType != b.MediaType || strings.Join(here, "\n") != strings.Join(there, "\n") {
			t.Errorf("%s:\n%s %v\n%s %v", text, a.Status, here, b.Status, there)
		}
	}
}

func FuzzJSONValue(f *testing.F) {
	for _, text := range []string{`{"a":[1,{"b":"c"}]}`, "{\"a\":1}\n{\"a\":2}", `[[[[[[[[[[[[[[]]]]]]]]]]]]]]`, `{"a":`, `{\rtf1 x}`, "[1]x", "{\"\\ud800\":\"\\u0000\"}"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		lim := valueLimits()
		var total int64
		start := time.Now()
		res, ok, err := JSONValue(context.Background(), text, func(s Segment) error {
			if total += int64(len(s.Text)); len(s.Text) > lim.MaxSegmentBytes || total > lim.MaxExtractedBytes {
				t.Fatalf("%d bytes emitted", total)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range res.Reasons {
			if r.Code == "parser_panic" {
				t.Fatalf("parser panic (%s)", r.Where)
			}
		}
		if ok && (res.Status == "" || !strings.Contains(res.MediaType, "json")) {
			t.Fatalf("%q as %q", res.Status, res.MediaType)
		}
		if !ok && total > 0 {
			t.Fatal("segments of a value that was not taken")
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("took %s", time.Since(start))
		}
	})
}
