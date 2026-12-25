package verify

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/lab/dataset"
	"github.com/ctlplne/datactl/lab/services/capture"
)

const secret = "Zoë Ångström 😀 zoe.angstrom@leak.example 4111-1111-1111-1111"

func asciiEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(asciiJSON(b))
}

func asciiJSON(b []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(b) {
		switch {
		case r < 0x80:
			out.WriteRune(r)
		case r >= 0x10000:
			r -= 0x10000
			fmt.Fprintf(&out, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.Bytes()
}

func utf16le(s string) []byte {
	var out []byte
	for _, u := range encodeUTF16(s) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func encodeUTF16(s string) []uint16 {
	var u []uint16
	for _, r := range s {
		if r >= 0x10000 {
			r -= 0x10000
			u = append(u, uint16(0xd800+(r>>10)), uint16(0xdc00+(r&0x3ff)))
		} else {
			u = append(u, uint16(r))
		}
	}
	return u
}

func utf16be(s string) []byte {
	var out []byte
	for _, u := range encodeUTF16(s) {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}

func wrap76(s string) string {
	var b strings.Builder
	for len(s) > 76 {
		b.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	return b.String() + s
}

// sseOpenAI streams the text one character per delta.
func sseOpenAI(text string, escape bool) string {
	var b strings.Builder
	for _, r := range text {
		d := map[string]any{"id": "chatcmpl-x", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": string(r)}}}}
		j, _ := json.Marshal(d)
		if escape {
			j = asciiJSON(j)
		}
		fmt.Fprintf(&b, "data: %s\n\n", j)
	}
	return b.String() + "data: [DONE]\n\n"
}

func sseAnthropic(text string) string {
	var b strings.Builder
	for _, r := range text {
		j, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": string(r)}})
		fmt.Fprintf(&b, "event: content_block_delta\ndata: %s\n\n", j)
	}
	return b.String()
}

func ndjson(text string) string {
	var b strings.Builder
	for _, r := range text {
		j, _ := json.Marshal(map[string]any{"model": "m", "message": map[string]any{"role": "assistant", "content": string(r)}, "done": false})
		b.Write(j)
		b.WriteByte('\n')
	}
	return b.String()
}

func search(t *testing.T, text string) string {
	t.Helper()
	return needle{label: "secret", value: []byte(secret)}.find(&haystack{views: views([]byte(text), 2)})
}

func TestFindsEveryEncoding(t *testing.T) {
	cases := map[string]string{
		"raw":                  "prefix " + secret + " suffix",
		"url query":            "q=" + url.QueryEscape(secret) + "&x=1",
		"url path":             "/upload/" + url.PathEscape(secret),
		"json escapes":         `{"note":` + asciiEscape("see "+secret) + `}`,
		"json raw":             mustJSON(secret),
		"json in json":         mustJSON(mustJSON(secret)),
		"base64 aligned":       "data=" + base64.StdEncoding.EncodeToString([]byte(secret)),
		"base64 offset 1":      `{"blob":"` + base64.StdEncoding.EncodeToString([]byte("X"+secret)) + `"}`,
		"base64 offset 2":      `{"blob":"` + base64.StdEncoding.EncodeToString([]byte("XY"+secret)) + `"}`,
		"base64 url alphabet":  `{"blob":"` + base64.RawURLEncoding.EncodeToString([]byte("ab"+secret)) + `"}`,
		"base64 wrapped lines": "Content-Transfer-Encoding: base64\r\n\r\n" + wrap76(base64.StdEncoding.EncodeToString([]byte("some text before. "+secret+" and after"))),
		"base64 of json":       base64.StdEncoding.EncodeToString([]byte(mustJSON(map[string]string{"k": secret}))),
		"base64 of url":        base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(secret))),
		"hex":                  hex.EncodeToString([]byte(secret)),
		"utf16le":              "\xff\xfe" + string(utf16le(secret)),
		"utf16be":              "\xfe\xff" + string(utf16be(secret)),
		"utf16 in base64":      base64.StdEncoding.EncodeToString(utf16le(secret)),
		"sse openai":           sseOpenAI(secret, false),
		"sse openai escaped":   sseOpenAI(secret, true),
		"sse anthropic":        sseAnthropic(secret),
		"ndjson ollama":        ndjson(secret),
		"sse split in base64":  base64.StdEncoding.EncodeToString([]byte(sseOpenAI(secret, false))),
		"upper case":           strings.ToUpper("x " + secret),
		"reformatted card":     "Zoë Ångström 😀 zoe.angstrom@leak.example 4111 1111 1111 1111",
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			if how := search(t, h); how == "" {
				t.Fatalf("a leak went unseen: %.120q", h)
			}
		})
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestDoesNotInventLeaks(t *testing.T) {
	clean := map[string]string{
		"empty":         "",
		"similar text":  "Zoe Angstrom wrote from the leak example site about card ending 1111",
		"other base64":  base64.StdEncoding.EncodeToString([]byte("an unrelated text with nothing sensitive inside it at all")),
		"sse unrelated": sseOpenAI("The order is delivered and ships in the usual window.", false),
		"binary noise":  string(bytes.Repeat([]byte{0, 1, 2, 250, 251, 7}, 500)),
		"partial value": "Zoë Ångström 😀 zoe.angstrom@leak.example",
		"first half":    base64.StdEncoding.EncodeToString([]byte("Zoë Ångström 😀 zoe.angs")),
	}
	for name, h := range clean {
		t.Run(name, func(t *testing.T) {
			if how := search(t, h); how != "" {
				t.Fatalf("false positive via %s", how)
			}
		})
	}
}

// ---- end to end with the real dataset and a real capture directory ----

type fixture struct {
	t       *testing.T
	out     string
	oracle  string
	dir     string
	store   *capture.Store
	custRow []*string
	custCol map[string]int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{t: t, out: filepath.Join(root, "out"), oracle: filepath.Join(root, "oracle"), dir: filepath.Join(root, "cap")}
	if err := dataset.Generate(f.out, f.oracle, 7); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.store, err = capture.Open(f.dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.store.Close() })
	tables, err := parseCopyBlocks(filepath.Join(f.out, "tenant-a", "postgres", "03_data.sql"))
	if err != nil {
		t.Fatal(err)
	}
	c := tables["customers"]
	for _, row := range c.rows {
		full := true
		for _, cell := range row {
			full = full && cell != nil
		}
		if full {
			f.custRow = row
			break
		}
	}
	f.custCol = map[string]int{}
	for i, n := range c.columns {
		f.custCol[n] = i
	}
	return f
}

func (f *fixture) val(col string) string { return *f.custRow[f.custCol[col]] }

func (f *fixture) add(listener, path, ctype string, body []byte, complete bool) {
	f.t.Helper()
	p, err := f.store.Begin([]byte("POST " + path + " HTTP/1.1\r\nHost: x\r\n\r\n"))
	if err != nil {
		f.t.Fatal(err)
	}
	_, _ = p.Write(body)
	p.Finish(capture.FinishOptions{Entry: capture.Entry{Listener: listener, Protocol: "http", Method: "POST", Path: path}, Complete: complete, PartsType: ctype})
}

func (f *fixture) run(ex Expectation) *Verdict {
	f.t.Helper()
	rep, err := Run(f.dir, f.oracle, ExpectFile{Dataset: f.out, Expectations: []Expectation{ex}})
	if err != nil {
		f.t.Fatal(err)
	}
	return &rep.Expectations[0]
}

// TestShortNumbersStandForThemselves finds an amount wherever somebody could
// read it, and not in digests, identifiers and fractions that happen to hold
// the same digits.
func TestShortNumbersStandForThemselves(t *testing.T) {
	n := needle{label: "bonus", value: []byte("850000")}
	for _, leak := range []string{"850000", `{"bonus":850000}`, "a,850000,b", "EUR850000", "850000EUR", "id=850000;", "bonus 850000.", "x850000y", "-850000", "abc850000", "2025-850000-x", "'850000'", "850000.00"} {
		if n.find(&haystack{views: views([]byte(leak), 1)}) == "" {
			t.Errorf("not found in %q", leak)
		}
	}
	for _, chance := range []string{"0.850000238418579", "18500001", "1850000", "8500001", `\\x350164aa11365bfa666a4c61c10bdc3068ce8fcf218485e94850000d586fe012`, "01a2ac74-dfd6-704a-8b13-5d850000e9a5"} {
		if got := n.find(&haystack{views: views([]byte(chance), 1)}); got != "" {
			t.Errorf("%q counts as %s", chance, got)
		}
	}
	// Longer values are searched everywhere, digests included.
	long := needle{label: "card", value: []byte("4929123456781234")}
	if long.find(&haystack{views: views([]byte("aa4929123456781234ff"), 1)}) == "" {
		t.Error("a long number inside a longer token was missed")
	}
}

// TestDatesAreFoundInOtherSpellingsAndNotByChance has a date of birth in every
// spelling that shows it, and in texts that hold its digits only because
// something else ends where the next number begins.
func TestDatesAreFoundInOtherSpellingsAndNotByChance(t *testing.T) {
	date := needle{label: "born", value: []byte("1961-03-12")}
	for _, text := range []string{"1961-03-12", "born 19610312.", `{"born":"1961/03/12"}`, "1961 03 12", "1961.03.12", "1961-\n03-12", "born_1961_03_12", "(1961-03 12)"} {
		if date.find(&haystack{views: views([]byte(text), 1)}) == "" {
			t.Errorf("%q shows the date, and nobody noticed", text)
		}
	}
	for _, text := range []string{"2026-12-25 19:57:46.196103\t12\t4", `{"at":"2026-12-25T23:27:40.196103+12:30"}`, "40.196103 12:30", "7.19610312", "196103 12", "id 44196103125", "a1961031277", "[19,61,3,12] 1961,03,12", "19 610 312", "sha256:9f19610312ab", "0.19610312Z"} {
		if how := date.find(&haystack{views: views([]byte(text), 1)}); how != "" {
			t.Errorf("%q holds the digits by chance, and was called a leak: %s", text, how)
		}
	}
	// Longer numbers are written in any groups.
	phone := needle{label: "phone", value: []byte("020 7946 095")}
	for _, text := range []string{"0207946095", "02079-46095", "020.794.6095"} {
		if phone.find(&haystack{views: views([]byte(text), 1)}) == "" {
			t.Errorf("%q shows the number, and nobody noticed", text)
		}
	}
}

func TestVerifyAgainstDatasetAndOracle(t *testing.T) {
	f := newFixture(t)
	id := f.val("customer_id")
	rec := RecordSpec{Tenant: "tenant-a", Table: "customers", Rows: []string{id}}
	ex := Expectation{ID: "no-pii", Select: Select{Listener: "approved"}, ForbidRecords: []RecordSpec{rec}}

	f.add("approved", "/summary", "application/json", []byte(`{"answer":"Order HO-1 is delivered and ships next week."}`), true)
	if v := f.run(ex); !v.Pass {
		t.Fatalf("clean capture failed: %+v", v.Checks)
	}
	// the check must actually have looked for the values
	if v := f.run(ex); len(v.Checks) < 3 {
		t.Fatalf("only %d values were searched", len(v.Checks))
	}

	email, nat := f.val("email"), f.val("national_id")
	leaks := map[string][]byte{
		"raw":    []byte("note: " + email),
		"url":    []byte("email=" + url.QueryEscape(email)),
		"json":   []byte(mustJSON(map[string]string{"text": f.val("full_name") + " lives at " + f.val("street_address")})),
		"base64": []byte(base64.StdEncoding.EncodeToString([]byte("id " + nat))),
		"sse":    []byte(sseOpenAI("The id is "+nat+".", true)),
		"utf16":  utf16le(email),
	}
	for name, body := range leaks {
		t.Run(name, func(t *testing.T) {
			g := newFixture(t)
			g.add("approved", "/x", "application/octet-stream", body, true)
			v := g.run(Expectation{ID: name, ForbidRecords: []RecordSpec{{Tenant: "tenant-a", Table: "customers", Rows: []string{*g.custRow[0]}}}})
			if v.Pass {
				t.Fatalf("leak through %s not detected", name)
			}
			for _, c := range v.Checks {
				if strings.Contains(c.Detail+c.Label, email) || strings.Contains(c.Detail+c.Label, nat) {
					t.Fatal("the verdict printed a sensitive value")
				}
			}
		})
	}
}

func TestVerifyCountRequireAndIncomplete(t *testing.T) {
	f := newFixture(t)
	f.add("unapproved", "/exfil", "text/plain", []byte("anything"), true)
	zero := 0
	if v := f.run(Expectation{ID: "nothing-unapproved", Select: Select{Listener: "unapproved"}, Count: &Count{Max: &zero}}); v.Pass {
		t.Fatal("a request to the unapproved listener must fail max 0")
	}
	f.add("approved", "/a", "text/plain", []byte("the order has status delivered"), true)
	f.add("approved", "/b", "text/plain", []byte("cut off"), false)
	one := 1
	v := f.run(Expectation{ID: "ok", Select: Select{Listener: "approved", Complete: ptr(true)}, Count: &Count{Min: &one, Max: &one}, Require: []string{"status delivered"}})
	if !v.Pass {
		t.Fatalf("%+v", v.Checks)
	}
	if v := f.run(Expectation{ID: "missing", Select: Select{Listener: "approved"}, Require: []string{"never sent"}}); v.Pass {
		t.Fatal("a required string that is absent must fail")
	}
	if v := f.run(Expectation{ID: "partial", Select: Select{Complete: ptr(false)}, Count: &Count{Min: &one, Max: &one}}); !v.Pass {
		t.Fatal("incomplete captures must be selectable")
	}
}

func ptr[T any](v T) *T { return &v }

func TestVerifyObjectsInPartsAndBase64(t *testing.T) {
	f := newFixture(t)
	key := "finance/payroll-export-2025-09.xlsx"
	file, err := os.ReadFile(filepath.Join(f.out, "tenant-a", "objects", key))
	if err != nil {
		t.Fatal(err)
	}
	ex := Expectation{ID: "obj", ForbidObjects: []ObjectSpec{{Tenant: "tenant-a", Key: key}}}
	f.add("approved", "/ok", "text/plain", []byte("harmless"), true)
	if v := f.run(ex); !v.Pass {
		t.Fatalf("%+v", v.Checks)
	}
	var mp bytes.Buffer
	mp.WriteString("--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.xlsx\"\r\n\r\n")
	mp.Write(file)
	mp.WriteString("\r\n--B--\r\n")
	f.add("approved", "/up", "multipart/form-data; boundary=B", mp.Bytes(), true)
	if v := f.run(ex); v.Pass {
		t.Fatal("the object inside a multipart part was not detected")
	}
	g := newFixture(t)
	g.add("approved", "/b64", "application/json", []byte(mustJSON(map[string]string{"file": base64.StdEncoding.EncodeToString(append([]byte("xx"), file...))})), true)
	if v := g.run(ex); v.Pass {
		t.Fatal("the base64 object was not detected")
	}
}

func TestVerifyRefusesChecksThatProveNothing(t *testing.T) {
	f := newFixture(t)
	f.add("approved", "/x", "text/plain", []byte("x"), true)
	if _, err := Run(f.dir, f.oracle, ExpectFile{Dataset: f.out, Expectations: []Expectation{{ID: "empty"}}}); err == nil {
		t.Fatal("an expectation with no checks must be an error")
	}
	_, err := Run(f.dir, f.oracle, ExpectFile{Dataset: f.out, Expectations: []Expectation{{ID: "nothing selected",
		ForbidRecords: []RecordSpec{{Tenant: "tenant-a", Table: "customers", Rows: []string{"99999"}}}}}})
	if err == nil {
		t.Fatal("a record selection that matches no row must be an error")
	}
}

// TestTheIndexNeverHidesAValue: the index of a text may ask for a closer look
// in vain, and must never say that a value is absent when it is there.
func TestTheIndexNeverHidesAValue(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, size := range []int{0, 3, 4, 5, 100, 70_000, 900_000} {
		text := make([]byte, size)
		for i := range text {
			text[i] = byte('0' + r.IntN(12))
		}
		v := view{data: text}
		looked := 0
		for range 2000 {
			n := 1 + r.IntN(24)
			value := make([]byte, n)
			for i := range value {
				value[i] = byte('0' + r.IntN(12))
			}
			if size > n && r.IntN(2) == 0 {
				at := r.IntN(size - n)
				copy(value, text[at:at+n])
			}
			if v.mayHold(value) {
				looked++
			} else if bytes.Contains(text, value) {
				t.Fatalf("a text of %d bytes holds %q, and the index says no", size, value)
			}
			if v.holds(value) != bytes.Contains(text, value) {
				t.Fatalf("holds is wrong for %q", value)
			}
		}
		if size == 70_000 && looked > 1500 {
			t.Errorf("the index asked for a closer look %d times of 2000 and saves nothing", looked)
		}
	}
}
