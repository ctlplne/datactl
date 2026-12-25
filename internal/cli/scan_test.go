package cli

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/parse/sandbox"
)

// TestMain turns the test binary into the parser child when the scan starts
// itself to read a file, exactly as the datactl binary does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == sandbox.ChildCommand {
		sandbox.ChildMain()
	}
	os.Exit(m.Run())
}

// runScan runs the command line as a person would and returns what it printed.
func runScan(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	read := func(dst **os.File) (func() string, func()) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := *dst
		*dst = w
		out := make(chan string)
		go func() {
			b, _ := io.ReadAll(r)
			out <- string(b)
		}()
		return func() string { _ = w.Close(); return <-out }, func() { *dst = old }
	}
	outDone, outRestore := read(&os.Stdout)
	errDone, errRestore := read(&os.Stderr)
	defer outRestore()
	defer errRestore()
	code = Main(append([]string{"scan"}, args...))
	return code, outDone(), errDone()
}

// Invented people and documented test numbers. None of them may be printed.
var (
	scanPeople = []string{"Anna Berger", "Ben Okafor", "Carla Jimenez"}
	scanValues = []string{"anna.berger@brightmill-9x2k.com", "ben.okafor@brightmill-9x2k.com", "carla.jimenez@brightmill-9x2k.com", "14.03.1984", "4532 0151 1283 0366", "Zimmerstraße", "locked entry text", "+44 161 200 0001"}
)

func writeFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	put := func(name string, data []byte, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	put("people.csv", []byte("name,email,date_of_birth,card_number\nAnna Berger,anna.berger@brightmill-9x2k.com,14.03.1984,4532 0151 1283 0366\nBen Okafor,ben.okafor@brightmill-9x2k.com,14.03.1984,4532 0151 1283 0366\nCarla Jimenez,carla.jimenez@brightmill-9x2k.com,14.03.1984,4532 0151 1283 0366\n"), 0o600)
	// A table without a header line: its first row is data, and must not turn
	// up as the name of a field.
	put("headerless.csv", []byte("Anna Berger,anna.berger@brightmill-9x2k.com,14.03.1984\nBen Okafor,ben.okafor@brightmill-9x2k.com,14.03.1984\nCarla Jimenez,carla.jimenez@brightmill-9x2k.com,14.03.1984\n"), 0o600)
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, err := zw.Create("statement.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("locked entry text"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	locked := z.Bytes()
	for _, sig := range []struct {
		magic string
		flags int
	}{{"PK\x03\x04", 6}, {"PK\x01\x02", 8}} {
		i := bytes.Index(locked, []byte(sig.magic))
		binary.LittleEndian.PutUint16(locked[i+sig.flags:], binary.LittleEndian.Uint16(locked[i+sig.flags:])|1)
	}
	put("locked.zip", locked, 0o600)
	put("unreadable.txt", []byte("Anna Berger"), 0o000)
	unknown := make([]byte, 4096)
	for i := range unknown {
		unknown[i] = byte(i*131 + i/7)
	}
	put("blob.qzx", unknown, 0o600)
	put("notes.txt", []byte("The meeting moves to Thursday. Bring the printed agenda.\n"), 0o600)
	put("office.txt", []byte("Our office is at Zimmerstraße 12, 10115 Berlin. Switchboard: +44 161 200 0001\n"), 0o600)
	return dir
}

type line struct {
	Schema       string `json:"schema"`
	Path         string `json:"path"`
	Status       string `json:"status"`
	Tier         string `json:"tier"`
	Unattributed int64  `json:"unattributed"`
	Reasons      []struct {
		Code string `json:"code"`
	} `json:"reasons"`
	Findings []struct {
		Class       string `json:"class"`
		State       string `json:"state"`
		Occurrences int64  `json:"occurrences"`
		Field       string `json:"field"`
	} `json:"findings"`
}

func noValues(t *testing.T, what, out string) {
	t.Helper()
	for _, v := range append(slices.Clone(scanValues), scanPeople...) {
		if strings.Contains(strings.ToLower(out), strings.ToLower(v)) {
			t.Errorf("%s holds the value %q", what, v)
		}
	}
	// Names of columns made from a value would look like this.
	for _, v := range []string{"anna_berger", "brightmill"} {
		if strings.Contains(strings.ToLower(out), v) {
			t.Errorf("%s holds a piece of a value: %q", what, v)
		}
	}
}

func TestScanTellsTheStatesOfAFolderApart(t *testing.T) {
	dir := writeFolder(t)
	code, out, errs := runScan(t, "--json", dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	noValues(t, "the JSON output", out)
	noValues(t, "the error output", errs)
	got := map[string]line{}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var l line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("not one JSON object per line: %v", err)
		}
		if l.Schema != "datactl.scan/1" {
			t.Errorf("schema %q", l.Schema)
		}
		got[filepath.Base(l.Path)] = l
	}
	if len(got) != 7 {
		t.Fatalf("%d results for seven files: %v", len(got), got)
	}
	want := map[string]struct{ status, tier string }{
		"people.csv": {"complete", "restricted"}, "headerless.csv": {"complete", ""}, "locked.zip": {"encrypted", "unknown"},
		"unreadable.txt": {"unsupported", "unknown"}, "blob.qzx": {"unsupported", "unknown"}, "notes.txt": {"complete", "internal"}, "office.txt": {"complete", "internal"},
	}
	for name, w := range want {
		l := got[name]
		if l.Status != w.status && (name != "locked.zip" || l.Status != "partial") {
			t.Errorf("%s: status %q, want %q (%v)", name, l.Status, w.status, l.Reasons)
		}
		if w.tier != "" && l.Tier != w.tier {
			t.Errorf("%s: level %q, want %q", name, l.Tier, w.tier)
		}
	}
	if len(got["notes.txt"].Findings) != 0 || len(got["blob.qzx"].Findings) != 0 {
		t.Errorf("findings in a clean or unknown file")
	}
	office := got["office.txt"]
	if office.Unattributed != 2 {
		t.Errorf("office address and switchboard: %d unattributed, %+v", office.Unattributed, office.Findings)
	}
	for _, f := range office.Findings {
		if f.State != "unattributed" {
			t.Errorf("office %s is %q", f.Class, f.State)
		}
	}
	if !slices.ContainsFunc(got["people.csv"].Findings, func(f struct {
		Class       string `json:"class"`
		State       string `json:"state"`
		Occurrences int64  `json:"occurrences"`
		Field       string `json:"field"`
	}) bool {
		return f.Class == "personal.email" && f.Occurrences == 3 && f.State == "unknown"
	}) {
		t.Errorf("people.csv: %+v", got["people.csv"].Findings)
	}
}

func TestScanPrintsATableWithoutValues(t *testing.T) {
	code, out, errs := runScan(t, "--all", writeFolder(t))
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	noValues(t, "the table", out)
	noValues(t, "the error output", errs)
	for _, want := range []string{"7 files, 3 of them not read completely", "2 values are unattributed", "(unattributed)", "unreadable.txt", "cannot be opened", "blob.qzx"} {
		if !strings.Contains(out, want) {
			t.Errorf("the table does not say %q:\n%s", want, out)
		}
	}
}

func TestScanExitCodes(t *testing.T) {
	dir := writeFolder(t)
	clean := filepath.Join(dir, "notes.txt")
	for _, c := range []struct {
		name string
		args []string
		want int
	}{
		{"clean file", []string{"--fail-on", "confidential", clean}, 0},
		{"unattributed only", []string{"--fail-on", "confidential", filepath.Join(dir, "office.txt")}, 0},
		{"found", []string{"--fail-on", "restricted", filepath.Join(dir, "people.csv")}, 3},
		{"an unreadable file is not clean", []string{"--fail-on", "restricted", filepath.Join(dir, "unreadable.txt")}, 3},
		{"an unknown format is not clean", []string{"--fail-on", "restricted", filepath.Join(dir, "blob.qzx")}, 3},
		{"a locked archive is not clean", []string{"--fail-on", "restricted", filepath.Join(dir, "locked.zip")}, 3},
		{"no such path", []string{filepath.Join(dir, "gone")}, 1},
		{"no path", nil, 2},
		{"unknown level", []string{"--fail-on", "secret", clean}, 1},
	} {
		code, out, errs := runScan(t, c.args...)
		if code != c.want {
			t.Errorf("%s: exit %d, want %d; %s", c.name, code, c.want, errs)
		}
		noValues(t, c.name, out+errs)
	}
}

func TestScanDoesNotFollowLinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/etc/hosts", filepath.Join(dir, "link")); err != nil {
		t.Skip("no symbolic links here")
	}
	code, out, _ := runScan(t, "--json", "--fail-on", "restricted", dir)
	if code != 3 || !strings.Contains(out, `"status":"unsupported"`) || !strings.Contains(out, "links are not followed") {
		t.Errorf("exit %d: %s", code, out)
	}
}
