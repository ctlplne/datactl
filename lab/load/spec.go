package load

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/docfmt"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// The data set is a function of the seed and the number of an object. Nothing
// about one object needs another one in memory, so a set of any size is written
// as a stream, and the same seed gives the same bytes again.

// States that the product should end with for an object.
const (
	stateComplete    = "complete"
	stateSampled     = "sampled" // longer than the product reads of one object
	stateEncrypted   = "encrypted"
	stateCorrupt     = "corrupt"
	stateUnsupported = "unsupported"
	stateDenied      = "denied" // the scanning account may list it and not read it
)

// The classes whose findings the harness judges. Each value is written next to
// the words that a person would write next to it.
var judgedClasses = []string{"personal.email", "personal.phone", "personal.gov_id.us_ssn", "payment.pan", "financial.iban"}

// departments are the top folders of the bucket. The last one is closed to the
// account that scans.
var departments = []string{"finance", "hr", "sales", "support", "legal", "engineering", "marketing", "operations", sealed}

const sealed = "sealed"

// sampleLimit is what the product reads of one object in its default mode.
const sampleLimit = 8 << 20

// Object is what the harness knows about one object. The product never sees it.
type Object struct {
	Index   int      `json:"index"`
	Key     string   `json:"key"`
	Kind    string   `json:"kind"`
	State   string   `json:"state"`
	Classes []string `json:"classes"`
	CopyOf  *int     `json:"copy_of,omitempty"`
	Bytes   int      `json:"bytes"`
	SHA256  string   `json:"sha256"`
}

// Data is the set of one seed and size.
type Data struct {
	Seed    uint64
	Objects int
}

// shape is what follows from the number alone, without writing the bytes.
type shape struct {
	kind   string
	dept   string
	copyOf int // -1 when the object is its own
}

// Kinds and their share in thousandths.
var kinds = []struct {
	name  string
	share int
}{
	{"text", 200}, {"csv", 150}, {"json", 150}, {"mail", 140}, {"docx", 100}, {"xlsx", 70}, {"pdf", 110}, {"zip", 35},
	{"copy", 33}, {"encrypted", 6}, {"corrupt", 3}, {"binary", 3},
}

func (d Data) draw(label string, i, n int) int {
	h := fnv.New64a()
	fmt.Fprintf(h, "%d/%s/%d", d.Seed, label, i)
	// The last bits of FNV follow the last bytes of the input closely.
	v := h.Sum64()
	v ^= v >> 33
	v *= 0xff51afd7ed558ccd
	v ^= v >> 33
	return int(v % uint64(n)) //nolint:gosec // n is small and positive
}

func (d Data) kindOf(i int) string {
	v := d.draw("kind", i, 1000)
	for _, k := range kinds {
		if v < k.share {
			return k.name
		}
		v -= k.share
	}
	return "text"
}

func (d Data) shapeOf(i int) shape {
	s := shape{kind: d.kindOf(i), copyOf: -1, dept: departments[d.draw("dept", i, len(departments)-1)]}
	if d.draw("sealed", i, 1000) < 5 {
		s.dept = sealed
	}
	if s.kind != "copy" {
		return s
	}
	// A copy takes the bytes of an earlier object that is not a copy itself.
	for try := 0; i > 0 && try < 20; try++ {
		j := d.draw(fmt.Sprintf("copy%d", try), i, i)
		if k := d.kindOf(j); k != "copy" && k != "binary" {
			s.copyOf = j
			return s
		}
	}
	s.kind = "text"
	return s
}

var extensions = map[string]string{"text": "txt", "csv": "csv", "json": "json", "mail": "eml", "docx": "docx", "xlsx": "xlsx", "pdf": "pdf", "zip": "zip", "encrypted": "pdf", "corrupt": "docx", "binary": "bin"}

var contentTypes = map[string]string{"txt": "text/plain; charset=utf-8", "csv": "text/csv", "json": "application/json", "eml": "message/rfc822",
	"docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	"pdf": "application/pdf", "zip": "application/zip", "bin": "application/octet-stream"}

// Key is the name of object i in the bucket.
func (d Data) Key(i int) string {
	s := d.shapeOf(i)
	kind := s.kind
	if s.copyOf >= 0 {
		kind = d.kindOf(s.copyOf)
	}
	return fmt.Sprintf("%s/%d/%03d/%s-%06d.%s", s.dept, 2019+d.draw("year", i, 7), d.draw("batch", i, 200), kind, i, extensions[kind])
}

// Make writes object i. A version above zero is an edit of the object.
func (d Data) Make(i, version int) (Object, []byte, string) {
	s := d.shapeOf(i)
	source, kind := i, s.kind
	if s.copyOf >= 0 && version == 0 {
		source, kind = s.copyOf, d.kindOf(s.copyOf)
	}
	if s.copyOf >= 0 && version > 0 {
		kind = "text"
	}
	body, classes, state := d.content(source, version, kind)
	if len(body) > sampleLimit && state == stateComplete {
		state = stateSampled
	}
	if s.dept == sealed {
		state, classes = stateDenied, nil
	}
	sum := sha256.Sum256(body)
	o := Object{Index: i, Key: d.Key(i), Kind: s.kind, State: state, Classes: classes, Bytes: len(body), SHA256: hex.EncodeToString(sum[:])}
	if s.copyOf >= 0 && version == 0 {
		o.CopyOf = &s.copyOf
	}
	ext := o.Key[strings.LastIndexByte(o.Key, '.')+1:]
	return o, body, contentTypes[ext]
}

// size draws the length of the text of one document: a median of a few
// kilobytes with a long tail, and a very long one now and then.
func size(r *synth.Rand) int {
	if r.Chance(1, 8000) {
		return r.Range(9<<20, 14<<20)
	}
	// Box and Muller give a normal value from two even ones.
	u, v := float64(r.Range(1, 1_000_000))/1_000_000, float64(r.Range(1, 1_000_000))/1_000_000
	z := math.Sqrt(-2*math.Log(u)) * math.Cos(2*math.Pi*v)
	return int(min(max(8000*math.Exp(1.65*z), 300), 3<<20))
}

func (d Data) content(i, version int, kind string) ([]byte, []string, string) {
	r := synth.New(d.Seed, fmt.Sprintf("load/object/%d/%d", i, version))
	w := &writer{r: r}
	// Most documents hold nothing that identifies anybody.
	if r.Chance(30, 100) {
		for _, c := range judgedClasses {
			if r.Chance(30, 100) {
				w.wanted = append(w.wanted, c)
			}
		}
		if len(w.wanted) == 0 {
			w.wanted = []string{synth.Pick(r, judgedClasses)}
		}
	}
	n := size(r)
	// The heading makes two documents differ, whatever their text is.
	title := fmt.Sprintf("Record %d revision %d", i, version)
	state := stateComplete
	var body []byte
	switch kind {
	case "text":
		body = []byte(title + "\n" + strings.Join(w.lines(n), "\n") + "\n")
	case "csv":
		body = w.csv(n)
	case "json":
		body = w.json(title, n)
	case "mail":
		body = w.mail(title, n)
	case "docx":
		body = docfmt.DOCX(append([]string{title}, w.lines(n)...))
	case "xlsx":
		body = w.xlsx(min(n, 1<<20))
	case "pdf":
		body = docfmt.PDF(append([]string{title}, w.lines(min(n, 1<<20))...))
	case "zip":
		var es []docfmt.Entry
		for k := range r.Range(2, 4) {
			es = append(es, docfmt.Entry{Name: fmt.Sprintf("part-%d.txt", k), Data: []byte(title + "\n" + strings.Join(w.lines(n/2), "\n") + "\n")})
		}
		body = docfmt.Zip(es...)
	case "encrypted":
		w.wanted = nil
		body, state = docfmt.EncryptedPDF(r.Bytes(min(n, 64<<10))), stateEncrypted
	case "corrupt":
		w.wanted = nil
		full := docfmt.DOCX(append([]string{title}, w.lines(min(n, 64<<10))...))
		body, state = docfmt.Truncate(full, len(full)/2), stateCorrupt
	case "binary":
		w.wanted = nil
		body, state = append([]byte{0, 1, 2, 3, 0xfe, 0xff}, r.Bytes(min(n, 64<<10))...), stateUnsupported
	}
	classes := slices.Clone(w.wanted)
	slices.Sort(classes)
	return body, classes, state
}

// Change is one difference between the first and the second state of the set.
type Change struct {
	Op      string // edit, new, rename or delete
	Index   int    // the object, or the number of a new one
	Key     string
	NewKey  string // of a rename
	Version int
}

// Changes is one percent of the set: of every thousand objects four are
// edited, three are added, one and a half are renamed and one and a half
// deleted. A small set gets at least one of each.
func (d Data) Changes() []Change {
	n := d.Objects
	count := func(tenthsPerThousand int) int { return max(1, n*tenthsPerThousand/10_000) }
	want := []struct {
		op string
		n  int
	}{{"edit", count(40)}, {"rename", count(15)}, {"delete", count(15)}}
	// Sealed objects cannot be read before or after, so changing one would show
	// nothing about reading.
	taken := map[int]bool{}
	var out []Change
	for _, w := range want {
		for k, try := 0, 0; k < w.n && try < 20*n; try++ {
			i := d.draw("change-"+w.op, try, n)
			s := d.shapeOf(i)
			if taken[i] || s.dept == sealed {
				continue
			}
			if w.op == "edit" && s.kind != "text" && s.kind != "csv" && s.kind != "json" && s.kind != "docx" {
				continue
			}
			taken[i] = true
			c := Change{Op: w.op, Index: i, Key: d.Key(i)}
			switch w.op {
			case "edit":
				c.Version = 1
			case "rename":
				c.NewKey = "moved/" + c.Key
			}
			out = append(out, c)
			k++
		}
	}
	for k := range count(30) {
		out = append(out, Change{Op: "new", Index: n + k, Key: d.Key(n + k)})
	}
	return out
}

// Truth writes what is true about every object of the first state, one line
// each, and returns totals.
func (d Data) Truth(w io.Writer, each func(Object, []byte, string) error) (Totals, error) {
	t := Totals{States: map[string]int{}, Classes: map[string]int{}}
	enc := json.NewEncoder(w)
	for i := range d.Objects {
		o, body, ct := d.Make(i, 0)
		t.add(o)
		if err := enc.Encode(o); err != nil {
			return t, err
		}
		if each != nil {
			if err := each(o, body, ct); err != nil {
				return t, err
			}
		}
	}
	return t, nil
}

// Totals summarise a set.
type Totals struct {
	Objects int            `json:"objects"`
	Bytes   int64          `json:"bytes"`
	Largest int            `json:"largest_bytes"`
	Copies  int            `json:"copies"`
	States  map[string]int `json:"states"`
	Classes map[string]int `json:"classes"`
}

func (t *Totals) add(o Object) {
	t.Objects++
	t.Bytes += int64(o.Bytes)
	t.Largest = max(t.Largest, o.Bytes)
	t.States[o.State]++
	if o.CopyOf != nil {
		t.Copies++
	}
	for _, c := range o.Classes {
		t.Classes[c]++
	}
}
