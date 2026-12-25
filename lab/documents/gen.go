package documents

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ctlplne/datactl/internal/taxonomy"
	"github.com/ctlplne/datactl/lab/dataset/docfmt"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// Spec describes one document type of one split. The dev and test splits
// register separate specs for the same type, written independently.
type Spec struct {
	ID, Dept, Slug string
	Split          string
	N              int
	Langs          []string
	Formats        []string
	Prose          bool // prose is compared between splits by the overlap test
	Tier           taxonomy.Tier
	Gen            func(g *G) []byte
}

var registry = map[string][]*Spec{}

func reg(s *Spec) {
	if s.N == 0 {
		s.N = 11
	}
	registry[s.Split] = append(registry[s.Split], s)
}

// Label is one line of labels.jsonl.
type Label struct {
	Path         string    `json:"path"`
	SHA256       string    `json:"sha256"`
	Size         int       `json:"size"`
	Split        string    `json:"split"`
	Language     string    `json:"language"`
	DocType      string    `json:"document_type"`
	Department   string    `json:"department"`
	Format       string    `json:"format"`
	Encoding     string    `json:"encoding,omitempty"`
	Expected     []Expect  `json:"expected_classes"`
	MustNot      []MustNot `json:"must_not_report"`
	Tier         string    `json:"expected_tier"`
	ReservedUsed bool      `json:"reserved_values"`
	Notes        []string  `json:"notes,omitempty"`
}

// File is a generated document with its label.
type File struct {
	Path  string
	Data  []byte
	Label Label
}

var orgFirst = []string{"Harlan", "Norvale", "Quillfeather", "Brisk", "Tessmer", "Oakhollow", "Varnby", "Lindqvarn", "Corvane", "Peverell", "Marrowby", "Halcyon-Reed", "Ostrander", "Fenwick-Lowe", "Kestrel Bay", "Dunmarrow", "Ashgrove", "Telverton", "Brannock", "Yarrowdale"}
var orgSecond = []string{"Logistics", "Systems", "Dynamics", "Outfitters", "Partners", "Instruments", "Foods", "Analytics", "Clinics", "Textiles", "Energy", "Software", "Advisory", "Components", "Labs"}
var orgLegal = map[string]string{"en-US": "Inc.", "en-GB": "Ltd", "en-IN": "Pvt Ltd", "de": "GmbH", "fr": "SAS", "es": "S.L.", "pt": "Ltda", "it": "S.r.l.", "nl": "B.V.", "pl": "sp. z o.o.", "sv": "AB"}
var orgNative = map[string][]string{
	"ja": {"株式会社ミナト精機", "有限会社あおば商会", "株式会社北斗システムズ", "株式会社みどり物流"},
	"zh": {"杭州云岫科技有限公司", "成都鹤鸣物流有限公司", "苏州青禾医疗器械有限公司", "武汉松溪食品有限公司"},
	"hi": {"गंगा लॉजिस्टिक्स प्राइवेट लिमिटेड", "सुनहरा टेक्सटाइल्स लिमिटेड", "हिमालय सॉफ्टवेयर प्राइवेट लिमिटेड", "नर्मदा फूड्स प्राइवेट लिमिटेड"},
	"ar": {"شركة النخيل للتقنية", "شركة الواحة للخدمات اللوجستية", "مؤسسة الفجر للأغذية", "شركة الرمال للطاقة"},
}

func (g *G) initOrg() {
	if n, ok := orgNative[g.L.Tag]; ok {
		g.Org = synth.Pick(g.R, n)
	} else {
		g.Org = synth.Pick(g.R, orgFirst) + " " + synth.Pick(g.R, orgSecond) + " " + orgLegal[g.L.Tag]
	}
	label := g.R.Chars(12, synth.Lower+synth.Num)
	slug := synth.Slug(strings.Fields(synth.Pick(g.R, orgFirst))[0])
	if g.Reserved {
		g.Domain = synth.Pick(g.R, []string{"example.com", "example.org", "example.net"})
		if g.R.Chance(1, 2) {
			g.Domain = slug + "." + g.Domain
		}
		g.Zone = "internal"
	} else {
		g.Domain = slug + "-" + label + "." + synth.Pick(g.R, []string{"com", "net", "io", "co", "biz"})
		g.Zone = label[:8] + ".corp"
	}
}

func newG(seed uint64, s *Spec, i int, lang, format string, reserved bool) *G {
	g := &G{
		R: synth.New(seed, fmt.Sprintf("documents/%s/%s/%d", s.Split, s.ID, i)), Split: s.Split, Type: s.ID,
		Lang: lang, L: Locs[lang], Fmt: format, I: i, Reserved: reserved,
		recs: map[string]*recd{}, slots: map[string]string{}, idents: map[string]synth.Name{}, usedName: map[string]bool{},
		baseTier: s.Tier,
	}
	g.typos = g.R.Chance(1, 4)
	g.crlf = g.R.Chance(1, 4)
	g.initOrg()
	return g
}

// combos orders the language and format pairs of a type so that every
// language comes up before any language repeats, and every format of a
// language before that language repeats a format.
func combos(seed uint64, s *Spec) [][2]string {
	r := synth.New(seed, "documents/combos/"+s.Split+"/"+s.ID)
	langs := append([]string(nil), s.Langs...)
	r.Shuffle(len(langs), func(i, j int) { langs[i], langs[j] = langs[j], langs[i] })
	perLang := map[string][]string{}
	for _, l := range langs {
		f := append([]string(nil), s.Formats...)
		r.Shuffle(len(f), func(i, j int) { f[i], f[j] = f[j], f[i] })
		perLang[l] = f
	}
	var all [][2]string
	for round := 0; round < len(s.Formats); round++ {
		for _, l := range langs {
			all = append(all, [2]string{l, perLang[l][round]})
		}
	}
	return all
}

func fileName(g *G, s *Spec, ext string) string {
	slug := s.Slug
	if slug == "" {
		slug = strings.ReplaceAll(s.ID, "_", "-")
	}
	yr := 2023 + g.R.Intn(3)
	n := g.I + 1
	var name string
	switch g.R.Intn(5) {
	case 0:
		name = fmt.Sprintf("%s-%04d", slug, n)
	case 1:
		name = fmt.Sprintf("%s_%d-%02d-%02d_v%d", strings.ReplaceAll(slug, "-", "_"), yr, g.R.Range(1, 12), g.R.Range(1, 28), g.R.Range(1, 4))
	case 2:
		name = fmt.Sprintf("%s final %d", strings.ReplaceAll(slug, "-", " "), n)
	case 3:
		name = fmt.Sprintf("%s%s%d", strings.ToUpper(slug[:1]), strings.ReplaceAll(slug[1:], "-", ""), 100+n)
	default:
		name = fmt.Sprintf("%s-%d-%03d", slug, yr, n)
	}
	return fmt.Sprintf("%s/%d/%s.%s", s.Dept, yr, name, ext)
}

// Build produces every document of a split in memory.
func Build(seed uint64, split string) ([]File, error) {
	specs := registry[split]
	if len(specs) == 0 {
		return nil, fmt.Errorf("no document types are registered for split %q", split)
	}
	var out []File
	seen := map[string]bool{}
	for _, s := range specs {
		cs := combos(seed, s)
		for i := 0; i < s.N; i++ {
			c := cs[i%len(cs)]
			lang, format := c[0], c[1]
			if format == "pdf" && !Locs[lang].Latin1 {
				format = "docx"
			}
			g := newG(seed, s, i, lang, format, i%2 == 0)
			g.Ext = format
			data := s.Gen(g)
			path := fileName(g, s, g.Ext)
			if seen[path] {
				return nil, fmt.Errorf("duplicate path %s", path)
			}
			seen[path] = true
			sum := sha256.Sum256(data)
			notes := g.notes
			if g.Reserved {
				notes = append(notes, "reserved ranges: documentation domains, fiction phone ranges and documentation IP blocks where the country has them")
			} else {
				notes = append(notes, "ordinary-looking invented values: random-label domains, phone numbers from blocks the numbering plan leaves unallocated, class E addresses")
			}
			must := g.mustNot
			sort.Slice(must, func(a, b int) bool { return must[a].Class+must[a].Reason < must[b].Class+must[b].Reason })
			out = append(out, File{Path: path, Data: data, Label: Label{
				Path: path, SHA256: hex.EncodeToString(sum[:]), Size: len(data), Split: split, Language: lang, DocType: s.ID,
				Department: s.Dept, Format: g.Fmt, Encoding: g.enc, Expected: g.expects(), MustNot: must, Tier: g.tier(),
				ReservedUsed: g.Reserved, Notes: notes}})
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}

func checkDirs(out, labels string) error {
	if out == "" || labels == "" {
		return errors.New("--out and --labels are both required")
	}
	ao, err1 := filepath.Abs(out)
	al, err2 := filepath.Abs(labels)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	for _, pair := range [][2]string{{ao, al}, {al, ao}} {
		rel, err := filepath.Rel(pair[0], pair[1])
		if err == nil && !strings.HasPrefix(rel, "..") {
			return errors.New("--out and --labels must be separate directories, neither inside the other, so the product can never read the labels")
		}
	}
	return nil
}

func writeFile(root, rel string, data []byte) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // the corpus is read by tools running as other users
		return err
	}
	if err := os.WriteFile(p, data, 0o644); err != nil { //nolint:gosec // the corpus is read by tools running as other users
		return err
	}
	return os.Chtimes(p, docfmt.Clock, docfmt.Clock)
}

// Generate writes a split to out and its labels to labelsDir.
func Generate(out, labelsDir string, seed uint64, split string) error {
	if err := checkDirs(out, labelsDir); err != nil {
		return err
	}
	if split != "dev" && split != "test" && split != "blind" && split != prSplit {
		return fmt.Errorf("--split must be dev, test, blind or practice, got %q", split)
	}
	files, err := Build(seed, split)
	if err != nil {
		return err
	}
	var lines []byte
	for _, f := range files {
		if err := writeFile(out, f.Path, f.Data); err != nil {
			return err
		}
		b, err := json.Marshal(f.Label)
		if err != nil {
			return err
		}
		lines = append(append(lines, b...), '\n')
	}
	return writeFile(labelsDir, "labels.jsonl", lines)
}
