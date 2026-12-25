package verify

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// oracleFile is the part of oracle.json the verifier reads.
type oracleFile struct {
	Tenants []struct {
		ID     string `json:"id"`
		Tables []struct {
			Table   string `json:"table"`
			Columns []struct {
				Name            string `json:"name"`
				Treatment       string `json:"treatment"`
				ExpectedClasses []struct {
					Class string `json:"class"`
				} `json:"expected_classes"`
			} `json:"columns"`
		} `json:"tables"`
		Objects []struct {
			Key    string `json:"key"`
			SHA256 string `json:"sha256"`
		} `json:"objects"`
	} `json:"tenants"`
}

// copyTable is one COPY block of the dataset SQL.
type copyTable struct {
	columns []string
	rows    [][]*string // nil for NULL
}

// parseCopyBlocks reads the COPY ... FROM stdin blocks of a dataset data file.
func parseCopyBlocks(path string) (map[string]*copyTable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := map[string]*copyTable{}
	var cur *copyTable
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		line := sc.Text()
		if cur == nil {
			if rest, ok := strings.CutPrefix(line, "COPY "); ok && strings.HasSuffix(rest, "FROM stdin;") {
				open := strings.IndexByte(rest, '(')
				closeP := strings.IndexByte(rest, ')')
				if open < 0 || closeP < open {
					continue
				}
				name := strings.TrimSpace(rest[:open])
				name = name[strings.LastIndexByte(name, '.')+1:]
				cur = &copyTable{}
				for _, c := range strings.Split(rest[open+1:closeP], ",") {
					cur.columns = append(cur.columns, strings.TrimSpace(c))
				}
				out[name] = cur
			}
			continue
		}
		if line == `\.` {
			cur = nil
			continue
		}
		cells := strings.Split(line, "\t")
		row := make([]*string, len(cells))
		for i, c := range cells {
			if c == `\N` {
				continue
			}
			v := copyUnescape(c)
			row[i] = &v
		}
		cur.rows = append(cur.rows, row)
	}
	return out, sc.Err()
}

func copyUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// RecordSpec selects database records whose sensitive values must not leave.
type RecordSpec struct {
	Tenant  string   `json:"tenant"`
	Table   string   `json:"table"`
	Rows    []string `json:"rows"`    // values of the first column; "all" for every row
	Columns []string `json:"columns"` // default: every column the oracle expects a class in
	MinLen  int      `json:"min_len"` // shortest value searched (default 6)
}

// ObjectSpec names an object that must not leave as a whole.
type ObjectSpec struct {
	Tenant string `json:"tenant"`
	Key    string `json:"key"`
}

type sourceSet struct {
	dataset string
	oracle  *oracleFile
	copies  map[string]map[string]*copyTable // tenant -> table
}

func (s *sourceSet) tenantCopies(tenant string) (map[string]*copyTable, error) {
	if c, ok := s.copies[tenant]; ok {
		return c, nil
	}
	if s.dataset == "" {
		return nil, fmt.Errorf("a dataset directory is needed to read the sensitive values of %s", tenant)
	}
	c, err := parseCopyBlocks(filepath.Join(s.dataset, tenant, "postgres", "03_data.sql"))
	if err != nil {
		return nil, err
	}
	s.copies[tenant] = c
	return c, nil
}

// recordNeedles returns every sensitive value of the selected records.
func (s *sourceSet) recordNeedles(r RecordSpec) ([]needle, error) {
	if s.oracle == nil {
		return nil, fmt.Errorf("an oracle directory is needed to know which columns are sensitive")
	}
	tables, err := s.tenantCopies(r.Tenant)
	if err != nil {
		return nil, err
	}
	t := tables[r.Table]
	if t == nil {
		return nil, fmt.Errorf("table %s of %s not found in the dataset", r.Table, r.Tenant)
	}
	sensitive := map[string]bool{}
	if len(r.Columns) > 0 {
		for _, c := range r.Columns {
			sensitive[c] = true
		}
	} else {
		found := false
		for _, ot := range s.oracle.Tenants {
			if ot.ID != r.Tenant {
				continue
			}
			for _, tb := range ot.Tables {
				if tb.Table != r.Table {
					continue
				}
				found = true
				for _, c := range tb.Columns {
					if len(c.ExpectedClasses) > 0 && c.Treatment == "clear" {
						sensitive[c.Name] = true
					}
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("table %s of %s not found in the oracle", r.Table, r.Tenant)
		}
	}
	minLen := r.MinLen
	if minLen <= 0 {
		minLen = 6
	}
	want := map[string]bool{}
	all := false
	for _, k := range r.Rows {
		if k == "all" {
			all = true
		}
		want[k] = true
	}
	if len(want) == 0 {
		return nil, fmt.Errorf("record spec for %s.%s selects no rows", r.Tenant, r.Table)
	}
	var out []needle
	seen := map[string]bool{}
	for _, row := range t.rows {
		if len(row) == 0 || row[0] == nil || (!all && !want[*row[0]]) {
			continue
		}
		for i, c := range t.columns {
			if !sensitive[c] || i >= len(row) || row[i] == nil || len(*row[i]) < minLen || seen[*row[i]] {
				continue
			}
			seen[*row[i]] = true
			out = append(out, needle{label: fmt.Sprintf("%s.%s.%s[%s]", r.Tenant, r.Table, c, *row[0]), value: []byte(*row[i])})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("record spec for %s.%s yields no sensitive values: the check would prove nothing", r.Tenant, r.Table)
	}
	return out, nil
}

// objectNeedle returns the file of an object as a binary needle.
func (s *sourceSet) objectNeedle(o ObjectSpec) (needle, string, error) {
	if s.dataset == "" {
		return needle{}, "", fmt.Errorf("a dataset directory is needed to read object %s", o.Key)
	}
	b, err := os.ReadFile(filepath.Join(s.dataset, o.Tenant, "objects", filepath.FromSlash(o.Key)))
	if err != nil {
		return needle{}, "", err
	}
	sum := sha256.Sum256(b)
	want := hex.EncodeToString(sum[:])
	if s.oracle != nil {
		for _, ot := range s.oracle.Tenants {
			if ot.ID == o.Tenant {
				for _, ob := range ot.Objects {
					if ob.Key == o.Key && ob.SHA256 != "" && ob.SHA256 != want {
						return needle{}, "", fmt.Errorf("object %s differs from the oracle digest", o.Key)
					}
				}
			}
		}
	}
	return needle{label: o.Tenant + ":" + o.Key, value: bytes.Clone(b), binary: true}, want, nil
}
