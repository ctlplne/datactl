package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"slices"
	"sort"
	"strings"
)

// A complete export (docs/reference/export-format.md) has the envelope of an
// evidence bundle, the whole audit trail and every table as JSON Lines.
const (
	schemaExport = "datactl.export/v1"
	schemaTables = "datactl.tables/v1"

	// An export has no size limit of its own: it is as large as the
	// installation was. These numbers only stop a hostile file.
	maxExportEntries = 65_535
	maxExportBytes   = 4 << 40
	maxRow           = 64 << 20
)

var exportFiles = []string{"README.txt", "LEAVING.txt", "leaving.json", "keys.json", "audit.jsonl", "checkpoints.jsonl", "tables.json"}

type tableColumn struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Refers string `json:"refers_to"`
}

type tableDoc struct {
	Name    string        `json:"name"`
	About   string        `json:"about"`
	Key     []string      `json:"key"`
	Rows    int64         `json:"rows"`
	Files   []string      `json:"files"`
	Columns []tableColumn `json:"columns"`
}

// names are the identifiers of the rows of a table, as sorted hashes. An
// installation can have millions of rows.
type names []uint64

func hashOf(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

func (n names) has(s string) bool {
	_, ok := slices.BinarySearch(n, hashOf(s))
	return ok
}

func (v *verifier) readTables() []tableDoc {
	raw, ok := v.readSmall("tables.json", maxManifest)
	if !ok {
		return nil
	}
	var doc struct {
		Schema string     `json:"schema"`
		Tables []tableDoc `json:"tables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Schema != schemaTables {
		v.fail("tables.invalid", "tables.json", "tables.json does not describe tables.")
		return nil
	}
	return doc.Tables
}

// checkTables compares every table with its description: the files, the number
// of rows, the columns, one row per key, and that references lead somewhere.
func (v *verifier) checkTables() {
	docs := v.readTables()
	described, seen := map[string]bool{}, map[string]bool{}
	ids := map[string]names{}
	for _, d := range docs {
		if seen[d.Name] {
			v.fail("tables.invalid", "tables.json", "The table %s is described twice.", printable(d.Name))
			return
		}
		seen[d.Name] = true
		for _, f := range d.Files {
			described[f] = true
			if v.entries[f] == nil {
				v.fail("table.missing", "tables.json", "The file %s of the table %s is not in the archive.", printable(f), printable(d.Name))
			}
		}
		ids[d.Name] = v.checkRows(d)
	}
	for name := range v.entries {
		if strings.HasPrefix(name, "tables/") && !described[name] {
			v.fail("table.unknown", name, "tables.json does not describe this file.")
		}
	}
	for _, d := range docs {
		v.checkReferences(d, ids)
	}
	v.checkSubjects(ids)
}

func (v *verifier) rows(d tableDoc, fn func(file string, n int64, raw []byte, row map[string]json.RawMessage) bool) {
	for _, f := range d.Files {
		going := true
		v.eachLine(f, func(n int64, line []byte) bool {
			var row map[string]json.RawMessage
			if err := json.Unmarshal(line, &row); err != nil {
				v.fail("table.row", f, "Line %d is not a JSON object.", n)
				return true
			}
			going = fn(f, n, line, row)
			return going
		})
		if !going {
			return
		}
	}
}

func (v *verifier) checkRows(d tableDoc) names {
	var total, wrong int64
	var keys, own names
	var key strings.Builder
	v.rows(d, func(f string, n int64, _ []byte, row map[string]json.RawMessage) bool {
		total++
		if len(row) != len(d.Columns) || slices.ContainsFunc(d.Columns, func(c tableColumn) bool { return row[c.Name] == nil }) {
			if wrong++; wrong <= 5 {
				v.fail("table.columns", f, "Line %d does not have the columns that tables.json lists for %s.", n, printable(d.Name))
			}
		}
		key.Reset()
		for _, k := range d.Key {
			key.Write(row[k])
			key.WriteByte(0)
		}
		keys = append(keys, hashOf(key.String()))
		if raw, ok := row["id"]; ok {
			var id string
			if json.Unmarshal(raw, &id) == nil {
				own = append(own, hashOf(id))
			}
		}
		return true
	})
	if total != d.Rows {
		v.fail("table.rows", "tables.json", "The table %s has %d rows; tables.json says %d.", printable(d.Name), total, d.Rows)
	}
	slices.Sort(keys)
	if n := len(keys) - len(slices.Compact(keys)); n > 0 {
		v.fail("table.key", "tables.json", "%d rows of the table %s repeat the key of another row.", n, printable(d.Name))
	}
	slices.Sort(own)
	return own
}

// checkReferences counts identifiers that name no row. Some are normal: datactl
// removes old scans and keeps the reference, for example.
func (v *verifier) checkReferences(d tableDoc, ids map[string]names) {
	loose := map[string]int64{}
	var refs []tableColumn
	for _, c := range d.Columns {
		if _, here := ids[c.Refers]; c.Refers != "" && here {
			refs = append(refs, c)
		}
	}
	if len(refs) == 0 {
		return
	}
	v.rows(d, func(_ string, _ int64, _ []byte, row map[string]json.RawMessage) bool {
		for _, c := range refs {
			var one string
			var many []string
			switch raw := row[c.Name]; {
			case json.Unmarshal(raw, &one) == nil && one != "":
				many = []string{one}
			default:
				_ = json.Unmarshal(raw, &many)
			}
			for _, id := range many {
				if !ids[c.Refers].has(id) {
					loose[c.Name]++
				}
			}
		}
		return true
	})
	for _, c := range refs {
		if n := loose[c.Name]; n > 0 {
			v.add(sevNote, "table.reference", "", "%d identifiers in %s.%s name no row of %s. The row was removed before the export, or never had one.", n, printable(d.Name), printable(c.Name), c.Refers)
		}
	}
}

// kept are rows that datactl never deletes. The audit trail proves that they
// existed, so an export without one of them is not complete.
var kept = map[string]string{"change": "changes", "case": "cases", "access_approval": "access_approvals", "source": "sources", "policy": "policy_sets", "user": "users"}

// checkSubjects looks up what the audit trail is about.
func (v *verifier) checkSubjects(ids map[string]names) {
	missing := map[string]string{}
	for target, seq := range v.targets {
		typ, id, _ := strings.Cut(target, " ")
		if table := kept[typ]; table != "" && ids[table] != nil && !ids[table].has(id) {
			missing[target] = fmt.Sprintf("Audit record %d is about %s, which is not in the table %s.", seq, printable(id), table)
		}
	}
	list := make([]string, 0, len(missing))
	for _, m := range missing {
		list = append(list, m)
	}
	sort.Strings(list)
	for i, m := range list {
		if i == 20 {
			v.fail("table.incomplete", "tables.json", "%d more are missing.", len(list)-i)
			break
		}
		v.fail("table.incomplete", "tables.json", "%s", m)
	}
}

// printTable writes one table of an export, as it is or for a spreadsheet.
func (v *verifier) printTable(name string, asCSV bool, out io.Writer) error {
	docs := v.readTables()
	i := slices.IndexFunc(docs, func(d tableDoc) bool { return d.Name == name })
	if i < 0 {
		var have []string
		for _, d := range docs {
			have = append(have, d.Name)
		}
		return fmt.Errorf("there is no table %q; there are: %s", name, strings.Join(have, ", "))
	}
	d := docs[i]
	var err error
	if !asCSV {
		v.rows(d, func(_ string, _ int64, raw []byte, _ map[string]json.RawMessage) bool {
			_, err = out.Write(append(bytes.Clone(raw), '\n'))
			return err == nil
		})
		return err
	}
	w := csv.NewWriter(out)
	head := make([]string, len(d.Columns))
	for i, c := range d.Columns {
		head[i] = c.Name
	}
	if err := w.Write(head); err != nil {
		return err
	}
	v.rows(d, func(_ string, _ int64, _ []byte, row map[string]json.RawMessage) bool {
		cells := make([]string, len(d.Columns))
		for i, c := range d.Columns {
			cells[i] = cell(row[c.Name])
		}
		err = w.Write(cells)
		return err == nil
	})
	w.Flush()
	if err == nil {
		err = w.Error()
	}
	return err
}

// cell turns a JSON value into text. A text that a spreadsheet would run as a
// formula gets a quotation mark in front: names of files and accounts come
// from other systems.
func cell(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return string(raw)
	}
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
