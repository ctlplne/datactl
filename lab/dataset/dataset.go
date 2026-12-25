// Package dataset builds the fictional companies used to evaluate datactl and
// the expected results that an evaluator compares with the product.
//
// Everything is derived from a seed and a fixed clock. Expected answers come
// from how the data is generated (each sensitive value is counted as it is
// written) and never from running any product code.
package dataset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/ctlplne/datactl/internal/taxonomy"
	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/dataset/docfmt"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// Commands returns the dataset commands.
func Commands() []cli.Command {
	var gen, del struct {
		out, oracle string
		seed        uint64
	}
	flags := func(v *struct {
		out, oracle string
		seed        uint64
	}) func(*flag.FlagSet) {
		return func(fs *flag.FlagSet) {
			fs.StringVar(&v.out, "out", "", "directory for the estate the product may read")
			fs.StringVar(&v.oracle, "oracle", "", "directory for the expected results; must not be inside --out")
			fs.Uint64Var(&v.seed, "seed", 1, "seed; the same seed gives byte-identical output")
		}
	}
	return []cli.Command{
		{Name: "dataset generate", Summary: "write the two-tenant PostgreSQL and object-store estate and its oracle", Flags: flags(&gen),
			Run: func(_ context.Context, _ []string) error { return Generate(gen.out, gen.oracle, gen.seed) }},
		{Name: "dataset delta", Summary: "write the day 2 changes (new, changed, renamed, deleted file and a permission change)", Flags: flags(&del),
			Run: func(_ context.Context, _ []string) error { return Delta(del.out, del.oracle, del.seed) }},
	}
}

type tenantEstate struct {
	t           Tenant
	emps, custs []Person
	pg          pgEstate
	objs        []*obj
	iam         IAM
}

func buildEstate(seed uint64) []*tenantEstate {
	var out []*tenantEstate
	for _, t := range Tenants() {
		te := &tenantEstate{t: t, emps: t.employees(seed), custs: t.customers(seed)}
		te.pg = buildPG(seed, t, te.emps, te.custs)
		te.objs = buildObjects(seed, t, te.emps, te.custs)
		te.iam = buildIAM(t)
		out = append(out, te)
	}
	return out
}

func checkDirs(out, oracle string) error {
	if out == "" || oracle == "" {
		return errors.New("--out and --oracle are both required")
	}
	ao, err1 := filepath.Abs(out)
	ar, err2 := filepath.Abs(oracle)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	for _, pair := range [][2]string{{ao, ar}, {ar, ao}} {
		rel, err := filepath.Rel(pair[0], pair[1])
		if err == nil && !strings.HasPrefix(rel, "..") {
			return errors.New("--out and --oracle must be separate directories, neither inside the other, so the product can never read the oracle")
		}
	}
	return nil
}

func write(root, rel string, data []byte) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // the estate is read by loaders running as other users
		return err
	}
	if err := os.WriteFile(p, data, 0o644); err != nil { //nolint:gosec // the estate is read by loaders running as other users
		return err
	}
	return os.Chtimes(p, docfmt.Clock, docfmt.Clock)
}

type manifestEntry struct {
	Key         string            `json:"key"`
	ContentType string            `json:"content_type"`
	Size        int               `json:"size"`
	Metadata    map[string]string `json:"metadata"`
}

type manifest struct {
	Bucket  string          `json:"bucket"`
	Objects []manifestEntry `json:"objects"`
}

func manifestFor(bucket string, objs []*obj) manifest {
	m := manifest{Bucket: bucket}
	for _, o := range objs {
		m.Objects = append(m.Objects, manifestEntry{o.key, contentType(o.key), len(o.data), map[string]string{"owner": o.owner}})
	}
	return m
}

type connection struct {
	Postgres map[string]string `json:"postgres"`
	Objects  map[string]string `json:"objects"`
}

// Generate writes the day one estate to out and the oracle to oracleDir.
func Generate(out, oracleDir string, seed uint64) error {
	if err := checkDirs(out, oracleDir); err != nil {
		return err
	}
	est := buildEstate(seed)
	conns := map[string]connection{}
	orc := Oracle{SchemaVersion: SchemaVersion, Seed: seed, Clock: docfmt.Clock.Format("2006-01-02T15:04:05Z"),
		Note: "Expected results for datactl-lab dataset generate. Counts are the exact number of generated values; they come from the generator, never from product output."}
	acc := Access{SchemaVersion: SchemaVersion, Seed: seed, Note: "Who should be able to read what, with the path that grants it, and the one grant remediation must remove."}
	for _, te := range est {
		base := te.t.ID
		names := make([]string, 0, len(te.pg.files))
		for n := range te.pg.files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if err := write(out, base+"/postgres/"+n, []byte(te.pg.files[n])); err != nil {
				return err
			}
		}
		for _, o := range te.objs {
			if err := write(out, base+"/objects/"+o.key, o.data); err != nil {
				return err
			}
		}
		if err := write(out, base+"/manifest.json", marshal(manifestFor(te.iam.Bucket, te.objs))); err != nil {
			return err
		}
		if err := write(out, base+"/iam.json", marshal(te.iam)); err != nil {
			return err
		}
		conns[base] = connection{
			Postgres: map[string]string{"database": "appdb", "role": "scanner_ro", "password": te.pg.password, "note": "load each tenant into its own PostgreSQL cluster; role names repeat across tenants"},
			Objects:  map[string]string{"bucket": te.iam.Bucket, "principal": "svc-datactl-scanner"},
		}
		orc.Tenants = append(orc.Tenants, tenantOracle(te, te.objs))
		keys := make([]string, len(te.objs))
		for i, o := range te.objs {
			keys[i] = o.key
		}
		acc.Tenants = append(acc.Tenants, tenantAccess(te.t, te.iam, keys, te.pg.tables))
	}
	if err := write(out, "connections.json", marshal(conns)); err != nil {
		return err
	}
	if err := write(oracleDir, "oracle.json", marshal(orc)); err != nil {
		return err
	}
	return write(oracleDir, "access.json", marshal(acc))
}

func shaHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func tenantOracle(te *tenantEstate, objs []*obj) TenantOracle {
	to := TenantOracle{ID: te.t.ID, Name: te.t.Name, Database: "appdb", Tables: te.pg.facts, Duplicates: []DuplicateSet{}, NearDuplicate: []NearDuplicate{}}
	byHash := map[string][]string{}
	for _, o := range objs {
		byHash[shaHex(o.data)] = append(byHash[shaHex(o.data)], o.key)
	}
	groups := map[string]string{}
	var hashes []string
	for h, ks := range byHash {
		if len(ks) > 1 {
			hashes = append(hashes, h)
		}
	}
	sort.Slice(hashes, func(i, j int) bool { return byHash[hashes[i]][0] < byHash[hashes[j]][0] })
	for i, h := range hashes {
		g := fmt.Sprintf("dup-%d", i+1)
		ks := slices.Clone(byHash[h])
		slices.Sort(ks)
		to.Duplicates = append(to.Duplicates, DuplicateSet{Group: g, Keys: ks})
		for _, k := range ks {
			groups[k] = g
		}
	}
	for _, o := range objs {
		tier := o.tally.Tier()
		if tier == taxonomy.TierPublic && !strings.HasPrefix(o.key, "public/") {
			tier = taxonomy.TierInternal
		}
		if o.coverage != CoverageComplete {
			tier = "unknown"
		}
		must := o.must
		if must == nil {
			must = []string{}
		}
		f := ObjectFact{Key: o.key, SHA256: shaHex(o.data), Size: len(o.data), Coverage: o.coverage, CoverageReason: o.reason, Owner: o.owner,
			Expected: orEmpty(o.tally.Counts()), MustNotReport: must, ExpectedTier: tier, DuplicateGroup: groups[o.key], Nested: o.nested, Note: o.note}
		if o.key == "finance/payroll-export-2025-09-rev2.xlsx" {
			f.NearDuplicateOf = "finance/payroll-export-2025-09.xlsx"
			to.NearDuplicate = append(to.NearDuplicate, NearDuplicate{A: f.NearDuplicateOf, B: o.key, Difference: "one salary cell differs", ChangedRows: 1})
		}
		to.Objects = append(to.Objects, f)
	}
	to.computeTotals()
	return to
}

// DeltaOp is one step of the day 2 script the loader applies.
type DeltaOp struct {
	Op          string `json:"op"` // put, rename, delete or set_iam
	Key         string `json:"key,omitempty"`
	From        string `json:"from,omitempty"`
	To          string `json:"to,omitempty"`
	File        string `json:"file,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Owner       string `json:"owner,omitempty"`
}

// Change states what a day 2 step means for the oracle.
type Change struct {
	Kind   string `json:"kind"` // new_unclassified, changed, renamed, deleted, permission_change
	Key    string `json:"key"`
	From   string `json:"from,omitempty"`
	Detail string `json:"detail"`
}

// applyDelta mutates the estate into its day 2 state and returns the script and the changes.
func applyDelta(seed uint64, te *tenantEstate) ([]DeltaOp, []Change) {
	t := te.t
	r := synth.New(seed, t.ID+"/day2")
	var ops []DeltaOp
	var changes []Change
	byKey := func(k string) int {
		for i, o := range te.objs {
			if o.key == k {
				return i
			}
		}
		panic("dataset: missing object " + k)
	}

	// Changed: ten more customers appended to the export.
	ck := "exports/customers-2025-09.csv"
	tl := Tally{}
	rows := [][]string{{"name", "email", "phone", "date_of_birth", "national_id"}}
	for _, p := range te.custs[:40] {
		nat := ""
		if p.NatID != "" {
			nat = tl.Add(t.NatID, p.NatID)
		}
		rows = append(rows, []string{tl.Add("personal.name", p.Name.Display), tl.Add("personal.email", p.Email), tl.Add("personal.phone", p.Phone), tl.Add("personal.dob", isoDate(p.DOB)), nat})
	}
	i := byKey(ck)
	te.objs[i] = newObj(ck, te.objs[i].owner, csvBytes(rows), tl)
	ops = append(ops, DeltaOp{Op: "put", Key: ck, ContentType: contentType(ck), Owner: te.objs[i].owner})
	changes = append(changes, Change{"changed", ck, "", "ten customer rows appended; counts grow accordingly"})

	// Renamed: same bytes under a new key.
	old := "contracts/nda-" + t.vendorSlug() + ".odt"
	nw := "contracts/signed/nda-" + t.vendorSlug() + "-signed.odt"
	i = byKey(old)
	moved := *te.objs[i]
	moved.key = nw
	te.objs[i] = &moved
	ops = append(ops, DeltaOp{Op: "put", Key: nw, ContentType: contentType(nw), Owner: moved.owner}, DeltaOp{Op: "rename", From: old, To: nw})
	changes = append(changes, Change{"renamed", nw, old, "identical bytes; the product should recognise the same content, not a new document"})

	// Deleted.
	del := "mail/export/2025-09-17-refund-request.eml"
	i = byKey(del)
	te.objs = slices.Delete(te.objs, i, i+1)
	ops = append(ops, DeltaOp{Op: "delete", Key: del})
	changes = append(changes, Change{"deleted", del, "", "the object is gone; findings for it must close, not linger"})

	// New and not yet classified.
	p := t.person(r, true)
	p.IBAN = synth.IBAN(r, t.IBANCC)
	nl := Tally{}
	nk := "hr/new-starter-forms-2025-10.docx"
	doc := []string{"New starter form", "Name: " + nl.Add("personal.name", p.Name.Display), "Date of birth: " + nl.Add("personal.dob", isoDate(p.DOB)), "National identifier: " + nl.Add(t.NatID, p.NatID),
		"Home address: " + nl.Add("personal.address", p.addressLine(t)), "Mobile: " + nl.Add("personal.phone", p.Phone), "Pay to: " + nl.Add("financial.iban", p.IBAN)}
	te.objs = append(te.objs, newObj(nk, "people@"+t.Domain, docfmt.DOCX(doc), nl))
	te.objs[len(te.objs)-1].note = "added on day 2 and never scanned before"
	ops = append(ops, DeltaOp{Op: "put", Key: nk, ContentType: contentType(nk), Owner: "people@" + t.Domain})
	changes = append(changes, Change{"new_unclassified", nk, "", "a new object with restricted identifiers"})

	// Permission change: every employee can now read the board folder.
	for gi := range te.iam.Groups {
		if te.iam.Groups[gi].Name == "all-staff" {
			te.iam.Groups[gi].Prefixes = append(te.iam.Groups[gi].Prefixes, "board/")
		}
	}
	ops = append(ops, DeltaOp{Op: "set_iam", File: "iam.json"})
	changes = append(changes, Change{"permission_change", "board/board-memo-2025-q3.docx", "", "group all-staff gained read on board/, so every employee and the intern can read the board memo"})
	return ops, changes
}

// DeltaOracle is the document written as oracle-day2.json.
type DeltaOracle struct {
	SchemaVersion int                `json:"schema_version"`
	Seed          uint64             `json:"seed"`
	Note          string             `json:"note"`
	Tenants       []DeltaTenantFacts `json:"tenants"`
}

// DeltaTenantFacts holds the day 2 state of a tenant's objects.
type DeltaTenantFacts struct {
	ID            string          `json:"id"`
	Changes       []Change        `json:"changes"`
	Objects       []ObjectFact    `json:"objects"`
	Duplicates    []DuplicateSet  `json:"duplicates"`
	NearDuplicate []NearDuplicate `json:"near_duplicates"`
}

// Delta writes the day 2 script and files to out/day2 and the oracle changes to oracleDir.
func Delta(out, oracleDir string, seed uint64) error {
	if err := checkDirs(out, oracleDir); err != nil {
		return err
	}
	est := buildEstate(seed)
	do := DeltaOracle{SchemaVersion: SchemaVersion, Seed: seed, Note: "Full day 2 object facts plus the list of changes. Postgres facts do not change on day 2."}
	acc := Access{SchemaVersion: SchemaVersion, Seed: seed, Note: "Access facts after the day 2 permission change."}
	for _, te := range est {
		ops, changes := applyDelta(seed, te)
		base := "day2/" + te.t.ID
		var puts []*obj
		for _, op := range ops {
			if op.Op == "put" {
				for _, o := range te.objs {
					if o.key == op.Key {
						puts = append(puts, o)
					}
				}
			}
		}
		for _, o := range puts {
			if err := write(out, base+"/put/"+o.key, o.data); err != nil {
				return err
			}
		}
		if err := write(out, base+"/ops.json", marshal(ops)); err != nil {
			return err
		}
		if err := write(out, base+"/iam.json", marshal(te.iam)); err != nil {
			return err
		}
		to := tenantOracle(te, te.objs)
		do.Tenants = append(do.Tenants, DeltaTenantFacts{ID: te.t.ID, Changes: changes, Objects: to.Objects, Duplicates: to.Duplicates, NearDuplicate: to.NearDuplicate})
		keys := make([]string, len(te.objs))
		for i, o := range te.objs {
			keys[i] = o.key
		}
		acc.Tenants = append(acc.Tenants, tenantAccess(te.t, te.iam, keys, te.pg.tables))
	}
	if err := write(oracleDir, "oracle-day2.json", marshal(do)); err != nil {
		return err
	}
	return write(oracleDir, "access-day2.json", marshal(acc))
}
