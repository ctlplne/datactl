// Package leaving helps a customer to stop using datactl: a complete export
// that can be read and checked without it, and a report of what datactl left
// behind at every provider and how to take it away.
//
// The format of the export is in docs/reference/export-format.md. Like an
// evidence bundle it is a signed archive, and datactl-verify checks it. Unlike
// a bundle it holds everything, with names and texts, because it is for the
// customer and not for an outside reader. What stays out is written into the
// export with the reason: credentials, hashes of tokens and internal queues.
package leaving

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/archive"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/version"
)

// Schema is the format version written into every export.
const Schema = "datactl.export/v1"

const (
	schemaTables     = "datactl.tables/v1"
	schemaRows       = "datactl.rows/v1"
	schemaCheckpoint = "datactl.checkpoint-record/v1"

	partBytes = 256 << 20 // a table larger than this goes into several files
	fetchRows = 1000
)

// Service makes exports and leaving reports.
type Service struct {
	DB       *db.DB
	Keys     *keys.Manager
	Instance string
	Now      func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// column is one column of an exported table.
type column struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Prefix string `json:"id,omitempty"`        // the identifiers begin with this
	Refers string `json:"refers_to,omitempty"` // the table whose rows they name
	choice *choice
	list   bool // several identifiers in one value
}

type left struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// tableDoc describes one table in tables.json.
type tableDoc struct {
	Name    string   `json:"name"`
	About   string   `json:"about"`
	Key     []string `json:"key"`
	Rows    int64    `json:"rows"`
	Files   []string `json:"files"`
	Columns []column `json:"columns"`
	Without []left   `json:"without,omitempty"`
	Only    string   `json:"only,omitempty"` // which rows are here, when not all are
}

// tablesDoc is tables.json: enough to read every file without the server.
type tablesDoc struct {
	Schema string     `json:"schema"`
	Tables []tableDoc `json:"tables"`
	Absent []left     `json:"absent"`
}

type manifest struct {
	Schema      string           `json:"schema"`
	ExportID    string           `json:"export_id"`
	Product     map[string]any   `json:"product"`
	Instance    string           `json:"instance"`
	Tenant      string           `json:"tenant"`
	CreatedAt   string           `json:"created_at"`
	RequestedBy string           `json:"requested_by"`
	SigningKey  string           `json:"signing_key"`
	Audit       map[string]any   `json:"audit"`
	Files       []archive.File   `json:"files"`
	Gaps        []map[string]any `json:"gaps"`
}

// Export writes everything that datactl holds for the tenant of p to out, from
// one moment. An export without a manifest at its end was cut off.
func (s *Service) Export(ctx context.Context, p *authn.Principal, out io.Writer) (err error) {
	id := ids.New()
	target := audit.Target{Type: "export", ID: ids.Format("exp", id)}
	var signer crypto.SigningKey
	// The trail in the export begins to end with the record that somebody asked
	// for it, and a signed checkpoint covers it.
	if err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if signer, err = s.Keys.Signer(ctx, tx, p.Tenant, crypto.PurposeEvidence); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "export.start", Outcome: audit.Pending, Target: target}); err != nil {
			return err
		}
		_, err = audit.SignCheckpoint(ctx, tx, s.Keys, p.Tenant, s.Instance)
		return err
	}); err != nil {
		return err
	}
	z := archive.New(out, archive.Limits{})
	rows := int64(0)
	defer func() {
		ev := audit.Event{Actor: p.Actor(), Action: "export.finish", Outcome: audit.Success, Target: target, Detail: map[string]any{"rows": rows, "bytes": z.Size(), "digest": z.Digest()}}
		if err != nil {
			ev.Outcome, ev.Detail = audit.Failed, map[string]any{"bytes": z.Size()}
		}
		done, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		err = errors.Join(err, s.DB.InTenant(done, p.Tenant, func(ctx context.Context, tx db.Tx) error { return audit.Append(ctx, tx, p.Tenant, ev) }))
	}()
	m := manifest{Schema: Schema, ExportID: target.ID, Product: map[string]any{"name": "datactl", "version": version.Get().Version}, Instance: s.Instance,
		Tenant: ids.Format("ten", p.Tenant), RequestedBy: ids.Format("usr", p.ID), SigningKey: signer.Public().ID(), Gaps: []map[string]any{}}
	var history []keys.PublicKey
	doc := tablesDoc{Schema: schemaTables}
	var report *Report
	err = s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if z.Size() > 0 {
			// A second attempt after a broken connection cannot take back what
			// the reader has already received.
			return errors.New("leaving: the export was interrupted")
		}
		if err := trail(ctx, tx, z, &m); err != nil {
			return err
		}
		have, err := schema(ctx, tx)
		if err != nil {
			return err
		}
		for _, t := range tables {
			if t.needs != "" && !p.Access.Can(t.needs) {
				doc.Absent = append(doc.Absent, left{t.name, "The person who asked for the export does not have the permission " + string(t.needs) + "."})
				continue
			}
			d, err := writeTable(ctx, tx, z, t, have[t.name])
			if err != nil {
				return fmt.Errorf("leaving: table %s: %w", t.name, err)
			}
			rows += d.Rows
			doc.Tables = append(doc.Tables, *d)
		}
		if report, err = s.report(ctx, tx); err != nil {
			return err
		}
		history, err = keys.PublicKeys(ctx, tx, "")
		return err
	})
	if err != nil {
		return err
	}
	for name, why := range absent {
		if why != "" {
			doc.Absent = append(doc.Absent, left{name, why})
		}
	}
	slices.SortFunc(doc.Absent, func(a, b left) int { return strings.Compare(a.Name, b.Name) })
	body, err := indented(doc)
	if err != nil {
		return err
	}
	if err := z.Whole("tables.json", schemaTables, int64(len(doc.Tables)), body); err != nil {
		return err
	}
	if body, err = indented(report); err != nil {
		return err
	}
	if err := z.Whole("leaving.json", "datactl.leaving/v1", 1, body); err != nil {
		return err
	}
	if err := z.Whole("LEAVING.txt", "text/plain", 0, []byte(report.Text())); err != nil {
		return err
	}
	if err := z.Keys(history); err != nil {
		return err
	}
	if err := z.Whole("README.txt", "text/plain", 0, []byte(readme(doc, m))); err != nil {
		return err
	}
	m.CreatedAt, m.Files = archive.Time(s.now()), z.Files()
	return z.Seal(m, signer)
}

func indented(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return append(b, '\n'), err
}

// trail writes the audit records and their signed checkpoints, the way an
// evidence bundle has them, without leaving any out.
func trail(ctx context.Context, tx db.Tx, z *archive.Writer, m *manifest) error {
	e, err := z.Create("audit.jsonl", "datactl.audit/v1")
	if err != nil {
		return err
	}
	var first, last, n int64
	firstPrev := ""
	err = each(ctx, tx, "SELECT seq, canonical, encode(prev_hash,'hex') FROM audit_events ORDER BY seq", func(r pgx.Rows) error {
		var seq int64
		var canonical, prev string
		if err := r.Scan(&seq, &canonical, &prev); err != nil {
			return err
		}
		if n == 0 {
			first, firstPrev = seq, prev
		}
		if g := audit.RestoreGap(canonical); g != nil {
			m.Gaps = append(m.Gaps, g)
		}
		last = seq
		n++
		return e.Line([]byte(canonical))
	})
	e.Close()
	if err != nil {
		return err
	}
	m.Audit = map[string]any{"events": n, "first_seq": first, "last_seq": last, "first_prev": firstPrev}
	if e, err = z.Create("checkpoints.jsonl", schemaCheckpoint); err != nil {
		return err
	}
	var covered int64
	err = each(ctx, tx, "SELECT seq, statement, translate(encode(signature,'base64'), E'\\n', '') FROM audit_checkpoints ORDER BY seq", func(r pgx.Rows) error {
		var seq int64
		var statement, sig string
		if err := r.Scan(&seq, &statement, &sig); err != nil {
			return err
		}
		covered = seq
		return e.Add(map[string]any{"schema": schemaCheckpoint, "seq": seq, "statement": statement, "signature": sig})
	})
	e.Close()
	if err == nil && covered < last {
		m.Gaps = append(m.Gaps, map[string]any{"code": "audit.unanchored", "from_seq": covered + 1, "count": last - covered,
			"detail": fmt.Sprintf("%d audit records from sequence %d on are linked by the hash chain but not covered by a signed checkpoint.", last-covered, covered+1)})
	}
	return err
}

// each reads a query in portions, so that no statement runs long and a slow
// reader of the export does not hold one open.
func each(ctx context.Context, tx db.Tx, sql string, fn func(r pgx.Rows) error) error {
	if _, err := tx.Exec(ctx, "DECLARE portion NO SCROLL CURSOR FOR "+sql); err != nil {
		return err
	}
	for {
		// The same text returns other columns for another query, so its
		// description must not be remembered.
		rows, err := tx.Query(ctx, fmt.Sprintf("FETCH %d FROM portion", fetchRows), pgx.QueryExecModeExec)
		if err != nil {
			return err
		}
		n := 0
		for rows.Next() {
			n++
			if err := fn(rows); err != nil {
				rows.Close()
				return err
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if n < fetchRows {
			_, err := tx.Exec(ctx, "CLOSE portion")
			return err
		}
	}
}

type dbColumn struct{ name, typ string }

// schema lists the columns of every table, without those the database computes.
func schema(ctx context.Context, tx db.Tx) (map[string][]dbColumn, error) {
	rows, err := tx.Query(ctx, `SELECT c.relname::text, a.attname::text, format_type(a.atttypid, a.atttypmod) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid
		WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p') AND NOT c.relispartition AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = '' ORDER BY c.relname, a.attnum`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]dbColumn{}
	for rows.Next() {
		var t string
		var c dbColumn
		if err := rows.Scan(&t, &c.name, &c.typ); err != nil {
			return nil, err
		}
		out[t] = append(out[t], c)
	}
	return out, rows.Err()
}

// describe says which columns of a table go into the export and what their
// identifiers mean.
func (t table) describe(have []dbColumn) (cols []column, without []left) {
	for _, c := range have {
		if c.name == "tenant_id" {
			continue // the manifest names it once
		}
		if why, out := t.without[c.name]; out {
			without = append(without, left{c.name, why})
			continue
		}
		col := column{Name: c.name, Type: c.typ, list: c.typ == "uuid[]"}
		if c.typ == "uuid" || col.list {
			prefix, own := t.ids[c.name]
			if !own {
				prefix = usual[c.name]
			}
			if ch, ok := t.by[c.name]; ok {
				// Another column says what each of them names, so no single table
				// has all the rows. The prefix of each value says it too.
				col.choice, prefix = &ch, ""
			}
			col.Prefix, col.Type = prefix, "identifier"
			if col.list {
				col.Type = "identifiers"
			}
			if c.name != "id" {
				col.Refers = home[prefix]
			}
		}
		cols = append(cols, col)
	}
	return cols, without
}

// home is the table whose rows a prefix names.
var home = func() map[string]string {
	out := map[string]string{"evd": "evidence_exports"}
	for _, t := range tables {
		if p := t.ids["id"]; p != "" {
			out[p] = t.name
		}
	}
	return out
}()

// writeTable writes the rows of one table. Identifiers come first in every
// row, in their public form; the other columns follow as PostgreSQL writes
// them in JSON.
func writeTable(ctx context.Context, tx db.Tx, z *archive.Writer, t table, have []dbColumn) (*tableDoc, error) {
	cols, without := t.describe(have)
	if len(cols) == 0 {
		return nil, errors.New("the database has no such table")
	}
	d := &tableDoc{Name: t.name, About: t.about, Key: strings.Split(t.key, ","), Columns: cols, Without: without, Only: t.where, Files: []string{}}
	var sel, rest []string
	var idCols []column
	for _, c := range cols {
		q := "t." + pgx.Identifier{c.Name}.Sanitize()
		if !strings.HasPrefix(c.Type, "identifier") {
			if c.Type == "bytea" {
				q = "encode(" + q + ", 'hex') AS " + pgx.Identifier{c.Name}.Sanitize()
			}
			rest = append(rest, q)
			continue
		}
		idCols = append(idCols, c)
		if c.list {
			sel = append(sel, "array_to_string("+q+", ',')")
		} else {
			sel = append(sel, q+"::text")
		}
		if c.choice != nil {
			sel = append(sel, "t."+pgx.Identifier{c.choice.column}.Sanitize()+"::text")
		} else {
			sel = append(sel, "NULL::text")
		}
	}
	other := "'{}'::text"
	if len(rest) > 0 {
		other = "(SELECT row_to_json(r)::text FROM (SELECT " + strings.Join(rest, ", ") + ") r)"
	}
	order := strings.Split("t."+strings.Join(d.Key, ",t."), ",")
	sql := "SELECT ARRAY[" + strings.Join(append(sel, "NULL::text"), ", ") + "], " + other + " FROM datactl." + pgx.Identifier{t.name}.Sanitize() + " t"
	where := []string{}
	if slices.ContainsFunc(have, func(c dbColumn) bool { return c.name == "tenant_id" }) {
		where = append(where, "t.tenant_id = datactl.current_tenant()")
	}
	if t.where != "" {
		where = append(where, "t."+t.where)
	}
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += " ORDER BY " + strings.Join(order, ", ")

	var e *archive.Entry
	defer func() {
		if e != nil {
			e.Close()
		}
	}()
	part := func() (err error) {
		name := "tables/" + t.name + ".jsonl"
		if len(d.Files) > 0 {
			name = fmt.Sprintf("tables/%s-%04d.jsonl", t.name, len(d.Files)+1)
		}
		d.Files = append(d.Files, name)
		e, err = z.Create(name, schemaRows)
		return err
	}
	if err := part(); err != nil {
		return nil, err
	}
	var line bytes.Buffer
	err := each(ctx, tx, sql, func(r pgx.Rows) error {
		var id []*string
		var other string
		if err := r.Scan(&id, &other); err != nil {
			return err
		}
		line.Reset()
		if err := rowLine(&line, idCols, id, other); err != nil {
			return err
		}
		if e.Size()+int64(line.Len()) > partBytes {
			e.Close()
			if err := part(); err != nil {
				return err
			}
		}
		d.Rows++
		return e.Line(line.Bytes())
	})
	return d, err
}

// rowLine joins the identifiers and the other columns to one JSON object.
func rowLine(b *bytes.Buffer, cols []column, id []*string, other string) error {
	b.WriteByte('{')
	for i, c := range cols {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(b, "%q:", c.Name)
		v, kind := id[2*i], id[2*i+1]
		if v == nil {
			b.WriteString("null")
			continue
		}
		prefix := c.Prefix
		if c.choice != nil && kind != nil {
			prefix = c.choice.prefix[*kind]
		}
		if !c.list {
			s, err := public(prefix, *v)
			if err != nil {
				return err
			}
			fmt.Fprintf(b, "%q", s)
			continue
		}
		b.WriteByte('[')
		for j, one := range strings.Split(*v, ",") {
			if *v == "" {
				break
			}
			s, err := public(prefix, one)
			if err != nil {
				return err
			}
			if j > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(b, "%q", s)
		}
		b.WriteByte(']')
	}
	if inner := strings.TrimPrefix(other, "{"); inner != "}" {
		if len(cols) > 0 {
			b.WriteByte(',')
		}
		b.WriteString(inner)
		return nil
	}
	b.WriteByte('}')
	return nil
}

// public gives a stored identifier the form that it has everywhere outside the
// database. Rows that are never named outside keep the plain one.
func public(prefix, id string) (string, error) {
	if prefix == "" {
		return id, nil
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return "", err
	}
	return ids.Format(prefix, u), nil
}

func readme(doc tablesDoc, m manifest) string {
	var b strings.Builder
	b.WriteString("EVERYTHING DATACTL HELD FOR YOU\n===============================\n\n")
	b.WriteString("This ZIP file is a complete copy of what this datactl server kept for your organisation, made at one\nmoment and signed. It holds names, addresses of people and texts they wrote, so keep it as you keep\nother internal records. It holds no value from your data, no credential and no password.\n\n")
	b.WriteString("How to read it\n--------------\nEvery file under tables/ has one JSON object per line. tables.json says what each table is, what its\ncolumns are and which table an identifier such as src_... points to. Any tool that reads JSON Lines\nworks. datactl-verify reads it too, without a server:\n\n    datactl-verify <this file> --key <the key>              checks that nothing was changed\n    datactl-verify <this file> --table cases                prints a table\n    datactl-verify <this file> --table cases --csv          the same for a spreadsheet\n\n")
	b.WriteString("What to do before you switch datactl off\n----------------------------------------\nLEAVING.txt lists what datactl left at each of your systems and how to take it away.\n\n")
	b.WriteString("What is inside\n--------------\n")
	fmt.Fprintf(&b, "  %-26s %9v  audit records, each with the hash of the one before it\n", "audit.jsonl", m.Audit["events"])
	for _, t := range doc.Tables {
		fmt.Fprintf(&b, "  %-26s %9d  %s\n", t.Name, t.Rows, t.About)
	}
	b.WriteString("\nWhat is not inside\n------------------\n")
	for _, a := range doc.Absent {
		fmt.Fprintf(&b, "  %-26s %s\n", a.Name, a.Why)
	}
	for _, t := range doc.Tables {
		for _, w := range t.Without {
			fmt.Fprintf(&b, "  %-26s %s\n", t.Name+"."+w.Name, w.Why)
		}
		if t.Only != "" {
			fmt.Fprintf(&b, "  %-26s only rows with %s\n", t.Name, t.Only)
		}
	}
	for _, g := range m.Gaps {
		fmt.Fprintf(&b, "  %-26s %v\n", g["code"], g["detail"])
	}
	b.WriteString("\nOutside this file: the configuration file and the root key of the server, its backups, evidence bundles\nthat you downloaded and audit checkpoints that the server wrote to another system. Keep the last two if\nsomebody may ask for proof later.\n")
	return b.String()
}
