package privacy

// Showing records and building what is handed over. Both read the sources at
// the moment of use and black out what belongs to other people.

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/scan"
)

type readBack struct {
	units       map[ids.UUID]unit // by record
	unreachable map[ids.UUID]bool // by source
	// unseen are records whose object was not read to its end without meeting
	// them. They may still be there, so nobody may call them gone.
	unseen map[ids.UUID]bool // by record
}

// missing reports whether a record that was not read back may still exist.
func (b readBack) missing(r Record) bool { return b.unreachable[r.source] || b.unseen[r.id] }

// unitsOf reads records again from their sources.
func (s *Service) unitsOf(ctx context.Context, tenant ids.UUID, p profile, records []Record) (readBack, error) {
	out := readBack{units: map[ids.UUID]unit{}, unreachable: map[ids.UUID]bool{}, unseen: map[ids.UUID]bool{}}
	bySource := map[ids.UUID][]Record{}
	var order []ids.UUID
	for _, r := range records {
		if bySource[r.source] == nil {
			order = append(order, r.source)
		}
		bySource[r.source] = append(bySource[r.source], r)
	}
	for _, source := range order {
		src := scan.Source{ID: source}
		var objects []object
		if err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			if err := scan.LoadSource(ctx, tx, &src); err != nil {
				return err
			}
			seen := map[ids.UUID]bool{}
			for _, r := range bySource[source] {
				if seen[r.object] {
					continue
				}
				seen[r.object] = true
				o, _, _, err := objectsOf(ctx, tx, source, r.object, nil)
				if err != nil {
					return err
				}
				objects = append(objects, o...)
			}
			return nil
		}); err != nil {
			out.unreachable[source] = true
			continue
		}
		if src.Away { // its content does not come here
			out.unreachable[source] = true
			continue
		}
		sess, err := s.Exec.Connect(ctx, tenant, src)
		if err != nil {
			out.unreachable[source] = true
			continue
		}
		for _, o := range objects {
			whole, err := s.readObject(ctx, sess, o, func(u unit) {
				fp := p.print(u)
				for _, r := range bySource[source] {
					if r.object == o.id && string(r.print) == string(fp) {
						out.units[r.id] = u
					}
				}
			})
			if err != nil {
				out.unreachable[source] = true
			}
			for _, r := range bySource[source] {
				if _, met := out.units[r.id]; r.object == o.id && !whole && !met {
					out.unseen[r.id] = true
				}
			}
		}
		_ = sess.Close()
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
	}
	return out, nil
}

// Mark is a part of a value that is blacked out.
type Mark struct {
	Field  int    `json:"field" minimum:"0" doc:"Position of the field in the record"`
	From   int    `json:"from" minimum:"0" doc:"Byte offset in the value"`
	To     int    `json:"to" minimum:"1"`
	Hide   bool   `json:"hide" doc:"false takes away a mark that datactl proposed"`
	Origin string `json:"origin,omitempty" enum:"proposed,reviewer" readOnly:"true"`
}

var detectors = detect.Builtin()

// ownName reports whether every word of a name is part of a name of the person.
func (p profile) ownName(text string) bool {
	n := normalise("name", text)
	if p.holds("name", n) {
		return true
	}
	words := strings.Fields(n)
	return len(words) > 0 && slices.ContainsFunc(p.names, func(own string) bool {
		have := strings.Fields(own)
		return containsAll(have, words)
	})
}

// containsAll reports whether every word is among those of a name.
func containsAll(name, words []string) bool {
	for _, w := range words {
		if !slices.Contains(name, w) {
			return false
		}
	}
	return true
}

// proposeMarks finds what in a record belongs to somebody else: addresses and
// numbers that are not the person's, and names of other people. It errs towards
// blacking out, and a reviewer can take a mark away.
func (p profile) proposeMarks(u unit) []Mark {
	var out []Mark
	mark := func(field, from, to int) {
		out = append(out, Mark{Field: field, From: from, To: to, Hide: true, Origin: "proposed"})
	}
	var names []string
	for _, f := range u.fields {
		names = append(names, classify.NormalizeField(f.Name))
	}
	full := values(u.fields, p)["name"]
	ownRecord := slices.ContainsFunc(full, func(n string) bool { return p.holds("name", n) })
	for i, f := range u.fields {
		switch r := role(f.Name); r {
		case "name":
			if f.Value != "" && !p.ownName(f.Value) {
				mark(i, 0, len(f.Value))
			}
		case "first_name", "last_name":
			if f.Value != "" && !ownRecord && !p.ownName(f.Value) {
				mark(i, 0, len(f.Value))
			}
		case "phone":
			if n := normalise("phone", f.Value); n != "" && !p.holds("phone", n) {
				mark(i, 0, len(f.Value))
			}
		case "customer_number", "birth_date":
		default:
			for _, m := range mailIn.FindAllStringIndex(f.Value, 64) {
				if !p.holds("email", normalise("email", f.Value[m[0]:m[1]])) {
					mark(i, m[0], m[1])
				}
			}
			if f.Name == "" {
				for _, m := range phoneIn.FindAllStringIndex(f.Value, 64) {
					v := f.Value[m[0]:m[1]]
					if n := normalise("phone", v); n != "" && !p.holds("phone", n) && !p.holds("customer_number", normalise("customer_number", v)) && len(dates(v)) == 0 {
						mark(i, m[0], m[1])
					}
				}
			}
			kind := "cell"
			if f.Name == "" {
				kind = "text"
			}
			in := &classify.Input{Text: f.Value, Field: classify.NormalizeField(f.Name), Neighbors: names, Kind: kind}
			for _, d := range detectors {
				if !slices.Contains(d.Info().Classes, "personal.name") {
					continue
				}
				d.Find(in, func(m classify.Match) {
					if m.Class == "personal.name" && m.Start >= 0 && m.End <= len(f.Value) && m.Start < m.End && !p.ownName(f.Value[m.Start:m.End]) {
						mark(i, m.Start, m.End)
					}
				})
			}
		}
	}
	return out
}

// marksOf are the proposed marks of a record with the reviewer's changes.
func marksOf(ctx context.Context, tx db.Tx, record ids.UUID, proposed []Mark) ([]Mark, error) {
	rows, err := tx.Query(ctx, "SELECT field, from_byte, to_byte, hide FROM privacy_redactions WHERE record_id = $1 ORDER BY field, from_byte, to_byte", record.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := slices.Clone(proposed)
	for rows.Next() {
		m := Mark{Origin: "reviewer"}
		if err := rows.Scan(&m.Field, &m.From, &m.To, &m.Hide); err != nil {
			return nil, err
		}
		if !m.Hide {
			out = slices.DeleteFunc(out, func(x Mark) bool { return x.Field == m.Field && x.From == m.From && x.To == m.To })
			continue
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

const removed = "[removed: about someone else]"

// blackOut replaces the marked parts of a value.
func blackOut(value string, field int, marks []Mark) string {
	hidden := make([]bool, len(value))
	for _, m := range marks {
		if m.Field == field && m.Hide {
			for i := max(m.From, 0); i < min(m.To, len(value)); i++ {
				hidden[i] = true
			}
		}
	}
	var b strings.Builder
	was := false
	for i, r := range value {
		covered := slices.Contains(hidden[i:min(i+max(utf8.RuneLen(r), 1), len(value))], true)
		switch {
		case !covered:
			b.WriteRune(r)
		case !was:
			b.WriteString(removed)
		}
		was = covered
	}
	return b.String()
}

// Value is one field of a record.
type Value struct {
	Name  string `json:"name,omitempty" doc:"Column or field; empty for a line of text"`
	Value string `json:"value"`
}

// RecordView is a record as it is in its source now.
type RecordView struct {
	Record Record  `json:"record"`
	Fields []Value `json:"fields" nullable:"false" doc:"Of an undecided record only what identifies, with contact details of others shortened"`
	Marks  []Mark  `json:"marks" nullable:"false" doc:"What is blacked out before anything is handed over"`
	Gone   bool    `json:"gone" doc:"The record is not in its source any more"`
	Unread bool    `json:"unreachable" doc:"The source did not answer, or not all of the object could be read, so the record may still be there"`
}

// shorten keeps enough of another person's contact detail to tell it from the
// requester's and not enough to use it.
func shorten(v string) string {
	if at := strings.LastIndexByte(v, '@'); at > 0 {
		r, _ := utf8.DecodeRuneInString(v)
		return string(r) + "…" + v[at:]
	}
	if len(v) > 3 {
		return "…" + strings.ToValidUTF8(v[len(v)-3:], "")
	}
	return "…"
}

// identifying is what a reviewer needs to decide whose a record is.
func (p profile) identifying(u unit) []Value {
	out := []Value{}
	for _, f := range u.fields {
		if f.Name == "" {
			line := f.Value
			var marks []Mark
			marks = append(marks, p.proposeMarks(unit{[]field{f}})...)
			out = append(out, Value{"", blackOut(line, 0, marks)})
			continue
		}
		v := f.Value
		switch role(f.Name) {
		case "email":
			if !p.holds("email", normalise("email", v)) {
				v = shorten(v)
			}
		case "phone":
			if !p.holds("phone", normalise("phone", v)) {
				v = shorten(v)
			}
		case "customer_number":
		case "name", "first_name", "last_name", "birth_date":
		default:
			continue
		}
		out = append(out, Value{f.Name, v})
	}
	return out
}

// View reads one record from its source for the person who looks at it.
func (s *Service) View(ctx context.Context, p *authn.Principal, id, record ids.UUID) (*RecordView, error) {
	var rec Record
	var prof profile
	if err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		all, err := loadRecords(ctx, tx, s.now(), id, record)
		if err != nil {
			return err
		}
		if len(all) == 0 {
			return ErrNotFound
		}
		rec = all[0]
		// Who only fulfils sees what was approved, not what is under review.
		if !seesPerson(p) && (!p.Access.Can(authz.PrivacyFulfil) || !rec.Approved) {
			return authn.ErrForbidden
		}
		k, err := s.keysOf(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		prof, err = s.profileOf(ctx, tx, k, id)
		return err
	}); err != nil {
		return nil, err
	}
	back, err := s.unitsOf(ctx, p.Tenant, prof, []Record{rec})
	if err != nil {
		return nil, err
	}
	out := &RecordView{Record: rec, Fields: []Value{}, Marks: []Mark{}}
	u, ok := back.units[rec.id]
	out.Unread = back.missing(rec)
	out.Gone = !ok && !out.Unread
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if ok {
			switch rec.State {
			case "matched", "confirmed":
				for _, f := range u.fields {
					out.Fields = append(out.Fields, Value(f))
				}
				marks, err := marksOf(ctx, tx, rec.id, prof.proposeMarks(u))
				if err != nil {
					return err
				}
				out.Marks = append(out.Marks, marks...)
			default:
				out.Fields = prof.identifying(u)
			}
		}
		return s.record(ctx, tx, p, "privacy.record.read", "privacy_record", rec.ID, map[string]any{"request_id": ids.Format("prq", id), "source_id": rec.Source, "state": rec.State})
	})
	return out, err
}

// Redact replaces the reviewer's changes to what is blacked out in a record.
func (s *Service) Redact(ctx context.Context, p *authn.Principal, id, record ids.UUID, marks []Mark) (*RecordView, error) {
	if len(marks) > 200 {
		return nil, invalid("a record can have at most 200 changes")
	}
	err := s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in(working...); err != nil {
			return err
		}
		var yes bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM privacy_records WHERE id = $1 AND request_id = $2)", record.String(), id.String()).Scan(&yes); err != nil {
			return err
		}
		if !yes {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, "DELETE FROM privacy_redactions WHERE record_id = $1", record.String()); err != nil {
			return err
		}
		for _, m := range marks {
			if m.Field < 0 || m.Field >= 1000 || m.From < 0 || m.To <= m.From || m.To > maxValue {
				return invalid("a mark has a field and a range of bytes")
			}
			if _, err := tx.Exec(ctx, `INSERT INTO privacy_redactions (tenant_id, record_id, field, from_byte, to_byte, hide, by_user, at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
				ON CONFLICT (tenant_id, record_id, field, from_byte, to_byte) DO UPDATE SET hide = $6`,
				k.tenant.String(), record.String(), m.Field, m.From, m.To, m.Hide, p.ID.String(), s.now()); err != nil {
				return err
			}
		}
		if err := worked(ctx, tx, p, id); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "redact", "", map[string]any{"record_id": ids.Format("prr", record), "marks": len(marks)})
	})
	if err != nil {
		return nil, err
	}
	return s.View(ctx, p, id, record)
}

// Item is one record in what is handed over.
type Item struct {
	Source string  `json:"source"`
	Where  string  `json:"where"`
	Fields []Value `json:"fields" nullable:"false"`
}

// NotSearched names a source that may hold more.
type NotSearched struct {
	Source string `json:"source"`
	State  string `json:"state"`
}

// Content is what is handed over to the person.
type Content struct {
	Request     string        `json:"request"`
	Kind        string        `json:"kind"`
	Items       []Item        `json:"records" nullable:"false"`
	NotSearched []NotSearched `json:"not_searched" nullable:"false"`
}

// content renders the records of a request as they are in their sources now.
// A source that does not answer stops it: a package never leaves out in
// silence what was approved.
func (s *Service) content(ctx context.Context, tenant, id ids.UUID, r *row, records []Record, gaps []Gap) (*Content, error) {
	var prof profile
	if err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		k, err := s.keysOf(ctx, tx, tenant)
		if err != nil {
			return err
		}
		prof, err = s.profileOf(ctx, tx, k, id)
		return err
	}); err != nil {
		return nil, err
	}
	back, err := s.unitsOf(ctx, tenant, prof, records)
	if err != nil {
		return nil, err
	}
	if len(back.unreachable)+len(back.unseen) > 0 {
		return nil, ErrIncomplete
	}
	out := &Content{Request: r.name(), Kind: r.kind, Items: []Item{}, NotSearched: []NotSearched{}}
	for _, g := range gaps {
		out.NotSearched = append(out.NotSearched, NotSearched{g.Name, g.State})
	}
	err = s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		out.Items = out.Items[:0]
		for _, rec := range records {
			u, ok := back.units[rec.id]
			if !ok {
				continue
			}
			marks, err := marksOf(ctx, tx, rec.id, prof.proposeMarks(u))
			if err != nil {
				return err
			}
			item := Item{Source: rec.SourceName, Where: rec.Path, Fields: []Value{}}
			// The path of a file can name other people.
			item.Where = blackOut(item.Where, 0, prof.proposeMarks(unit{[]field{{"", item.Where}}}))
			for i, f := range u.fields {
				item.Fields = append(item.Fields, Value{f.Name, blackOut(f.Value, i, marks)})
			}
			out.Items = append(out.Items, item)
		}
		return nil
	})
	return out, err
}
