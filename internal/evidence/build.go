package evidence

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/version"
)

// Builder writes bundles.
type Builder struct {
	DB       *db.DB
	Keys     *keys.Manager
	Instance string
	Limits   Limits
	Sections []Section
	Now      func() time.Time
}

func (b *Builder) now() time.Time {
	if b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

// FileSummary describes a file of a built bundle.
type FileSummary struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Records int64  `json:"records"`
}

// Summary describes a built bundle for listings.
type Summary struct {
	Files  []FileSummary    `json:"files"`
	Gaps   []map[string]any `json:"gaps"`
	Size   int64            `json:"size"`
	Digest string           `json:"digest"`
}

// Request is everything a build needs.
type Request struct {
	Tenant       ids.UUID
	Export       ids.UUID
	RequestedBy  ids.UUID
	Scope        Scope
	Visibility   Visibility
	IncludeNames bool
}

// countingWriter counts what leaves for the destination and hashes it.
type countingWriter struct {
	w io.Writer
	n int64
	h interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
	}
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	_, _ = c.h.Write(p[:n])
	return n, err
}

// run holds the state of one build.
type run struct {
	*Builder
	req   Request
	scope Scope
	z     *zipWriter
	gaps  []map[string]any
	// restores are the records in the run that say that the installation came
	// back from a backup
	restores []map[string]any
	people   map[string]bool
	signer   crypto.SigningKey
	audit    auditRun
	related  []string // changes added because they reverse or are reversed by a requested one
	// facts for the gaps that the verifier recomputes
	summarised int
	unobserved []string
	// changeSet holds the public IDs of the changes in scope that the requester can see.
	changeSet    map[string]bool
	sourceSet    map[string]bool
	policies     map[string]bool // "set/revision" wanted
	changeList   []string
	changeHidden int
}

type auditRun struct {
	events    int64
	firstSeq  int64
	lastSeq   int64
	firstPrev string
}

// Build writes a complete bundle to out. The records come from one consistent
// snapshot of the database.
func (b *Builder) Build(ctx context.Context, req Request, out io.Writer) (*Summary, error) {
	l := b.Limits
	if l.AuditEvents == 0 {
		l = DefaultLimits
	}
	b.Limits = l
	if req.Scope.Kind != "range" && req.Scope.Kind != "changes" {
		return nil, fmt.Errorf("%w: scope kind", ErrInvalid)
	}
	r := &run{Builder: b, req: req, scope: req.Scope, people: map[string]bool{}, policies: map[string]bool{}, changeSet: map[string]bool{}, sourceSet: map[string]bool{}}
	if r.scope.To == nil {
		t := b.now()
		r.scope.To = &t
	}
	cw := &countingWriter{w: out, h: crypto.NewDigest()}
	r.z = newZipWriter(cw, l)
	// Make sure that the keys exist and that a checkpoint covers everything
	// up to the request, so that the end of the chain is anchored.
	err := b.DB.InTenant(ctx, req.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if r.signer, err = b.Keys.Signer(ctx, tx, req.Tenant, crypto.PurposeEvidence); err != nil {
			return err
		}
		_, err = audit.SignCheckpoint(ctx, tx, b.Keys, req.Tenant, b.Instance)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("evidence: prepare keys: %w", err)
	}
	var keyList []keys.PublicKey
	err = b.DB.ReadTenant(ctx, req.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := r.resolve(ctx, tx); err != nil {
			return err
		}
		if err := r.auditSection(ctx, tx); err != nil {
			return err
		}
		if err := r.checkpointSection(ctx, tx); err != nil {
			return err
		}
		if err := r.changesSection(ctx, tx); err != nil {
			return err
		}
		if err := r.decisionsSection(ctx, tx); err != nil {
			return err
		}
		if err := r.policySection(ctx, tx); err != nil {
			return err
		}
		r.contributed(ctx, tx)
		if r.req.IncludeNames {
			if err := r.peopleSection(ctx, tx); err != nil {
				return err
			}
		}
		var err error
		keyList, err = keys.PublicKeys(ctx, tx, "")
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := r.keysFile(keyList); err != nil {
		return nil, err
	}
	if err := r.readme(); err != nil {
		return nil, err
	}
	if err := r.manifest(); err != nil {
		return nil, err
	}
	if err := r.z.zw.Close(); err != nil {
		return nil, err
	}
	s := &Summary{Gaps: r.gaps, Size: cw.n, Digest: crypto.FormatDigest(cw.h.Sum(nil))}
	for _, f := range r.z.sortedFiles() {
		s.Files = append(s.Files, FileSummary{Name: f.Name, Size: f.Size, Records: f.Records})
	}
	if s.Gaps == nil {
		s.Gaps = []map[string]any{}
	}
	return s, nil
}

func (r *run) gap(code, detail string, fields map[string]any) {
	g := map[string]any{"code": code, "detail": detail}
	for k, v := range fields {
		g[k] = v
	}
	r.gaps = append(r.gaps, g)
}

func (r *run) mention(ref string) {
	if strings.HasPrefix(ref, "usr_") {
		r.people[ref] = true
	}
}

// resolve finds the changes and sources that the requester may see and, for a
// scope of changes, the changes that belong to it.
func (r *run) resolve(ctx context.Context, tx db.Tx) error {
	v := r.req.Visibility
	if !v.All {
		rows, err := tx.Query(ctx, "SELECT id::text FROM sources WHERE id = ANY($1::uuid[]) OR site_id = ANY($2::uuid[])", v.Sources, v.Sites)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			u, err := ids.ParseUUID(s)
			if err != nil {
				return err
			}
			r.sourceSet[ids.Format("src", u)] = true
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	_, _, err := r.changeSetList(ctx, tx)
	return err
}

// visibleSQL is the filter of sources that the requester may see. The caller
// supplies the placeholder numbers.
const visibleSQL = `($%d OR c.source_id = ANY($%d::uuid[]) OR s.site_id = ANY($%d::uuid[]))`

func vis(first int) string { return fmt.Sprintf(visibleSQL, first, first+1, first+2) }

// manifestDoc is the signed statement about a bundle.
type manifestDoc struct {
	Schema      string           `json:"schema"`
	ExportID    string           `json:"export_id"`
	Product     map[string]any   `json:"product"`
	Instance    string           `json:"instance"`
	Tenant      string           `json:"tenant"`
	CreatedAt   string           `json:"created_at"`
	RequestedBy string           `json:"requested_by"`
	Scope       map[string]any   `json:"scope"`
	Restricted  bool             `json:"restricted"`
	People      map[string]any   `json:"people"`
	SigningKey  string           `json:"signing_key"`
	Audit       map[string]any   `json:"audit"`
	Files       []fileInfo       `json:"files"`
	Gaps        []map[string]any `json:"gaps"`
	Limits      Limits           `json:"limits"`
}

func (r *run) scopeDoc() map[string]any {
	m := map[string]any{"kind": r.scope.Kind}
	if r.scope.Kind == "range" {
		m["from"] = timePtr(r.scope.From)
		m["to"] = timePtr(r.scope.To)
		return m
	}
	m["changes"] = r.requestedChanges()
	m["related"] = append([]string{}, r.related...)
	return m
}

func (r *run) requestedChanges() []string {
	out := slices.Clone(r.scope.Changes)
	sort.Strings(out)
	return out
}

func (r *run) manifest() error {
	now := r.now()
	doc := manifestDoc{Schema: Schema, ExportID: ids.Format("evd", r.req.Export), Product: map[string]any{"name": "datactl", "version": version.Get().Version},
		Instance: r.Instance, Tenant: ids.Format("ten", r.req.Tenant), CreatedAt: timeText(now), RequestedBy: ids.Format("usr", r.req.RequestedBy),
		Scope: r.scopeDoc(), Restricted: r.req.Visibility.Restricted(), People: map[string]any{"names_included": r.req.IncludeNames},
		SigningKey: r.signer.Public().ID(),
		Audit:      map[string]any{"events": r.audit.events, "first_seq": r.audit.firstSeq, "last_seq": r.audit.lastSeq, "first_prev": r.audit.firstPrev},
		Files:      r.z.sortedFiles(), Gaps: r.gaps, Limits: r.Limits}
	if doc.Gaps == nil {
		doc.Gaps = []map[string]any{}
	}
	body, err := canon.Marshal(doc)
	if err != nil {
		return fmt.Errorf("evidence: manifest: %w", err)
	}
	sig, err := canon.Marshal(map[string]any{"schema": schemaSignature, "algorithm": "ed25519", "purpose": string(crypto.PurposeEvidence),
		"key_id": r.signer.Public().ID(), "signature": base64.StdEncoding.EncodeToString(r.signer.Sign(body))})
	if err != nil {
		return err
	}
	if err := r.z.whole("manifest.json", "", 0, body); err != nil {
		return err
	}
	return r.z.whole("manifest.sig", "", 0, sig)
}

// keysFile writes the public key history.
func (r *run) keysFile(list []keys.PublicKey) error {
	type rec struct {
		CreatedAt string `json:"created_at"`
		ID        string `json:"id"`
		Public    string `json:"public_key"`
		Purpose   string `json:"purpose"`
		RetiredAt string `json:"retired_at,omitempty"`
		RevokedAt string `json:"revoked_at,omitempty"`
	}
	out := []rec{}
	for _, k := range list {
		if k.Purpose != string(crypto.PurposeAudit) && k.Purpose != string(crypto.PurposeEvidence) {
			continue
		}
		x := rec{CreatedAt: timeText(k.CreatedAt), ID: k.ID, Public: k.Public, Purpose: k.Purpose}
		if k.RetiredAt != nil {
			x.RetiredAt = timeText(*k.RetiredAt)
		}
		if k.RevokedAt != nil {
			x.RevokedAt = timeText(*k.RevokedAt)
		}
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	body, err := canon.Marshal(map[string]any{"schema": schemaKeys, "keys": out})
	if err != nil {
		return err
	}
	return r.z.whole("keys.json", schemaKeys, int64(len(out)), body)
}

// contributed runs the sections of other packages.
func (r *run) contributed(ctx context.Context, tx db.Tx) {
	for _, s := range r.Sections {
		c := &Contribution{Tenant: r.req.Tenant, Scope: r.scope, Visibility: r.req.Visibility, IncludeNames: r.req.IncludeNames, Limits: r.Limits, b: r}
		if r.scope.Kind == "changes" {
			c.Changes = r.changeList
		}
		err := s.Contribute(ctx, tx, c)
		if c.file != nil {
			c.file.e.finish()
		}
		if err != nil {
			// What was written stays in the file; the gap says it stops early.
			r.gap("section.failed", "The section "+s.Name()+" stopped with an error. What it wrote before is in the bundle.", map[string]any{"section": s.Name()})
		}
	}
}

// File starts a JSON Lines file for a section. The name must end in .jsonl and
// must not be one of the built-in names. limit is the most records to write;
// zero means the format's default of 100,000.
func (c *Contribution) File(name, schema string, limit int) (*Records, error) {
	if !fileName.MatchString(name) || reserved[name] || schema == "" {
		return nil, fmt.Errorf("%w: file name %q", ErrInvalid, name)
	}
	if c.file != nil {
		c.file.e.finish()
		c.file = nil
	}
	e, err := c.b.z.create(name, schema)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 100_000
	}
	c.file = &Records{e: e, limit: limit}
	return c.file, nil
}

// Gap declares something that the section left out.
func (c *Contribution) Gap(g Gap) { c.b.gap(g.Code, g.Detail, g.Fields) }

// Mention registers an opaque reference to a person so that people.json can
// name them when names were asked for.
func (c *Contribution) Mention(ref string) { c.b.mention(ref) }

// readme says in plain language what is inside.
func (r *run) readme() error {
	var b strings.Builder
	b.WriteString("DATACTL EVIDENCE BUNDLE\n=======================\n\n")
	b.WriteString("What this is\n------------\nThis ZIP file is a copy of records that datactl kept about itself, with a signature that lets you\ncheck that the records are unchanged. You do not need datactl or its server to check it.\n\n")
	b.WriteString("How to check it\n---------------\nGet the public key from the datactl operator over a channel other than this file (for example in\nperson or by a trusted message), then run:\n\n    datactl-verify <this file> --key <the key>\n\nThe program prints a short verdict. The full format is in docs/reference/evidence-format.md.\n\n")
	b.WriteString("What is inside\n--------------\n")
	desc := map[string]string{
		"manifest.json":     "the signed list of every file, with digests, record counts and declared gaps",
		"manifest.sig":      "the signature over manifest.json",
		"keys.json":         "the public keys that signed, with the times they were valid",
		"audit.jsonl":       "the audit records, in order, each carrying the hash of the one before it",
		"checkpoints.jsonl": "signed statements about the head of the audit chain",
		"changes.jsonl":     "changes at providers: plan digest, decision, step results and observation",
		"decisions.jsonl":   "decisions made by gateways, safe facts only",
		"cases.jsonl":       "problems that somebody had to deal with: who was asked, what they did, what a fresh look showed",
		"ownership.jsonl":   "who is or was responsible for a source or an object, and when they accepted that",
		"approvals.jsonl":   "accesses that were approved as intended, for how long and by whom",
		"people.json":       "names for the opaque person references (only because they were asked for)",
	}
	for _, f := range r.z.sortedFiles() {
		d := desc[f.Name]
		if strings.HasPrefix(f.Name, "policies/") {
			d = "a policy revision that was in force, with its digest"
		}
		if d == "" {
			d = "records added by another part of datactl (" + f.Schema + ")"
		}
		fmt.Fprintf(&b, "  %-22s %6d records  %s\n", f.Name, f.Records, d)
	}
	b.WriteString("\nWhat is missing\n---------------\n")
	if len(r.gaps) == 0 {
		b.WriteString("Nothing is declared missing.\n")
	}
	for _, g := range r.gaps {
		fmt.Fprintf(&b, "  - %s: %s\n", g["code"], g["detail"])
	}
	if r.req.Visibility.Restricted() {
		b.WriteString("\nThe person who asked could see only part of the data. What they could not see is left out or withheld.\n")
	}
	if r.req.IncludeNames {
		b.WriteString("\nNames of people are included in people.json because the requester asked for them. Handle this file as personal data.\n")
	} else {
		b.WriteString("\nPeople appear only as opaque references such as usr_... No names, email addresses, matched values or credentials are included.\n")
	}
	b.WriteString("\nWhat a valid signature proves\n-----------------------------\nThat the records here are exactly the ones the datactl server wrote down and signed, in this order,\nwith nothing changed, removed or added since. A valid result with declared gaps means the same for\nwhat is here, and the gaps are what the bundle itself says it leaves out.\n\n")
	b.WriteString("What it does not prove\n----------------------\n - That nothing else happened. Anything that was never recorded, or is not in this bundle, is not shown.\n - That the recorded facts are true. It shows what datactl recorded, not that the outside world agrees.\n - Anything about events after the last checkpoint beyond the hash chain: those records are linked but not signed.\n - That the signing key was never stolen. Someone who holds a stolen key can make a bundle that it verifies.\n")
	return r.z.whole("README.txt", "text/plain", 0, []byte(b.String()))
}

// peopleSection writes people.json for the references that were mentioned.
func (r *run) peopleSection(ctx context.Context, tx db.Tx) error {
	refs := make([]string, 0, len(r.people))
	for ref := range r.people {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	type person struct {
		Name string `json:"name"`
		Ref  string `json:"ref"`
	}
	out := []person{}
	for _, ref := range refs {
		u, err := ids.Parse("usr", ref)
		if err != nil {
			continue
		}
		var name string
		err = tx.QueryRow(ctx, "SELECT display_name FROM users WHERE id = $1", u.String()).Scan(&name)
		if db.IsNoRows(err) {
			continue // erased or never existed: the reference stays opaque
		}
		if err != nil {
			return err
		}
		out = append(out, person{Name: name, Ref: ref})
	}
	body, err := canon.Marshal(map[string]any{"schema": schemaPeople, "people": out})
	if err != nil {
		return err
	}
	return r.z.whole("people.json", schemaPeople, int64(len(out)), body)
}
