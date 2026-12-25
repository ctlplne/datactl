// Package evidence builds evidence bundles: a signed ZIP that lets an auditor
// reconstruct what datactl recorded and check it offline with datactl-verify,
// without trusting this server or its database. The format is specified in
// docs/reference/evidence-format.md; the verifier is written from that text
// and shares no code with this package.
//
// A bundle is minimised by default: people appear as opaque references, free
// text typed by people is replaced by digests, and no matched value, credential
// or email address is included. Everything that is left out because of a limit,
// a scope or a missing permission is declared in the manifest as a gap.
package evidence

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Schema is the format version written into every manifest.
const Schema = "datactl.evidence/v1"

// Schemas of the records.
const (
	schemaSignature  = "datactl.signature/v1"
	schemaKeys       = "datactl.keys/v1"
	schemaWithheld   = "datactl.audit-withheld/v1"
	schemaCheckpoint = "datactl.checkpoint-record/v1"
	schemaChange     = "datactl.change/v1"
	schemaDecision   = "datactl.decision/v1"
	schemaPolicy     = "datactl.policy/v1"
	schemaPeople     = "datactl.people/v1"
)

// Limits bound a bundle. A limit that cuts a section is declared as a gap.
type Limits struct {
	AuditEvents int   `json:"max_audit_events"`
	Checkpoints int   `json:"max_checkpoints"`
	Changes     int   `json:"max_changes"`
	Decisions   int   `json:"max_decisions"`
	Policies    int   `json:"max_policies"`
	Cases       int   `json:"max_cases"`
	Owners      int   `json:"max_ownership"`
	Approvals   int   `json:"max_approvals"`
	FileBytes   int64 `json:"max_file_bytes"`
	BundleBytes int64 `json:"max_bundle_bytes"`
	// Extend is how far the run of audit events may go past the requested end
	// to finish on a signed checkpoint.
	Extend int `json:"max_extension_to_checkpoint"`
}

// DefaultLimits are the limits of the format document.
var DefaultLimits = Limits{AuditEvents: 200_000, Checkpoints: 20_000, Changes: 1_000, Decisions: 100_000, Policies: 500,
	Cases: 20_000, Owners: 100_000, Approvals: 20_000,
	FileBytes: 256 << 20, BundleBytes: 1 << 30, Extend: 5_000}

const maxLine = 1 << 20 // one record; the verifier accepts 4 MiB

// Scope says what a bundle is about.
type Scope struct {
	Kind    string     `json:"kind" enum:"range,changes" doc:"range covers a time range; changes covers a set of changes and everything related to them"`
	From    *time.Time `json:"from,omitempty" doc:"Start of the range; absent means from the beginning"`
	To      *time.Time `json:"to,omitempty" doc:"End of the range; absent means now"`
	Changes []string   `json:"changes,omitempty" maxItems:"100" doc:"chg_ identifiers, for kind changes"`
}

// Visibility is what the requester could see when asking. It is stored with the
// request so that the background job applies the same limits.
type Visibility struct {
	All       bool     `json:"all"`
	Sources   []string `json:"sources"`
	Sites     []string `json:"sites"`
	Audit     bool     `json:"audit"`
	Decisions bool     `json:"decisions"`
	// DecisionSites are the sites whose gateways' decisions the requester may
	// read when they may not read all of them.
	DecisionSites []string `json:"decision_sites"`
}

// Restricted reports whether anything is hidden from the requester.
func (v Visibility) Restricted() bool { return !v.All || !v.Audit || !v.Decisions }

// allDecisions reports whether every decision of the tenant may be shown.
func (v Visibility) allDecisions() bool { return v.All && v.Decisions }

// Gap is something that is not in a bundle.
type Gap struct {
	Code   string
	Detail string
	Fields map[string]any
}

// Contribution is what a Section receives. It reads through tx and writes
// records through File; it never sees the ZIP.
type Contribution struct {
	Tenant       ids.UUID
	Scope        Scope // From and To are always set for kind range
	Visibility   Visibility
	IncludeNames bool
	Limits       Limits
	// Changes are the stored identifiers of the changes in the bundle, for kind
	// changes. A section then adds only what is related to them.
	Changes []string

	b    *run
	file *Records
}

// Sees is a condition for SQL: the column holds a source that the requester may
// see. It takes three placeholders from first on, and SeesArgs has their
// values. A row without a source is for people who see everything.
func (c *Contribution) Sees(column string, first int) string {
	return fmt.Sprintf("($%d OR EXISTS (SELECT 1 FROM sources seen WHERE seen.id = %s AND (seen.id = ANY($%d::uuid[]) OR seen.site_id = ANY($%d::uuid[]))))", first, column, first+1, first+2)
}

// SeesArgs are the values for Sees.
func (c *Contribution) SeesArgs() []any {
	return []any{c.Visibility.All, c.Visibility.Sources, c.Visibility.Sites}
}

// Write adds a record and declares it when the file is full. It reports whether
// the section can go on.
func (c *Contribution) Write(rec map[string]any) (more bool, err error) {
	err = c.file.Add(rec)
	if errors.Is(err, ErrLimit) {
		section := strings.TrimSuffix(c.file.e.info.Name, ".jsonl")
		n := c.file.Count()
		c.Gap(Gap{Code: section + ".truncated", Detail: fmt.Sprintf("Only the first %d records of %s are included.", n, c.file.e.info.Name), Fields: map[string]any{"limit": n}})
		return false, nil
	}
	return err == nil, err
}

// Outside declares how many records in the scope the requester may not see.
func (c *Contribution) Outside(section string, n int) {
	if n > 0 {
		c.Gap(Gap{Code: section + ".outside_scope", Detail: fmt.Sprintf("%d %s in the scope are outside what the requester may see and are left out.", n, section), Fields: map[string]any{"count": n}})
	}
}

// Set puts identifiers, times and digests into a record and leaves out what is
// empty. A person is also remembered for people.json.
func (c *Contribution) Set(rec map[string]any, key string, value any) {
	switch v := value.(type) {
	case *time.Time:
		if v != nil {
			rec[key] = timeText(*v)
		}
	case time.Time:
		rec[key] = timeText(v)
	case Ref:
		if u, err := ids.ParseUUID(v.ID); err == nil {
			ref := ids.Format(v.Prefix, u)
			c.Mention(ref)
			rec[key] = ref
		}
	case Text:
		if v != "" {
			rec[key] = crypto.Digest([]byte(v))
		}
	}
}

// Ref is a stored identifier with the prefix it has in public.
type Ref struct{ Prefix, ID string }

// Text was typed by people or names things. Only its digest goes into a bundle,
// so that somebody who is shown the text elsewhere can match it.
type Text string

// Section lets another package add records to a bundle. The package implements
// it and registers it with the Service, so internal/evidence imports none of
// them. A section must write only safe facts: identifiers, counts, codes and
// digests, never names, email addresses, matched values or credentials, unless
// IncludeNames is set and the value is a person's name.
type Section interface {
	// Name is a short lower-case word used in gaps and logs.
	Name() string
	// Contribute writes records. Return ErrLimit through Records.Add handling
	// by stopping and calling Gap; any other error is declared as a gap
	// (section.failed) and the bundle is still made.
	Contribute(ctx context.Context, tx db.Tx, c *Contribution) error
}

// Errors.
var (
	// ErrLimit means a record did not fit. The section stops and declares it.
	ErrLimit    = errors.New("evidence: limit reached")
	ErrInvalid  = errors.New("evidence: invalid request")
	ErrNotFound = errors.New("evidence: not found or outside your scope")
	ErrState    = errors.New("evidence: not possible in this state")
	ErrBusy     = errors.New("evidence: too many bundles are being built")
	ErrNames    = errors.New("evidence: your role may not ask for names")
)

var (
	fileName  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}\.jsonl$`)
	emailLike = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
)

// reserved names cannot be used by a section.
var reserved = map[string]bool{"audit.jsonl": true, "checkpoints.jsonl": true, "changes.jsonl": true, "decisions.jsonl": true}

// timeText is the time format of records: RFC 3339, UTC, six fractional digits.
func timeText(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }

func timePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return timeText(*t)
}
