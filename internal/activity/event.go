// Package activity collects what was done with data at the source, keeps it as
// a timeline with an honest statement of what is not known, and notices what is
// unusual about it.
//
// Nothing here keeps content. Statement text in a database log is read for the
// names of relations and dropped; a name that is not in the inventory is not
// stored, because a confused reading of a statement could otherwise put a
// literal value into the database. No parse error carries any part of what was
// parsed. See docs/architecture/decisions/0014-activity-detection.md.
package activity

import (
	"strings"
	"time"
	"unicode"
)

// Actions of an event.
const (
	ActionRead   = "read"
	ActionWrite  = "write"
	ActionDelete = "delete"
	ActionShare  = "share" // permissions or sharing changed
	ActionAdmin  = "admin"
	ActionList   = "list"
)

// Outcomes of an event.
const (
	OutcomeSuccess = "success"
	OutcomeDenied  = "denied"
	OutcomeUnknown = "unknown"
)

// Units of Volume.
const (
	UnitRows  = "rows"
	UnitBytes = "bytes"
)

// Who names the actor of an event as the provider wrote it.
type Who struct {
	IDs   []string // provider identifiers, best first
	Name  string
	Host  string // the host of a MySQL account
	Email string
}

// What names the object of an event.
type What struct {
	IDs       []string // provider identifiers, best first
	Namespace string   // database or bucket
	Path      string   // path inside the namespace
	Name      string   // a relation name without its schema
	// FromText marks a name that was read out of statement text. It is kept
	// only when the inventory has the object.
	FromText bool
}

func (w What) empty() bool { return len(w.IDs) == 0 && w.Path == "" && w.Name == "" }

// Event is one observed use of data, not yet resolved against the inventory.
type Event struct {
	At time.Time
	// Key is the provider's identity of the event. Two events with the same key
	// are one.
	Key      string
	Ref      string // provider reference that an operator can search for
	Who      Who
	What     What
	Action   string
	Outcome  string
	Native   string // verb or operation in the provider's words, from a fixed set
	Client   string
	Address  string
	Volume   int64
	Unit     string
	Transfer bool // data is known to have left the source
	Attrs    map[string]string
}

// RecordProblem says why a record could not be used. The text is a fixed code, never
// part of the record.
type RecordProblem string

// Problems of a record.
const (
	ProblemMalformed RecordProblem = "malformed"
	ProblemTooLarge  RecordProblem = "too_large"
	ProblemTooDeep   RecordProblem = "too_deep"
	ProblemEncoding  RecordProblem = "wrong_encoding"
	ProblemTimeZone  RecordProblem = "unknown_time_zone"
)

func (p RecordProblem) Error() string { return "activity: record " + string(p) }

// Parsed is what one record of a log gave.
type Parsed struct {
	Events []Event
	// At is the time of the record, also when it holds no event. It shows that
	// the source was writing at that time.
	At time.Time
}

// storable bounds a text and removes what the database refuses. A name is
// otherwise kept as the source wrote it, so that it can still be matched.
func storable(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
}

// sanitize makes everything a source chose storable. One hostile record must
// not be able to stop a feed.
func (e *Event) sanitize() {
	for _, l := range [][]string{e.Who.IDs, e.What.IDs} {
		for i := range l {
			l[i] = storable(l[i], 2048)
		}
	}
	for _, f := range []struct {
		s *string
		n int
	}{{&e.Who.Name, 512}, {&e.Who.Host, 255}, {&e.Who.Email, 320}, {&e.What.Namespace, 512}, {&e.What.Path, 2048}, {&e.What.Name, 512},
		{&e.Ref, 200}, {&e.Client, 200}, {&e.Address, 100}, {&e.Native, 80}} {
		*f.s = storable(*f.s, f.n)
	}
}

// clip bounds a text from a source and removes what cannot be shown.
func clip(s string, n int) string {
	out := make([]rune, 0, min(len(s), n))
	for _, r := range s {
		if len(out) == n {
			break
		}
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			r = ' '
		}
		out = append(out, r)
	}
	return string(out)
}
