// Package classify finds sensitive data in text segments and explains why each
// finding was made.
//
// Detectors are deterministic and local. A detector proposes matches with
// signals for and against. The engine combines them, resolves overlaps and
// aggregates per field, so an operator sees one finding per class and field
// with counts, confidence and reasons instead of thousands of raw hits.
//
// No type in this package that is meant to be stored, logged or returned by an
// API carries a raw matched value. Spans exist only in Match, which stays in
// process memory for redaction and inspection.
package classify

// State describes evidence about whether matched data is live.
type State string

const (
	StateUnknown    State = "unknown"
	StateProduction State = "production"
	StateTest       State = "test"       // published test values, "test" context, sequential fillers
	StateMasked     State = "masked"     // partially hidden values such as ****1111
	StateTokenized  State = "tokenized"  // surrogate values from a known token format
	StateAnonymized State = "anonymized" // evidence that identifiers were removed
)

// Harmless lists the states of values that do not expose anybody. They make an
// object internal at most.
var Harmless = []State{StateTest, StateMasked, StateTokenized, StateAnonymized}

// Signal is one reason for or against a match. Detail must be safe to show and
// store: it names the evidence and never quotes the matched value.
type Signal struct {
	Kind   string  `json:"kind"`   // for example "checksum", "field_name", "context_term", "negative_term"
	Detail string  `json:"detail"` // for example "Luhn check passed" or "field name matches ssn"
	Weight float64 `json:"weight"` // contribution in log-odds; negative weights count against
}

// Match is one occurrence inside a segment.
type Match struct {
	Class      string
	Start, End int     // byte offsets into Input.Text
	Confidence float64 // 0..1 after the detector combined its own signals
	Signals    []Signal
	Contrary   []Signal
	State      State
	Detector   string // filled by the engine
}

// Input is what a detector sees.
type Input struct {
	Text string
	// Field is the column name or dotted key path, normalised to lower snake
	// case (for example "customer.billing_address"). Empty for free text.
	Field string
	// Neighbors are the normalised names of sibling fields in the record.
	Neighbors []string
	// Container is the table, file or message name, lower case.
	Container string
	// Lang is a BCP 47 tag when known, otherwise empty.
	Lang string
	// Kind is the parse.Segment kind as a string ("cell", "code", "text" and so
	// on), empty when unknown. It lets detectors weigh a segment; classify does
	// not import parse.
	Kind string

	scan *Scan // built lazily by Scan
}

// DetectorInfo identifies a detector and how it may be used.
type DetectorInfo struct {
	ID      string   `json:"id"`      // stable, for example "payment.pan/luhn"
	Classes []string `json:"classes"` // classes it may emit
	Version string   `json:"version"` // changes whenever output may change
	Kind    string   `json:"kind"`    // pattern, checksum, dictionary, context, structure, exact, similarity or model
	Title   string   `json:"title"`
	Explain string   `json:"explain"` // one plain sentence for operators
	// MaxSpan is the longest match in bytes the detector can produce. The
	// streaming gateway holds back at least this much so that a value split
	// across frames cannot be released early. Zero means unbounded, which
	// forces full inspection before release.
	MaxSpan int `json:"max_span"`
	// Chance is the share of unrelated numbers of the same length that pass
	// the detector's check: 0.1 for a check digit modulo 10. A column is judged
	// against it. Zero means that luck plays no role.
	Chance  float64  `json:"chance,omitempty"`
	Locales []string `json:"locales,omitempty"`
}

// Detector finds occurrences of one or more classes. Implementations must be
// deterministic, safe for concurrent use, linear in the size of the text and
// free of panics for any input.
type Detector interface {
	Info() DetectorInfo
	Find(in *Input, emit func(Match))
}
