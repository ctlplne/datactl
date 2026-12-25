// Package parse turns untrusted bytes into a bounded stream of text segments
// that the classifier can inspect.
//
// Rules every parser follows:
//
//   - Never fetch anything external. No URL in a document is ever followed.
//   - Respect Limits. When a limit is reached, keep the segments already
//     emitted and report StatusPartial with a Reason.
//   - Never treat a failure as "clean". Unsupported, encrypted and corrupt
//     content each has its own status so that the inventory can show it.
//   - Never panic on hostile input, never recurse without a depth bound and
//     never decompress beyond the configured size and ratio.
//   - Never write segment text to logs or errors. Reasons carry codes, part
//     names and counts only.
package parse

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// Status summarises how much of the input was inspected.
type Status string

const (
	// StatusComplete means every readable part was emitted.
	StatusComplete Status = "complete"
	// StatusPartial means some content was emitted and some was not.
	StatusPartial Status = "partial"
	// StatusUnsupported means the format is known but no parser reads it, or
	// the format could not be recognised as text.
	StatusUnsupported Status = "unsupported"
	// StatusEncrypted means a password or key is needed to read the content.
	StatusEncrypted Status = "encrypted"
	// StatusCorrupt means the content claims a format but cannot be read.
	StatusCorrupt Status = "corrupt"
	// StatusEmpty means the input has no content at all.
	StatusEmpty Status = "empty"
)

// Kind says what a segment is, which lets the classifier weigh it.
type Kind string

const (
	KindText       Kind = "text"       // free text from a document body or message
	KindCell       Kind = "cell"       // one value of a table or delimited record
	KindField      Kind = "field"      // one value of a nested record such as JSON or XML
	KindHeader     Kind = "header"     // column header or key names
	KindMetadata   Kind = "metadata"   // document property such as author or title
	KindCode       Kind = "code"       // source code or configuration text
	KindOCR        Kind = "ocr"        // text recognised from an image
	KindTranscript Kind = "transcript" // text recognised from audio or video
)

// Location tells an operator where a segment came from without quoting it.
type Location struct {
	// Container lists nested containers from the outermost inward, for example
	// an archive entry followed by an attachment name.
	Container []string `json:"container,omitempty"`
	// Part names the section, for example "page 3", "sheet Payroll" or "body".
	Part string `json:"part,omitempty"`
	// Row is the one-based data row for tabular content, or zero.
	Row int64 `json:"row,omitempty"`
	// Line is the one-based line for text content, or zero.
	Line int `json:"line,omitempty"`
}

// Segment is one piece of extracted text.
type Segment struct {
	Kind  Kind
	Field string // column name or dotted key path, empty for free text
	Text  string
	Loc   Location
	// Record groups values that belong to the same row or object so that
	// combinations can be evaluated. Zero means no grouping.
	Record int64
}

// Reason explains an incomplete result.
type Reason struct {
	Code   string `json:"code"`             // stable identifier, for example "max_depth" or "encrypted_entry"
	Where  string `json:"where,omitempty"`  // part or entry name
	Detail string `json:"detail,omitempty"` // short explanation without content
}

// Result reports what happened.
type Result struct {
	MediaType      string            `json:"media_type"`
	Status         Status            `json:"status"`
	Reasons        []Reason          `json:"reasons,omitempty"`
	InputBytes     int64             `json:"input_bytes"`
	ExtractedBytes int64             `json:"extracted_bytes"`
	Segments       int64             `json:"segments"`
	Entries        int64             `json:"entries"`
	Properties     map[string]string `json:"properties,omitempty"` // safe facts such as "pages" or "has_macros"
}

// AddReason appends a reason, bounding the list so that a hostile archive with
// a million bad entries cannot exhaust memory.
func (r *Result) AddReason(code, where, detail string) {
	const maxReasons = 64
	if len(r.Reasons) >= maxReasons {
		return
	}
	r.Reasons = append(r.Reasons, Reason{Code: code, Where: clip(where, 160), Detail: clip(detail, 200)})
}

// Degrade moves a complete result to partial while keeping stronger statuses.
func (r *Result) Degrade(code, where, detail string) {
	r.AddReason(code, where, detail)
	if r.Status == StatusComplete || r.Status == "" {
		r.Status = StatusPartial
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Limits bound one Parse call. The zero value is not usable; start from
// DefaultLimits.
type Limits struct {
	MaxInputBytes     int64 // bytes read from the input
	MaxExtractedBytes int64 // total bytes of extracted text and decompressed data
	MaxSegmentBytes   int   // longest single segment; longer text is split on a boundary
	MaxSegments       int64 // total segments emitted
	MaxDepth          int   // nested containers, objects or elements
	MaxEntries        int64 // archive entries, attachments, sheets or pages
	MaxRatio          int64 // decompressed to compressed ratio per entry
}

// DefaultLimits are safe for a worker with a few hundred megabytes of memory.
func DefaultLimits() Limits {
	return Limits{
		MaxInputBytes:     256 << 20,
		MaxExtractedBytes: 512 << 20,
		MaxSegmentBytes:   64 << 10,
		MaxSegments:       5_000_000,
		MaxDepth:          12,
		MaxEntries:        100_000,
		MaxRatio:          200,
	}
}

// Validate rejects limits that would disable a bound.
func (l Limits) Validate() error {
	if l.MaxInputBytes <= 0 || l.MaxExtractedBytes <= 0 || l.MaxSegmentBytes <= 0 ||
		l.MaxSegments <= 0 || l.MaxDepth <= 0 || l.MaxEntries <= 0 || l.MaxRatio <= 0 {
		return fmt.Errorf("parse: every limit must be positive: %+v", l)
	}
	return nil
}

// Sink receives segments in document order. Returning an error stops parsing.
type Sink func(Segment) error

// ErrStop may be returned by a Sink to stop early without reporting an error,
// for example once a sampling budget is met.
var ErrStop = errors.New("parse: stop")

// Parse inspects r and emits segments to sink. The name is used only as a hint
// for format detection. Content problems never surface as a Go error; they are
// described in the Result. A non-nil error means the context ended or the sink
// failed for a reason other than ErrStop.
func Parse(ctx context.Context, name string, r io.Reader, lim Limits, sink Sink) (Result, error) {
	return ParseWith(ctx, name, r, lim, Options{}, sink)
}

// Recognizer turns an image or audio recording into text. Implementations run
// outside this package, for example as a local program with its own limits.
// The text they return is untrusted content like any other segment.
type Recognizer interface {
	Recognize(ctx context.Context, mediaType string, data []byte) (string, error)
}

// Options carries optional capabilities. The zero value parses without OCR or
// transcription; images and audio then report StatusUnsupported.
type Options struct {
	OCR        Recognizer
	Transcribe Recognizer
}

// ParseWith is Parse with optional recognisers.
func ParseWith(ctx context.Context, name string, r io.Reader, lim Limits, opts Options, sink Sink) (Result, error) {
	if err := lim.Validate(); err != nil {
		return Result{}, err
	}
	return dispatch(ctx, name, r, lim, opts, sink)
}
