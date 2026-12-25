package sandbox

import "github.com/ctlplne/datactl/internal/parse"

// childConfig is the first frame the parent sends.
type childConfig struct {
	Name   string       `json:"name"`
	Limits parse.Limits `json:"limits"`
}

// wireSegment carries a parse.Segment between processes.
type wireSegment struct {
	Kind   parse.Kind     `json:"k"`
	Field  string         `json:"f,omitempty"`
	Text   string         `json:"t"`
	Loc    parse.Location `json:"l"`
	Record int64          `json:"r,omitempty"`
}

func toWire(s parse.Segment) wireSegment {
	return wireSegment{Kind: s.Kind, Field: s.Field, Text: s.Text, Loc: s.Loc, Record: s.Record}
}

func (w wireSegment) segment() parse.Segment {
	return parse.Segment{Kind: w.Kind, Field: w.Field, Text: w.Text, Loc: w.Loc, Record: w.Record}
}

// maxFrame is the largest frame the parent accepts: a segment of
// MaxSegmentBytes may grow six-fold when JSON escapes control characters.
func maxFrame(lim parse.Limits) int {
	return 6*lim.MaxSegmentBytes + 64<<10
}
