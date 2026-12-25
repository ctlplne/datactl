package parse

import (
	"context"
	"strings"
	"time"
)

// A JSON document held in one value of a database column is read where the row
// is, without a parser process: there are up to a thousand such values in one
// sample of one column. Only the JSON readers run here. They work on the tokens
// of the standard decoder, never call themselves, and stop at the limits below.
const (
	// MaxValueBytes is the longest value that is read as JSON.
	MaxValueBytes = 256 << 10
	valueTimeout  = 5 * time.Second
)

func valueLimits() Limits {
	return Limits{MaxInputBytes: MaxValueBytes, MaxExtractedBytes: 2 << 20, MaxSegmentBytes: 64 << 10,
		MaxSegments: 100_000, MaxDepth: 12, MaxEntries: 1, MaxRatio: 1}
}

// JSONValue reads text as a JSON document or as lines of them. It reports false,
// and calls sink for nothing, when text does not look like either; then no
// other parser has run on it. A result that is not StatusComplete says that the
// segments do not stand for the whole value.
func JSONValue(ctx context.Context, text string, sink Sink) (res Result, ok bool, err error) {
	if len(text) > MaxValueBytes || !looksJSON(text) {
		return Result{}, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, valueTimeout)
	defer cancel()
	res, err = ParseWith(ctx, valueName, strings.NewReader(text), valueLimits(), Options{}, sink)
	return res, true, err
}

const valueName = "value.json"

// looksJSON asks the detection that every parse starts with, so that exactly
// what it takes for JSON is read here.
func looksJSON(text string) (yes bool) {
	defer func() {
		if recover() != nil {
			yes = false
		}
	}()
	f := detect([]byte(text[:min(len(text), headSize)]), valueName).f
	return f == fmtJSON || f == fmtNDJSON
}
