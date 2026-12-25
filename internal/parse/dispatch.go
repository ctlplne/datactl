package parse

import (
	"bytes"
	"context"
	"errors"
	"io"
	"unicode/utf8"
)

// dispatch is replaced by the full format dispatcher. This minimal version
// reads plain UTF-8 text so that callers can be built and tested first.
func dispatch(ctx context.Context, _ string, r io.Reader, lim Limits, sink Sink) (Result, error) {
	res := Result{MediaType: "application/octet-stream", Status: StatusUnsupported}
	data, err := io.ReadAll(io.LimitReader(r, lim.MaxInputBytes+1))
	if err != nil {
		res.AddReason("read_error", "", "input could not be read")
		return res, ctx.Err()
	}
	res.InputBytes = int64(len(data))
	if len(data) == 0 {
		res.Status = StatusEmpty
		return res, ctx.Err()
	}
	truncated := int64(len(data)) > lim.MaxInputBytes
	if truncated {
		data = data[:lim.MaxInputBytes]
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		res.AddReason("unrecognised_format", "", "content is not a supported format")
		return res, ctx.Err()
	}
	res.MediaType = "text/plain"
	res.Status = StatusComplete
	for start := 0; start < len(data); {
		end := min(start+lim.MaxSegmentBytes, len(data))
		for end < len(data) && !utf8.RuneStart(data[end]) {
			end--
		}
		seg := Segment{Kind: KindText, Text: string(data[start:end]), Loc: Location{Part: "body"}}
		res.Segments++
		res.ExtractedBytes += int64(end - start)
		if err := sink(seg); err != nil {
			if errors.Is(err, ErrStop) {
				res.Degrade("sink_stopped", "body", "the caller stopped reading")
				return res, nil
			}
			return res, err
		}
		start = end
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	if truncated {
		res.Degrade("max_input_bytes", "", "input exceeded the size limit")
	}
	return res, ctx.Err()
}
