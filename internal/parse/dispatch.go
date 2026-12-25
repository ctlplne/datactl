package parse

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
)

// dispatch detects the format by content and runs the matching parser. It is
// the only place that converts a parser panic into a result.
func dispatch(ctx context.Context, name string, rd io.Reader, lim Limits, opts Options, sink Sink) (Result, error) {
	res := Result{MediaType: "application/octet-stream"}
	r := newRun(ctx, lim, opts, sink, &res)
	in := &boundedReader{rd: rd, n: lim.MaxInputBytes}
	err := r.parseStream(safeName(name), newBufReader(in))
	res.InputBytes = in.read
	switch {
	case errors.Is(err, errHalt) && r.sinkErr != nil:
		r.degrade("sink_failed", "", "the caller's sink returned an error")
	case err == nil && ctx.Err() != nil, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		r.degrade("canceled", "", "the context ended before parsing finished")
	}
	if in.truncated {
		r.degrade("max_input_bytes", "", "input exceeded the size limit")
	}
	r.finish()
	switch {
	case errors.Is(err, errHalt):
		err = r.sinkErr
	case err == nil:
		err = ctx.Err()
	}
	return res, err
}

func (r *run) finish() {
	st := r.status
	switch {
	case st == "":
		st = StatusComplete
		if r.partial {
			st = StatusPartial
		}
	case st == StatusEmpty && (r.partial || r.res.Segments > 0):
		st = StatusPartial
	case st == StatusCorrupt && r.res.Segments > 0 && !r.panicked():
		st = StatusPartial
	}
	if r.res.InputBytes == 0 && r.res.Segments == 0 && len(r.res.Reasons) == 0 {
		st = StatusEmpty
	}
	r.res.Status = st
}

func (r *run) panicked() bool {
	for _, rs := range r.res.Reasons {
		if rs.Code == "parser_panic" {
			return true
		}
	}
	return false
}

// parseStream detects and parses one stream, at any nesting level.
func (r *run) parseStream(name string, br *bufio.Reader) (err error) {
	defer func() {
		if p := recover(); p != nil {
			// Reasons never carry the panic value: it may quote content.
			r.fail(StatusCorrupt, "parser_panic", "", "the parser failed on this content")
			err = nil
		}
	}()
	head, perr := br.Peek(headSize)
	if len(head) == 0 {
		if perr != nil && !errors.Is(perr, io.EOF) {
			r.readFailure(perr, "")
			return nil
		}
		if r.depth == 0 {
			r.status = StatusEmpty
		}
		return nil
	}
	d := detect(head, name)
	r.setMedia(d.media)
	segments, outer := r.res.Segments, r.sealed
	r.sealed = 0
	err = r.runFormat(name, br, d)
	switch {
	case r.sealed > 0 && r.res.Segments == segments:
		r.fail(StatusEncrypted, "encrypted_content", "", "the content needs a key")
	case r.sealed > 0:
		r.degrade("encrypted_block", "", fmt.Sprintf("%d parts of the text need a key", r.sealed))
	}
	r.sealed = outer
	return err
}

// runFormat runs the parser for an already detected format.
func (r *run) runFormat(name string, br *bufio.Reader, d detected) error {
	if err := r.ctxErr(); err != nil {
		return err
	}
	switch d.f {
	case fmtText, fmtMarkdown, fmtCSV, fmtJSON, fmtNDJSON, fmtXML, fmtHTML, fmtYAML, fmtKV, fmtRTF, fmtCode:
		return r.parseTextual(br, d)
	case fmtEML:
		return r.parseEML(br, d)
	case fmtMBOX:
		return r.parseMBOX(br, d)
	case fmtPDF:
		return r.parsePDF(br)
	case fmtZip:
		return r.parseZip(br, name)
	case fmtOLE:
		return r.parseOLE(br, name)
	case fmtGzip, fmtBzip2, fmtXz, fmtZstd:
		return r.parseCompressed(br, name, d.f)
	case fmtTar:
		return r.parseTar(br)
	case fmt7z:
		return r.parse7z(br, name)
	case fmtParquet:
		return r.parseParquet(br)
	case fmtAvro:
		return r.parseAvro(br)
	case fmtORC:
		r.fail(StatusUnsupported, "orc_reader_unavailable", "", "no maintained permissive ORC reader is available")
		return nil
	case fmtSealed:
		r.prop("encrypted", "true")
		r.fail(StatusEncrypted, "encrypted_content", "", "the content needs a key")
		return nil
	case fmtEnvelope, fmtPEM:
		return r.parseEnvelope(br, name, d.f == fmtPEM)
	case fmtImage:
		return r.parseImage(br, d.media)
	case fmtAudio, fmtVideo:
		return r.parseAudio(br, d.media)
	}
	r.fail(StatusUnsupported, "unrecognised_format", "", "content is not a supported format")
	return nil
}

// nested parses a contained stream (archive entry, attachment, embedded
// object) with the shared budgets. Problems in one entry degrade the parent
// to partial and never stop its siblings.
func (r *run) nested(name string, rd io.Reader) error {
	if r.depth+1 > r.lim.MaxDepth {
		r.degrade("max_depth", name, "nested container deeper than the limit was skipped")
		return nil
	}
	savedStatus, savedContainer := r.status, r.container
	r.depth++
	r.container = append(slices.Clone(savedContainer), safeName(name))
	r.status = ""
	err := r.parseStream(safeName(name), newBufReader(rd))
	switch r.status {
	case "", StatusEmpty:
	case StatusEncrypted:
		r.res.AddReason("encrypted_entry", r.where(""), "the entry needs a password")
		r.partial = true
	default:
		r.partial = true
	}
	r.depth--
	r.container, r.status = savedContainer, savedStatus
	return err
}
