// Package sandbox runs the parsers in a child process of the same binary.
//
// The parent streams the input to the child's standard input and reads
// length-prefixed frames from its standard output: one frame per segment and
// a final frame with the result. The child applies resource limits and, where
// the operating system allows, a kernel sandbox before it reads a byte of
// input. The parent never trusts the child: frame sizes, segment counts and
// text volume are checked against the same limits, and a child that misbehaves
// is killed together with its process group.
package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ChildCommand is the hidden subcommand that cmd/datactl dispatches to
// ChildMain. The name is part of the contract between parent and child.
const ChildCommand = "parse-child"

// Frame types.
const (
	frameConfig    byte = 'C' // parent to child: JSON config
	frameSegment   byte = 'S' // child to parent: one segment
	frameResult    byte = 'R' // child to parent: final result
	frameIsolation byte = 'I' // child to parent: isolation achieved, sent before reading input
	// The frames of a shared child, which gets one document after another.
	frameData     byte = 'D' // parent to child: a piece of the document
	frameEnd      byte = 'E' // parent to child: the document is complete
	frameDeclined byte = 'N' // child to parent: this format gets a process of its own
)

var errFrameTooLarge = errors.New("sandbox: frame exceeds the limit")

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// readFrame reads one frame, refusing payloads over max bytes before
// allocating them.
func readFrame(r io.Reader, max int) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if int64(n) > int64(max) {
		return 0, nil, fmt.Errorf("%w: %d bytes", errFrameTooLarge, n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return hdr[0], payload, nil
}
