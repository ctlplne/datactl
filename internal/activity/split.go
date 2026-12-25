package activity

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"unicode/utf8"
)

// MaxRecord bounds one record of a log. A longer one is skipped and counted.
const (
	MaxRecord = 256 << 10
	maxDepth  = 32
)

// Framing says where records of a log end.
type framing int

const (
	frameLines framing = iota // one record on a line
	frameCSV                  // CSV records, which may hold line breaks inside quotes
	frameJSON                 // JSON objects, also as elements of one array
)

// record is one record of a log and where it ends.
type record struct {
	data    []byte
	end     int64 // offset in the file after the record
	problem RecordProblem
}

// splitter cuts a log into records. It never holds more than MaxRecord bytes
// and returns only complete records, so that a line that is still being written
// is read again later.
type splitter struct {
	r      *bufio.Reader
	mode   framing
	offset int64 // offset of the next unread byte
	whole  bool  // the file is complete, so a last record without a line break counts
}

func newSplitter(r io.Reader, mode framing, offset int64, whole bool) *splitter {
	return &splitter{r: bufio.NewReaderSize(r, 64<<10), mode: mode, offset: offset, whole: whole}
}

// next returns the next record, or io.EOF when no complete record is left.
func (s *splitter) next() (record, error) {
	switch s.mode {
	case frameJSON:
		return s.object()
	default:
		return s.line()
	}
}

func (s *splitter) line() (record, error) {
	var buf []byte
	var size int64
	quotes, over := 0, false
	for {
		part, err := s.r.ReadSlice('\n')
		size += int64(len(part))
		if s.mode == frameCSV && !over {
			quotes += bytes.Count(part, []byte{'"'})
		}
		switch {
		case over:
		case len(buf)+len(part) > MaxRecord:
			over, buf = true, nil
		default:
			buf = append(buf, part...)
		}
		ended := err == nil // the part ends with a line break
		if ended && s.mode == frameCSV && !over && quotes%2 == 1 {
			continue // inside a quoted field
		}
		switch {
		case ended:
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if size == 0 || !s.whole {
				return record{}, io.EOF
			}
		default:
			return record{}, err
		}
		s.offset += size
		rec := record{data: bytes.TrimRight(buf, "\r\n"), end: s.offset}
		switch {
		case over:
			rec.data, rec.problem = nil, ProblemTooLarge
		case !utf8.Valid(rec.data):
			rec.data, rec.problem = nil, ProblemEncoding
		}
		return rec, nil
	}
}

// object returns the next top-level JSON object. Brackets and commas between
// objects belong to the array around them and are skipped.
func (s *splitter) object() (record, error) {
	var buf []byte
	var size int64
	depth, deepest := 0, 0
	inString, escaped, over, junk := false, false, false, false
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return record{}, err
			}
			if s.whole && (depth > 0 || junk) {
				s.offset += size
				return record{end: s.offset, problem: ProblemMalformed}, nil
			}
			return record{}, io.EOF
		}
		size++
		if depth == 0 {
			switch c {
			case '{':
				if junk {
					// Text between objects is reported once and the object is
					// read by the next call.
					_ = s.r.UnreadByte()
					s.offset += size - 1
					return record{end: s.offset, problem: ProblemMalformed}, nil
				}
				depth, deepest = 1, 1
				buf = append(buf, c)
			case ' ', '\t', '\r', '\n', ',', '[', ']':
				if junk && c == '\n' {
					s.offset += size
					return record{end: s.offset, problem: ProblemMalformed}, nil
				}
			default:
				junk = true
				if size > MaxRecord {
					s.offset += size
					return record{end: s.offset, problem: ProblemMalformed}, nil
				}
			}
			continue
		}
		if !over {
			if len(buf) >= MaxRecord {
				over, buf = true, nil
			} else {
				buf = append(buf, c)
			}
		}
		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			case c == '\n':
				// A line break cannot stand in a JSON string: the record is
				// broken. Give up on it so that it cannot swallow the file.
				s.offset += size
				return record{end: s.offset, problem: ProblemMalformed}, nil
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			depth++
			deepest = max(deepest, depth)
		case c == '}' || c == ']':
			depth--
			if depth == 0 {
				s.offset += size
				rec := record{data: buf, end: s.offset}
				switch {
				case over:
					rec.data, rec.problem = nil, ProblemTooLarge
				case deepest > maxDepth:
					rec.data, rec.problem = nil, ProblemTooDeep
				case !utf8.Valid(buf):
					rec.data, rec.problem = nil, ProblemEncoding
				}
				return rec, nil
			}
		}
	}
}

// shallow reports whether a JSON document nests no deeper than a parser should
// follow. It is checked before the document is decoded.
func shallow(b []byte) bool {
	depth, inString, escaped := 0, false, false
	for _, c := range b {
		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			if depth++; depth > maxDepth {
				return false
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return true
}
