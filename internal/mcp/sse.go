package mcp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
)

// sseEvent is one parsed Server-Sent Event.
type sseEvent struct {
	Name  string
	ID    string
	HasID bool
	Data  []byte
	Retry int // milliseconds, 0 when absent
}

var errSSETooLarge = errors.New("mcp: SSE event exceeds size limit")

// sseReader parses the text/event-stream format with a bound on the size of a
// single event. Comments (lines starting with a colon) are ignored.
type sseReader struct {
	r   *bufio.Reader
	max int
}

func newSSEReader(r io.Reader, max int) *sseReader {
	return &sseReader{r: bufio.NewReaderSize(r, 16<<10), max: max}
}

// readLine returns one line without its terminator, handling \n, \r\n and \r.
func (s *sseReader) readLine() (string, error) {
	var line []byte
	for {
		b, err := s.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				return string(line), nil
			}
			return "", err
		}
		switch b {
		case '\n':
			return string(line), nil
		case '\r':
			if nb, err := s.r.Peek(1); err == nil && nb[0] == '\n' {
				_, _ = s.r.ReadByte()
			}
			return string(line), nil
		}
		line = append(line, b)
		if len(line) > s.max {
			return "", errSSETooLarge
		}
	}
}

// next returns the next event, or io.EOF at a clean end of stream. An event
// cut off before its blank line is discarded, per the SSE specification.
func (s *sseReader) next() (*sseEvent, error) {
	ev := &sseEvent{}
	var data bytes.Buffer
	have := false
	for {
		line, err := s.readLine()
		if err != nil {
			if errors.Is(err, io.EOF) && have {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if line == "" {
			if !have {
				continue
			}
			ev.Data = data.Bytes()
			if n := len(ev.Data); n > 0 && ev.Data[n-1] == '\n' {
				ev.Data = ev.Data[:n-1]
			}
			return ev, nil
		}
		if line[0] == ':' {
			continue
		}
		name, val, _ := strings.Cut(line, ":")
		val = strings.TrimPrefix(val, " ")
		have = true
		switch name {
		case "event":
			ev.Name = val
		case "id":
			if !strings.ContainsRune(val, 0) {
				ev.ID, ev.HasID = val, true
			}
		case "data":
			if data.Len()+len(val)+1 > s.max {
				return nil, errSSETooLarge
			}
			data.WriteString(val)
			data.WriteByte('\n')
		case "retry":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				ev.Retry = n
			}
		}
	}
}

// writeSSE writes one event. Newlines in data are split into several data
// lines so framing stays safe whatever the caller passes.
func writeSSE(w io.Writer, name, id string, data []byte) error {
	var b bytes.Buffer
	if id != "" {
		b.WriteString("id: " + sanitizeField(id) + "\n")
	}
	if name != "" {
		b.WriteString("event: " + sanitizeField(name) + "\n")
	}
	for _, ln := range bytes.Split(bytes.ReplaceAll(data, []byte("\r"), nil), []byte("\n")) {
		b.WriteString("data: ")
		b.Write(ln)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	_, err := w.Write(b.Bytes())
	return err
}

func sanitizeField(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}
