package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

// Kind classifies a JSON-RPC message.
type Kind uint8

// Message kinds. KindError is a response that carries an error object.
const (
	KindInvalid Kind = iota
	KindRequest
	KindNotification
	KindResponse
	KindError
)

func (k Kind) String() string {
	switch k {
	case KindRequest:
		return "request"
	case KindNotification:
		return "notification"
	case KindResponse:
		return "response"
	case KindError:
		return "error"
	}
	return "invalid"
}

// Limits bound what the decoder accepts. Zero fields take the defaults.
type Limits struct {
	// MaxMessageBytes is the largest single message (and HTTP body, and SSE
	// event, and stdio line) accepted. Default 4 MiB.
	MaxMessageBytes int
	// MaxDepth is the deepest JSON nesting accepted. Default 64.
	MaxDepth int
	// MaxBatch is the most messages in one batch array. Default 32.
	MaxBatch int
}

// DefaultLimits are used for zero fields.
var DefaultLimits = Limits{MaxMessageBytes: 4 << 20, MaxDepth: 64, MaxBatch: 32}

func (l Limits) norm() Limits {
	if l.MaxMessageBytes <= 0 {
		l.MaxMessageBytes = DefaultLimits.MaxMessageBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultLimits.MaxDepth
	}
	if l.MaxBatch <= 0 {
		l.MaxBatch = DefaultLimits.MaxBatch
	}
	return l
}

// Decode errors. They never include message content.
var (
	ErrTooLarge        = errors.New("mcp: message exceeds size limit")
	ErrTooDeep         = errors.New("mcp: message exceeds nesting limit")
	ErrBatchNotAllowed = errors.New("mcp: batch arrays are not allowed for this protocol revision")
	ErrBatchTooLarge   = errors.New("mcp: batch exceeds size limit")
	ErrEmptyBatch      = errors.New("mcp: empty batch")
	ErrInvalidMessage  = errors.New("mcp: invalid JSON-RPC message")
	ErrDuplicateKey    = errors.New("mcp: duplicate object key")
	ErrNotUTF8         = errors.New("mcp: message is not valid UTF-8")
)

// ID is a JSON-RPC request id kept as the exact JSON text it arrived as, so a
// forwarded id is never normalised (1 stays 1, "1" stays "1").
type ID struct{ raw string }

// StringID builds a string id.
func StringID(s string) ID { b, _ := json.Marshal(s); return ID{string(b)} }

// IntID builds a number id.
func IntID(n int64) ID { return ID{strconv.FormatInt(n, 10)} }

// IsZero reports an absent id.
func (id ID) IsZero() bool { return id.raw == "" }

// IsNull reports an explicit JSON null id (allowed only in error responses).
func (id ID) IsNull() bool { return id.raw == "null" }

// Key is a comparable form of the id usable as a map key.
func (id ID) Key() string { return id.raw }

// String returns the JSON text of the id.
func (id ID) String() string { return id.raw }

// Raw returns the JSON text of the id.
func (id ID) Raw() json.RawMessage { return json.RawMessage(id.raw) }

// MarshalJSON implements json.Marshaler.
func (id ID) MarshalJSON() ([]byte, error) {
	if id.raw == "" {
		return []byte("null"), nil
	}
	return []byte(id.raw), nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (id *ID) UnmarshalJSON(b []byte) error {
	t := bytes.TrimSpace(b)
	if len(t) == 0 {
		return ErrInvalidMessage
	}
	switch t[0] {
	case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
	case 'n':
		if string(t) != "null" {
			return ErrInvalidMessage
		}
	default:
		return ErrInvalidMessage
	}
	id.raw = string(t)
	return nil
}

// RPCError is the JSON-RPC error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string { return "mcp: rpc error " + strconv.Itoa(e.Code) + ": " + e.Message }

// TransportMeta describes the HTTP request that carried a message.
type TransportMeta struct {
	Header     map[string][]string
	RemoteAddr string
	Path       string
}

type field struct {
	key string
	raw json.RawMessage
}

// Message is one parsed JSON-RPC message. The parsed fields are views; the
// original bytes (including unknown top-level fields and member order) are
// what Bytes returns until the message is derived through With.
type Message struct {
	Kind   Kind
	ID     ID
	Method string
	// Params, Result are the raw JSON of the members, nil when absent.
	Params json.RawMessage
	Result json.RawMessage
	Error  *RPCError

	// Related is transport metadata, not part of the wire message: the id of
	// the client request whose response stream carried (or must carry) this
	// message. Zero for messages that belong to no request.
	Related ID
	// Meta is transport metadata for messages that arrived over HTTP. It is
	// not part of the wire message and is nil for other transports.
	Meta *TransportMeta

	fields []field
	raw    []byte
}

// Bytes returns the exact bytes the message was parsed from, or the canonical
// encoding of a derived or constructed message.
func (m *Message) Bytes() []byte { return m.raw }

// Len is the encoded size.
func (m *Message) Len() int { return len(m.raw) }

// Field returns the raw value of a top-level member, including unknown ones.
func (m *Message) Field(key string) (json.RawMessage, bool) {
	for _, f := range m.fields {
		if f.key == key {
			return f.raw, true
		}
	}
	return nil, false
}

// Keys lists top-level member names in wire order.
func (m *Message) Keys() []string {
	ks := make([]string, len(m.fields))
	for i, f := range m.fields {
		ks[i] = f.key
	}
	return ks
}

// With returns a copy with one top-level member replaced (or appended when
// absent). A nil value removes the member. Every other member keeps its bytes
// and position. The result is parsed again, so it is guaranteed valid.
func (m *Message) With(key string, value json.RawMessage) (*Message, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	first, done := true, false
	emit := func(k string, v json.RawMessage) {
		if !first {
			out.WriteByte(',')
		}
		first = false
		kb, _ := json.Marshal(k)
		out.Write(kb)
		out.WriteByte(':')
		out.Write(v)
	}
	for _, f := range m.fields {
		if f.key == key {
			done = true
			if value != nil {
				emit(key, value)
			}
			continue
		}
		emit(f.key, f.raw)
	}
	if !done && value != nil {
		emit(key, value)
	}
	out.WriteByte('}')
	n, err := Parse(out.Bytes(), Limits{MaxMessageBytes: out.Len() + 1, MaxDepth: 1 << 10})
	if err != nil {
		return nil, err
	}
	n.Related = m.Related
	n.Meta = m.Meta
	return n, nil
}

// WithParams replaces the params member.
func (m *Message) WithParams(v any) (*Message, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return m.With("params", b)
}

// WithResult replaces the result member.
func (m *Message) WithResult(v any) (*Message, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return m.With("result", b)
}

func marshalMessage(parts ...field) []byte {
	var out bytes.Buffer
	out.WriteByte('{')
	for i, p := range parts {
		if i > 0 {
			out.WriteByte(',')
		}
		kb, _ := json.Marshal(p.key)
		out.Write(kb)
		out.WriteByte(':')
		out.Write(p.raw)
	}
	out.WriteByte('}')
	return out.Bytes()
}

func build(parts ...field) (*Message, error) {
	b := marshalMessage(parts...)
	return Parse(b, Limits{MaxMessageBytes: len(b) + 1, MaxDepth: 1 << 10})
}

var rpc2 = json.RawMessage(`"2.0"`)

func paramsRaw(v any) (json.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	if r, ok := v.(json.RawMessage); ok {
		return r, nil
	}
	return json.Marshal(v)
}

// NewRequest builds a request. params may be nil, a json.RawMessage or any
// value that marshals to an object.
func NewRequest(id ID, method string, params any) (*Message, error) {
	mb, _ := json.Marshal(method)
	p, err := paramsRaw(params)
	if err != nil {
		return nil, err
	}
	parts := []field{{"jsonrpc", rpc2}, {"id", id.Raw()}, {"method", mb}}
	if p != nil {
		parts = append(parts, field{"params", p})
	}
	return build(parts...)
}

// NewNotification builds a notification.
func NewNotification(method string, params any) (*Message, error) {
	mb, _ := json.Marshal(method)
	p, err := paramsRaw(params)
	if err != nil {
		return nil, err
	}
	parts := []field{{"jsonrpc", rpc2}, {"method", mb}}
	if p != nil {
		parts = append(parts, field{"params", p})
	}
	return build(parts...)
}

// NewResponse builds a success response.
func NewResponse(id ID, result any) (*Message, error) {
	r, err := paramsRaw(result)
	if err != nil {
		return nil, err
	}
	if r == nil {
		r = json.RawMessage(`{}`)
	}
	return build(field{"jsonrpc", rpc2}, field{"id", id.Raw()}, field{"result", r})
}

// NewErrorResponse builds an error response. A zero id is encoded as null.
func NewErrorResponse(id ID, code int, message string, data any) (*Message, error) {
	e := RPCError{Code: code, Message: message}
	if data != nil {
		d, err := paramsRaw(data)
		if err != nil {
			return nil, err
		}
		e.Data = d
	}
	eb, _ := json.Marshal(e)
	idr := id.Raw()
	if id.IsZero() {
		idr = json.RawMessage("null")
	}
	return build(field{"jsonrpc", rpc2}, field{"id", idr}, field{"error", eb})
}

// Reply builds the success response to a request, with the same id.
func (m *Message) Reply(result any) (*Message, error) {
	if m.Kind != KindRequest {
		return nil, fmt.Errorf("mcp: cannot reply to a %s", m.Kind)
	}
	r, err := NewResponse(m.ID, result)
	if err != nil {
		return nil, err
	}
	r.Related = m.ID
	return r, nil
}

// ReplyError builds the error response to a request, with the same id.
func (m *Message) ReplyError(code int, message string, data any) (*Message, error) {
	if m.Kind != KindRequest {
		return nil, fmt.Errorf("mcp: cannot reply to a %s", m.Kind)
	}
	r, err := NewErrorResponse(m.ID, code, message, data)
	if err != nil {
		return nil, err
	}
	r.Related = m.ID
	return r, nil
}

// Parse decodes exactly one JSON-RPC message. It is strict: size, depth and
// UTF-8 are bounded, duplicate member names are refused anywhere in the
// document (a gateway and a server must never disagree about which duplicate
// wins), and the JSON-RPC shape is validated. Unknown top-level members are
// kept. The input is copied.
func Parse(data []byte, lim Limits) (*Message, error) {
	lim = lim.norm()
	if len(data) > lim.MaxMessageBytes {
		return nil, ErrTooLarge
	}
	b := bytes.TrimSpace(data)
	if len(b) == 0 || b[0] != '{' {
		return nil, ErrInvalidMessage
	}
	if !utf8.Valid(b) {
		return nil, ErrNotUTF8
	}
	if err := scan(b, lim.MaxDepth); err != nil {
		return nil, err
	}
	return parseObject(bytes.Clone(b))
}

// scan validates syntax, depth and duplicate keys in one pass.
func scan(b []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	type frame struct {
		obj  bool
		keys map[string]struct{}
		want bool // object: next string token is a key
	}
	var stack []frame
	topDone := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil || topDone {
			return ErrInvalidMessage // syntax error, or a second top-level value
		}
		// value completed or key read: update the enclosing object state
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) > 0 && stack[len(stack)-1].obj && stack[len(stack)-1].want {
					return ErrInvalidMessage
				}
				if len(stack) >= maxDepth {
					return ErrTooDeep
				}
				stack = append(stack, frame{obj: t == '{', want: t == '{'})
			default:
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].obj {
					stack[len(stack)-1].want = true
				}
				topDone = len(stack) == 0
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].obj {
				f := &stack[n-1]
				if f.want {
					if f.keys == nil {
						f.keys = make(map[string]struct{}, 8)
					}
					if _, dup := f.keys[t]; dup {
						return ErrDuplicateKey
					}
					f.keys[t] = struct{}{}
					f.want = false
					continue
				}
				f.want = true
			}
		default:
			if n := len(stack); n > 0 && stack[n-1].obj {
				stack[n-1].want = true
			}
		}
	}
	if len(stack) != 0 {
		return ErrInvalidMessage
	}
	return nil
}

func parseObject(b []byte) (*Message, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, ErrInvalidMessage
	}
	m := &Message{raw: b}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, ErrInvalidMessage
		}
		k, ok := kt.(string)
		if !ok {
			return nil, ErrInvalidMessage
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, ErrInvalidMessage
		}
		m.fields = append(m.fields, field{k, v})
	}
	var (
		hasID, hasMethod, hasParams, hasResult, hasError bool
		idRaw, methodRaw, errRaw                         json.RawMessage
	)
	for _, f := range m.fields {
		switch f.key {
		case "jsonrpc":
			if string(f.raw) != `"2.0"` {
				return nil, ErrInvalidMessage
			}
		case "id":
			hasID, idRaw = true, f.raw
		case "method":
			hasMethod, methodRaw = true, f.raw
		case "params":
			hasParams = true
			m.Params = f.raw
		case "result":
			hasResult = true
			m.Result = f.raw
		case "error":
			hasError, errRaw = true, f.raw
		}
	}
	if _, ok := m.Field("jsonrpc"); !ok {
		return nil, ErrInvalidMessage
	}
	if hasID {
		if err := m.ID.UnmarshalJSON(idRaw); err != nil {
			return nil, ErrInvalidMessage
		}
		if t := bytes.TrimSpace(idRaw); t[0] == '"' || t[0] == '-' || (t[0] >= '0' && t[0] <= '9') {
			// numbers must be integers per MCP; keep text but reject fractions
			if t[0] != '"' && bytes.ContainsAny(t, ".eE") {
				return nil, ErrInvalidMessage
			}
		}
	}
	if hasParams {
		t := bytes.TrimSpace(m.Params)
		if len(t) == 0 || (t[0] != '{' && t[0] != '[') {
			return nil, ErrInvalidMessage
		}
	}
	switch {
	case hasMethod:
		if hasResult || hasError {
			return nil, ErrInvalidMessage
		}
		if err := json.Unmarshal(methodRaw, &m.Method); err != nil || m.Method == "" {
			return nil, ErrInvalidMessage
		}
		if hasID {
			if m.ID.IsNull() {
				return nil, ErrInvalidMessage
			}
			m.Kind = KindRequest
		} else {
			m.Kind = KindNotification
		}
	case hasResult != hasError:
		if !hasID || hasParams {
			return nil, ErrInvalidMessage
		}
		if hasResult {
			if m.ID.IsNull() {
				return nil, ErrInvalidMessage
			}
			m.Kind = KindResponse
		} else {
			var e RPCError
			if err := json.Unmarshal(errRaw, &e); err != nil {
				return nil, ErrInvalidMessage
			}
			m.Error = &e
			m.Kind = KindError
		}
	default:
		return nil, ErrInvalidMessage
	}
	return m, nil
}

// ParseBatch decodes a message or, when the revision allows it, a batch
// array. rev may be empty when the revision is not yet known (before
// initialize), which behaves like a revision without batching.
func ParseBatch(data []byte, rev Revision, lim Limits) (msgs []*Message, batch bool, err error) {
	lim = lim.norm()
	if len(data) > lim.MaxMessageBytes {
		return nil, false, ErrTooLarge
	}
	b := bytes.TrimSpace(data)
	if len(b) == 0 {
		return nil, false, ErrInvalidMessage
	}
	if b[0] != '[' {
		m, err := Parse(b, lim)
		if err != nil {
			return nil, false, err
		}
		return []*Message{m}, false, nil
	}
	if !rev.AllowsBatch() {
		return nil, true, ErrBatchNotAllowed
	}
	if !utf8.Valid(b) {
		return nil, true, ErrNotUTF8
	}
	if err := scan(b, lim.MaxDepth); err != nil {
		return nil, true, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(b, &items); err != nil {
		return nil, true, ErrInvalidMessage
	}
	if len(items) == 0 {
		return nil, true, ErrEmptyBatch
	}
	if len(items) > lim.MaxBatch {
		return nil, true, ErrBatchTooLarge
	}
	for _, it := range items {
		m, err := Parse(it, lim)
		if err != nil {
			return nil, true, err
		}
		msgs = append(msgs, m)
	}
	return msgs, true, nil
}

// Unmarshal decodes raw params or result into v. It is lenient about unknown
// members, because typed views are for reading; forwarding uses raw bytes.
func Unmarshal[T any](raw json.RawMessage) (T, error) {
	var v T
	if len(raw) == 0 {
		return v, nil
	}
	err := json.Unmarshal(raw, &v)
	return v, err
}
