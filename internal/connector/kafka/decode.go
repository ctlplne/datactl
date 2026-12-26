package kafka

// Records are decoded here: JSON, text, and what a schema registry describes.
// A value that is none of these is not read as text.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

const maxSchemas = 2000

type schema struct {
	kind  string // AVRO, PROTOBUF or JSON
	avro  any
	named map[string]any
	err   error
}

type registry struct {
	http *cloudhttp.Client
	base string
	auth func(*http.Request)

	mu      sync.Mutex
	schemas map[uint32]*schema
}

func newRegistry(ctx context.Context, cfg connector.Config, set settings) (*registry, error) {
	tr := cfg.Net.Transport()
	r := &registry{http: cloudhttp.New(tr, cfg.Budget, 2, 20), base: set.registry.String(), auth: func(*http.Request) {}, schemas: map[uint32]*schema{}}
	if set.registryUser != "" {
		if cfg.Secrets == nil {
			return nil, errors.New("kafka: the password of the schema registry cannot be read here")
		}
		pw, err := cfg.Secrets(ctx, "schema_registry_password")
		if err != nil {
			return nil, fmt.Errorf("kafka: read the secret schema_registry_password: %w", err)
		}
		r.auth = func(q *http.Request) { q.SetBasicAuth(set.registryUser, pw) }
	}
	return r, nil
}

func (r *registry) close() { r.http.Close() }

// get returns the schema of an identifier. A failure is remembered, so that one
// unknown schema is not asked for once per record.
func (r *registry) get(ctx context.Context, id uint32) *schema {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.schemas[id]; s != nil {
		return s
	}
	s := r.fetch(ctx, id)
	if len(r.schemas) < maxSchemas && ctx.Err() == nil {
		r.schemas[id] = s
	}
	return s
}

func (r *registry) fetch(ctx context.Context, id uint32) *schema {
	resp, err := r.http.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // Drain closes it
		q, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+"/schemas/ids/"+strconv.FormatUint(uint64(id), 10), nil)
		if err != nil {
			return nil, errors.New("kafka: the request to the schema registry could not be built")
		}
		r.auth(q)
		return q, nil
	})
	if err != nil {
		return &schema{err: errors.New("the schema registry did not answer")}
	}
	defer cloudhttp.Drain(resp)
	data, err := cloudhttp.ReadLimited(resp, 1<<20)
	var out struct {
		Type   string `json:"schemaType"`
		Schema string `json:"schema"`
	}
	if err != nil || resp.StatusCode != http.StatusOK || json.Unmarshal(data, &out) != nil {
		return &schema{err: errors.New("the schema registry did not give a schema")}
	}
	s := &schema{kind: out.Type, named: map[string]any{}}
	if s.kind == "" {
		s.kind = "AVRO"
	}
	if s.kind == "AVRO" && json.Unmarshal([]byte(out.Schema), &s.avro) != nil {
		s.err = errors.New("an Avro schema that is not JSON")
	}
	return s
}

// decode returns a string, a JSON value, or nil for what is not read.
func (s *session) decode(ctx context.Context, b []byte) (any, error) {
	if len(b) == 0 {
		return nil, ctx.Err()
	}
	if b[0] == 0 && len(b) > 5 {
		return s.decodeFramed(ctx, binary.BigEndian.Uint32(b[1:5]), b[5:])
	}
	if t := bytes.TrimSpace(b); len(t) > 0 && (t[0] == '{' || t[0] == '[') && len(t) <= maxValue {
		var v any
		d := json.NewDecoder(bytes.NewReader(t))
		d.UseNumber()
		if d.Decode(&v) == nil {
			return v, nil
		}
	}
	if printable(b) {
		return string(b), nil
	}
	s.note("some keys or values are not text and are not read")
	return nil, nil
}

func printable(b []byte) bool {
	if len(b) > maxValue {
		b = b[:maxValue]
		for len(b) > 0 && !utf8.Valid(b) {
			b = b[:len(b)-1]
		}
	}
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
	}
	return true
}

func (s *session) decodeFramed(ctx context.Context, id uint32, body []byte) (any, error) {
	if s.reg == nil {
		s.note("records are framed for a schema registry and none is configured, so they are not read")
		return nil, nil
	}
	sc := s.reg.get(ctx, id)
	if sc.err != nil {
		s.note("some records are not read: " + sc.err.Error())
		return nil, ctx.Err()
	}
	switch sc.kind {
	case "AVRO":
		d := &avro{b: body, named: map[string]any{}}
		v, err := d.value(sc.avro, "", 0)
		if err != nil {
			s.note("some Avro records do not match their schema and are not read")
			return nil, nil //nolint:nilerr // the note says it; the value is not read
		}
		return v, nil
	case "JSON":
		var v any
		if json.Unmarshal(body, &v) == nil {
			return v, nil
		}
	case "PROTOBUF":
		// The indexes of the message type come first: a count and as many
		// zigzag numbers; a single 0 means the first message.
		n, size := binary.Varint(body)
		if size <= 0 || n < 0 || n > 64 {
			break
		}
		body = body[size:]
		for range n {
			_, size := binary.Varint(body)
			if size <= 0 {
				return nil, nil
			}
			body = body[size:]
		}
		if v, ok := protobuf(body, 0); ok {
			s.note("fields of Protobuf records are named by their numbers")
			return v, nil
		}
	}
	s.note("some framed records could not be decoded")
	return nil, nil
}

// protobuf reads the wire format without a schema.
func protobuf(b []byte, depth int) (map[string]any, bool) {
	if len(b) == 0 || depth > 8 {
		return nil, false
	}
	out := map[string]any{}
	add := func(field uint64, v any) {
		k := "f" + strconv.FormatUint(field, 10)
		switch old := out[k].(type) {
		case nil:
			out[k] = v
		case []any:
			out[k] = append(old, v)
		default:
			out[k] = []any{old, v}
		}
	}
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 {
			return nil, false
		}
		b = b[n:]
		switch tag & 7 {
		case 0:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, false
			}
			add(tag>>3, v)
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return nil, false
			}
			add(tag>>3, binary.LittleEndian.Uint64(b))
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return nil, false
			}
			add(tag>>3, binary.LittleEndian.Uint32(b))
			b = b[4:]
		case 2:
			size, n := binary.Uvarint(b)
			if n <= 0 || size > uint64(len(b)-n) {
				return nil, false
			}
			part := b[n : n+int(size)]
			b = b[n+int(size):]
			if printable(part) {
				add(tag>>3, string(part))
			} else if sub, ok := protobuf(part, depth+1); ok {
				add(tag>>3, sub)
			}
		default:
			return nil, false
		}
	}
	return out, true
}

// avro decodes one datum of the binary encoding.
type avro struct {
	b     []byte
	named map[string]any
	steps int
}

var errAvro = errors.New("kafka: not a datum of this schema")

func (a *avro) long() (int64, error) {
	v, n := binary.Varint(a.b)
	if n <= 0 {
		return 0, errAvro
	}
	a.b = a.b[n:]
	return v, nil
}

func (a *avro) take(n int64) ([]byte, error) {
	if n < 0 || n > int64(len(a.b)) {
		return nil, errAvro
	}
	out := a.b[:n]
	a.b = a.b[n:]
	return out, nil
}

// register remembers the named types of a schema.
func (a *avro) register(m map[string]any, space string) string {
	name, _ := m["name"].(string)
	if ns, ok := m["namespace"].(string); ok {
		space = ns
	}
	a.named[name] = m
	if space != "" {
		a.named[space+"."+name] = m
	}
	return space
}

func (a *avro) value(t any, space string, depth int) (any, error) {
	if a.steps++; depth > maxDepth || a.steps > 100000 {
		return nil, errAvro
	}
	switch x := t.(type) {
	case []any: // a union
		i, err := a.long()
		if err != nil || i < 0 || i >= int64(len(x)) {
			return nil, errAvro
		}
		return a.value(x[i], space, depth+1)
	case map[string]any:
		kind, _ := x["type"].(string)
		switch kind {
		case "record", "error":
			space = a.register(x, space)
			fields, _ := x["fields"].([]any)
			out := map[string]any{}
			for _, f := range fields {
				field, ok := f.(map[string]any)
				if !ok {
					return nil, errAvro
				}
				name, _ := field["name"].(string)
				v, err := a.value(field["type"], space, depth+1)
				if err != nil {
					return nil, err
				}
				out[name] = v
			}
			return out, nil
		case "enum":
			a.register(x, space)
			symbols, _ := x["symbols"].([]any)
			i, err := a.long()
			if err != nil || i < 0 || i >= int64(len(symbols)) {
				return nil, errAvro
			}
			return symbols[i], nil
		case "fixed":
			a.register(x, space)
			size, _ := x["size"].(float64)
			_, err := a.take(int64(size))
			return nil, err
		case "array", "map":
			var list []any
			m := map[string]any{}
			for {
				n, err := a.long()
				if err != nil {
					return nil, err
				}
				if n == 0 {
					break
				}
				if n < 0 { // the size of the block in bytes follows
					n = -n
					if _, err := a.long(); err != nil {
						return nil, err
					}
				}
				for range min(n, 100001) {
					if kind == "array" {
						v, err := a.value(x["items"], space, depth+1)
						if err != nil {
							return nil, err
						}
						list = append(list, v)
						continue
					}
					size, err := a.long()
					if err != nil {
						return nil, err
					}
					key, err := a.take(size)
					if err != nil {
						return nil, err
					}
					v, err := a.value(x["values"], space, depth+1)
					if err != nil {
						return nil, err
					}
					m[string(key)] = v
				}
			}
			if kind == "array" {
				return list, nil
			}
			return m, nil
		}
		return a.value(x["type"], space, depth+1)
	case string:
		switch x {
		case "null":
			return nil, nil
		case "boolean":
			b, err := a.take(1)
			if err != nil {
				return nil, err
			}
			return b[0] != 0, nil
		case "int", "long":
			return a.long()
		case "float":
			b, err := a.take(4)
			if err != nil {
				return nil, err
			}
			return finite(float64(math.Float32frombits(binary.LittleEndian.Uint32(b)))), nil
		case "double":
			b, err := a.take(8)
			if err != nil {
				return nil, err
			}
			return finite(math.Float64frombits(binary.LittleEndian.Uint64(b))), nil
		case "bytes", "string":
			n, err := a.long()
			if err != nil {
				return nil, err
			}
			b, err := a.take(n)
			if err != nil || x == "bytes" {
				return nil, err
			}
			return string(b), nil
		}
		if named, ok := a.named[x]; ok {
			return a.value(named, space, depth+1)
		}
		if named, ok := a.named[space+"."+x]; ok {
			return a.value(named, space, depth+1)
		}
	}
	return nil, errAvro
}

// finite keeps a number that JSON can hold.
func finite(f float64) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil
	}
	return f
}
