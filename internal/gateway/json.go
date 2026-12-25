package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// node is a JSON value that keeps member order and number text, so that a
// request the policy does not touch reaches the upstream with the same
// meaning and shape.
type node struct {
	kind nodeKind
	text string // string value, or literal text of a number, bool or null
	keys []string
	kids []*node
}

type nodeKind uint8

const (
	kindString nodeKind = iota
	kindLiteral
	kindArray
	kindObject
)

const maxJSONDepth = 64

var errJSON = errors.New("gateway: the body is not valid JSON")

func parseJSON(b []byte) (*node, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	n, err := parseNode(dec, 0)
	if err != nil {
		return nil, errJSON
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errJSON
	}
	return n, nil
}

func parseNode(dec *json.Decoder, depth int) (*node, error) {
	if depth > maxJSONDepth {
		return nil, errJSON
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '{' {
			n := &node{kind: kindObject}
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key := k.(string)
				if seen[key] {
					// Two values for one key can be read differently by the
					// inspector and the upstream. Refuse the ambiguity.
					return nil, errJSON
				}
				seen[key] = true
				v, err := parseNode(dec, depth+1)
				if err != nil {
					return nil, err
				}
				n.keys = append(n.keys, key)
				n.kids = append(n.kids, v)
			}
			_, err := dec.Token()
			return n, err
		}
		n := &node{kind: kindArray}
		for dec.More() {
			v, err := parseNode(dec, depth+1)
			if err != nil {
				return nil, err
			}
			n.kids = append(n.kids, v)
		}
		_, err := dec.Token()
		return n, err
	case string:
		return &node{kind: kindString, text: t}, nil
	case json.Number:
		return &node{kind: kindLiteral, text: t.String()}, nil
	case bool:
		if t {
			return &node{kind: kindLiteral, text: "true"}, nil
		}
		return &node{kind: kindLiteral, text: "false"}, nil
	case nil:
		return &node{kind: kindLiteral, text: "null"}, nil
	}
	return nil, errJSON
}

func str(s string) *node { return &node{kind: kindString, text: s} }

func (n *node) encode() []byte {
	var b bytes.Buffer
	n.write(&b)
	return b.Bytes()
}

func (n *node) write(b *bytes.Buffer) {
	switch n.kind {
	case kindLiteral:
		b.WriteString(n.text)
	case kindString:
		writeJSONString(b, n.text)
	case kindArray:
		b.WriteByte('[')
		for i, k := range n.kids {
			if i > 0 {
				b.WriteByte(',')
			}
			k.write(b)
		}
		b.WriteByte(']')
	case kindObject:
		b.WriteByte('{')
		for i, k := range n.kids {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSONString(b, n.keys[i])
			b.WriteByte(':')
			k.write(b)
		}
		b.WriteByte('}')
	}
}

func writeJSONString(b *bytes.Buffer, s string) {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	b.Truncate(b.Len() - 1)
}

// get returns a member of an object, or nil.
func (n *node) get(key string) *node {
	if n == nil || n.kind != kindObject {
		return nil
	}
	for i, k := range n.keys {
		if k == key {
			return n.kids[i]
		}
	}
	return nil
}

// set replaces or appends a member.
func (n *node) set(key string, v *node) {
	for i, k := range n.keys {
		if k == key {
			n.kids[i] = v
			return
		}
	}
	n.keys = append(n.keys, key)
	n.kids = append(n.kids, v)
}

func (n *node) remove(key string) {
	for i, k := range n.keys {
		if k == key {
			n.keys = append(n.keys[:i:i], n.keys[i+1:]...)
			n.kids = append(n.kids[:i:i], n.kids[i+1:]...)
			return
		}
	}
}

func (n *node) str() string {
	if n == nil || n.kind != kindString {
		return ""
	}
	return n.text
}

// embedded parses a string that holds a JSON object or array, which is how
// tools usually return records to a model.
func embedded(s string) *node {
	t := strings.TrimSpace(s)
	if len(t) < 2 || t[0] != '{' && t[0] != '[' {
		return nil
	}
	n, err := parseJSON([]byte(t))
	if err != nil {
		return nil
	}
	return n
}
