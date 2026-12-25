package saml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Limits on a document from a provider. A response that exceeds one is refused
// before anything in it is used.
const (
	maxDepth    = 40
	maxElements = 4000
	maxAttrs    = 40
	maxText     = 64 << 10
)

const (
	nsXML   = "http://www.w3.org/XML/1998/namespace"
	nsXMLNS = "http://www.w3.org/2000/xmlns/"
)

type attr struct {
	prefix, local, space, value string
}

// node is an element with its content in document order. Comments are not
// representable: a document that holds one is refused, because a comment inside
// a name or a value is how identities have been forged before.
type node struct {
	prefix, local, space string
	attrs                []attr
	decls                map[string]string // namespaces declared on this element, "" for the default
	kids                 []any             // *node or string
	parent               *node
}

func (n *node) lookup(prefix string) (string, bool) {
	if prefix == "xml" {
		return nsXML, true
	}
	for e := n; e != nil; e = e.parent {
		if u, ok := e.decls[prefix]; ok {
			return u, true
		}
	}
	return "", prefix == "" // an undeclared default namespace is no namespace
}

func (n *node) attr(local string) string {
	for _, a := range n.attrs {
		if a.local == local && a.space == "" {
			return a.value
		}
	}
	return ""
}

func (n *node) is(space, local string) bool { return n.space == space && n.local == local }

func (n *node) elements() []*node {
	var out []*node
	for _, k := range n.kids {
		if e, ok := k.(*node); ok {
			out = append(out, e)
		}
	}
	return out
}

func (n *node) child(space, local string) *node {
	for _, e := range n.elements() {
		if e.is(space, local) {
			return e
		}
	}
	return nil
}

func (n *node) childrenNamed(space, local string) []*node {
	var out []*node
	for _, e := range n.elements() {
		if e.is(space, local) {
			out = append(out, e)
		}
	}
	return out
}

// text is all character data directly inside the element.
func (n *node) text() string {
	var b strings.Builder
	for _, k := range n.kids {
		if s, ok := k.(string); ok {
			b.WriteString(s)
		}
	}
	return b.String()
}

// walk visits every element of the subtree.
func (n *node) walk(fn func(*node)) {
	fn(n)
	for _, e := range n.elements() {
		e.walk(fn)
	}
}

// parse reads a document into a tree. Document type declarations, processing
// instructions other than the XML declaration, comments, unknown entities and
// unbound prefixes are refused; encoding/xml itself expands only the five
// predefined entities and character references.
func parse(data []byte) (*node, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	var root, cur *node
	count := 0
	for {
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fail("xml_invalid", "the document is not well-formed XML")
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, fail("xml_forbidden", "a document type declaration is not accepted")
		case xml.Comment:
			return nil, fail("xml_forbidden", "comments are not accepted")
		case xml.ProcInst:
			if t.Target != "xml" || root != nil {
				return nil, fail("xml_forbidden", "processing instructions are not accepted")
			}
		case xml.StartElement:
			count++
			if count > maxElements {
				return nil, fail("xml_too_large", "the document has too many elements")
			}
			if len(t.Attr) > maxAttrs {
				return nil, fail("xml_too_large", "an element has too many attributes")
			}
			n := &node{prefix: t.Name.Space, local: t.Name.Local, parent: cur}
			var plain []xml.Attr
			for _, a := range t.Attr {
				switch {
				case a.Name.Space == "" && a.Name.Local == "xmlns":
					if n.decls == nil {
						n.decls = map[string]string{}
					}
					n.decls[""] = a.Value
				case a.Name.Space == "xmlns":
					if n.decls == nil {
						n.decls = map[string]string{}
					}
					if a.Value == "" || a.Name.Local == "xml" || a.Name.Local == "xmlns" {
						return nil, fail("xml_invalid", "a namespace declaration is not allowed")
					}
					n.decls[a.Name.Local] = a.Value
				default:
					plain = append(plain, a)
				}
			}
			var ok bool
			if n.space, ok = n.lookup(n.prefix); !ok {
				return nil, fail("xml_invalid", "an element uses a namespace prefix that is not declared")
			}
			for _, a := range plain {
				x := attr{prefix: a.Name.Space, local: a.Name.Local, value: strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(a.Value)}
				if x.prefix != "" {
					if x.space, ok = n.lookup(x.prefix); !ok {
						return nil, fail("xml_invalid", "an attribute uses a namespace prefix that is not declared")
					}
				}
				if slices.ContainsFunc(n.attrs, func(o attr) bool { return o.space == x.space && o.local == x.local }) {
					return nil, fail("xml_invalid", "an attribute occurs twice")
				}
				n.attrs = append(n.attrs, x)
			}
			if cur == nil {
				if root != nil {
					return nil, fail("xml_invalid", "the document has more than one root element")
				}
				root = n
			} else {
				cur.kids = append(cur.kids, n)
			}
			cur = n
			if depth(cur) > maxDepth {
				return nil, fail("xml_too_large", "the document is nested too deeply")
			}
		case xml.EndElement:
			if cur == nil || cur.prefix != t.Name.Space || cur.local != t.Name.Local {
				return nil, fail("xml_invalid", "an end tag does not match its start tag")
			}
			cur = cur.parent
		case xml.CharData:
			if cur == nil {
				if len(bytes.TrimSpace(t)) > 0 {
					return nil, fail("xml_invalid", "text outside the root element")
				}
				continue
			}
			if len(t) > maxText {
				return nil, fail("xml_too_large", "a text node is too large")
			}
			if last := len(cur.kids) - 1; last >= 0 {
				if s, ok := cur.kids[last].(string); ok { // CDATA next to text is one text for canonical form
					cur.kids[last] = s + string(t)
					continue
				}
			}
			cur.kids = append(cur.kids, string(t))
		}
	}
	if root == nil || cur != nil {
		return nil, fail("xml_invalid", "the document is incomplete")
	}
	return root, nil
}

func depth(n *node) int {
	d := 0
	for ; n != nil; n = n.parent {
		d++
	}
	return d
}

// Error is a failure whose code is stable and whose text never holds the
// contents of the document.
type Error struct{ Code, Detail string }

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func fail(code, format string, a ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}
