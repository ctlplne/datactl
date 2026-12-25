package saml

import (
	"bytes"
	"slices"
	"sort"
	"strings"
)

// canonical writes the exclusive canonical form (without comments) of the
// subtree at root. The element skip, with everything inside it, is left out,
// which is the enveloped signature transform. prefixes is the
// InclusiveNamespaces prefix list.
func canonical(root, skip *node, prefixes []string) []byte {
	var b bytes.Buffer
	render(&b, root, skip, prefixes, map[string]string{})
	return b.Bytes()
}

func render(b *bytes.Buffer, n, skip *node, inclusive []string, rendered map[string]string) {
	if n == skip {
		return
	}
	// Namespaces that this element or its attributes use, and the ones the
	// signer asked to keep.
	use := map[string]bool{n.prefix: true}
	for _, a := range n.attrs {
		if a.prefix != "" && a.prefix != "xml" {
			use[a.prefix] = true
		}
	}
	for _, p := range inclusive {
		if p == "#default" {
			p = ""
		}
		use[p] = true
	}
	var prefs []string
	for p := range use {
		prefs = append(prefs, p)
	}
	sort.Strings(prefs)
	next := rendered
	type decl struct{ prefix, uri string }
	var decls []decl
	for _, p := range prefs {
		uri, ok := n.lookup(p)
		if !ok {
			continue
		}
		have, was := rendered[p]
		switch {
		case p == "" && uri == "":
			if was && have != "" {
				decls = append(decls, decl{"", ""})
			}
		case !was || have != uri:
			decls = append(decls, decl{p, uri})
		}
	}
	if len(decls) > 0 {
		next = make(map[string]string, len(rendered)+len(decls))
		for k, v := range rendered {
			next[k] = v
		}
		for _, d := range decls {
			next[d.prefix] = d.uri
		}
	}
	b.WriteByte('<')
	b.WriteString(qname(n.prefix, n.local))
	for _, d := range decls { // the default namespace sorts first because "" < any prefix
		if d.prefix == "" {
			b.WriteString(` xmlns="` + escapeAttr(d.uri) + `"`)
		} else {
			b.WriteString(` xmlns:` + d.prefix + `="` + escapeAttr(d.uri) + `"`)
		}
	}
	attrs := slices.Clone(n.attrs)
	sort.Slice(attrs, func(i, j int) bool {
		if attrs[i].space != attrs[j].space {
			return attrs[i].space < attrs[j].space
		}
		return attrs[i].local < attrs[j].local
	})
	for _, a := range attrs {
		b.WriteString(" " + qname(a.prefix, a.local) + `="` + escapeAttr(a.value) + `"`)
	}
	b.WriteByte('>')
	for _, k := range n.kids {
		switch v := k.(type) {
		case string:
			b.WriteString(escapeText(v))
		case *node:
			render(b, v, skip, inclusive, next)
		}
	}
	b.WriteString("</" + qname(n.prefix, n.local) + ">")
}

func qname(prefix, local string) string {
	if prefix == "" {
		return local
	}
	return prefix + ":" + local
}

var (
	textEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")
	attrEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", "\"", "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;")
)

func escapeText(s string) string { return textEscaper.Replace(s) }
func escapeAttr(s string) string { return attrEscaper.Replace(s) }
