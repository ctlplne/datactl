package parse

import (
	"bytes"
	"encoding/binary"
	"sort"
	"strings"
	"unicode/utf16"
)

// cfbOf writes a compound file holding the given streams. Keys are paths such
// as "WordDocument" or "VBA/dir"; every path prefix becomes a storage.
// Streams under 4096 bytes use the mini stream, as real files do.
func cfbOf(streams map[string][]byte) []byte {
	type node struct {
		name     string
		typ      byte
		data     []byte
		children []*node
		idx      int
		start    uint32
	}
	root := &node{name: "Root Entry", typ: 5}
	find := func(parent *node, name string) *node {
		for _, c := range parent.children {
			if c.name == name {
				return c
			}
		}
		n := &node{name: name, typ: 1}
		parent.children = append(parent.children, n)
		return n
	}
	paths := make([]string, 0, len(streams))
	for p := range streams {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		parts := strings.Split(p, "/")
		cur := root
		for _, part := range parts[:len(parts)-1] {
			cur = find(cur, part)
		}
		n := find(cur, parts[len(parts)-1])
		n.typ, n.data = 2, streams[p]
	}
	var nodes []*node
	var walk func(n *node)
	walk = func(n *node) {
		n.idx = len(nodes)
		nodes = append(nodes, n)
		sort.Slice(n.children, func(i, j int) bool { return n.children[i].name < n.children[j].name })
		for _, c := range n.children {
			walk(c)
		}
	}
	walk(root)

	const sec = 512
	var miniStream bytes.Buffer
	var miniFat []uint32
	var big []*node
	for _, n := range nodes {
		if n.typ != 2 {
			continue
		}
		if len(n.data) < 4096 {
			if len(n.data) == 0 {
				n.start = 0xFFFFFFFE
				continue
			}
			n.start = uint32(len(miniFat))
			cnt := (len(n.data) + 63) / 64
			for i := 0; i < cnt; i++ {
				if i == cnt-1 {
					miniFat = append(miniFat, 0xFFFFFFFE)
				} else {
					miniFat = append(miniFat, uint32(len(miniFat)+1))
				}
			}
			miniStream.Write(n.data)
			miniStream.Write(make([]byte, cnt*64-len(n.data)))
		} else {
			big = append(big, n)
		}
	}
	nSecs := func(n int) int { return (n + sec - 1) / sec }
	dirSecs := nSecs(len(nodes) * 128)
	miniFatSecs := nSecs(len(miniFat) * 4)
	miniSecs := nSecs(miniStream.Len())
	dataSecs := 0
	for _, n := range big {
		dataSecs += nSecs(len(n.data))
	}
	other := dirSecs + miniFatSecs + miniSecs + dataSecs
	fatSecs := 1
	for (other+fatSecs)*4 > fatSecs*sec {
		fatSecs++
	}
	total := fatSecs + other
	fat := make([]uint32, fatSecs*sec/4)
	for i := range fat {
		fat[i] = 0xFFFFFFFF
	}
	for i := 0; i < fatSecs; i++ {
		fat[i] = 0xFFFFFFFD
	}
	next := fatSecs
	chain := func(count int) uint32 {
		if count == 0 {
			return 0xFFFFFFFE
		}
		start := next
		for i := 0; i < count; i++ {
			if i == count-1 {
				fat[next] = 0xFFFFFFFE
			} else {
				fat[next] = uint32(next + 1)
			}
			next++
		}
		return uint32(start)
	}
	dirStart := chain(dirSecs)
	mfStart := chain(miniFatSecs)
	root.start = chain(miniSecs)
	for _, n := range big {
		n.start = chain(nSecs(len(n.data)))
	}
	out := make([]byte, (total+1)*sec)
	copy(out, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
	le := binary.LittleEndian
	le.PutUint16(out[24:], 0x3E)
	le.PutUint16(out[26:], 3)
	le.PutUint16(out[28:], 0xFFFE)
	le.PutUint16(out[30:], 9)
	le.PutUint16(out[32:], 6)
	le.PutUint32(out[44:], uint32(fatSecs))
	le.PutUint32(out[48:], dirStart)
	le.PutUint32(out[56:], 4096)
	if miniFatSecs > 0 {
		le.PutUint32(out[60:], mfStart)
	} else {
		le.PutUint32(out[60:], 0xFFFFFFFE)
	}
	le.PutUint32(out[64:], uint32(miniFatSecs))
	le.PutUint32(out[68:], 0xFFFFFFFE)
	for i := 0; i < 109; i++ {
		v := uint32(0xFFFFFFFF)
		if i < fatSecs {
			v = uint32(i)
		}
		le.PutUint32(out[76+4*i:], v)
	}
	put := func(sid uint32, b []byte) { copy(out[(int(sid)+1)*sec:], b) }
	for i, f := range fat {
		le.PutUint32(out[sec+4*i:], f) // FAT sectors are 0..fatSecs-1 and contiguous
	}
	d := make([]byte, dirSecs*sec)
	for _, n := range nodes {
		e := d[n.idx*128:]
		u := utf16.Encode([]rune(n.name))
		for i, c := range u {
			le.PutUint16(e[2*i:], c)
		}
		le.PutUint16(e[64:], uint16(2*len(u)+2))
		e[66] = n.typ
		e[67] = 1
		le.PutUint32(e[68:], 0xFFFFFFFF)
		le.PutUint32(e[72:], 0xFFFFFFFF)
		le.PutUint32(e[76:], 0xFFFFFFFF)
		if n.typ == 2 {
			le.PutUint32(e[116:], n.start)
			le.PutUint64(e[120:], uint64(len(n.data)))
		}
		if n.typ == 5 {
			le.PutUint32(e[116:], root.start)
			le.PutUint64(e[120:], uint64(miniStream.Len()))
		}
	}
	for _, n := range nodes {
		for i, c := range n.children {
			if i == 0 {
				le.PutUint32(d[n.idx*128+76:], uint32(c.idx))
			}
			if i+1 < len(n.children) {
				le.PutUint32(d[c.idx*128+72:], uint32(n.children[i+1].idx))
			}
		}
	}
	put(dirStart, d)
	mf := make([]byte, miniFatSecs*sec)
	for i, v := range miniFat {
		le.PutUint32(mf[4*i:], v)
	}
	if miniFatSecs > 0 {
		put(mfStart, mf)
	}
	if miniSecs > 0 {
		put(root.start, miniStream.Bytes())
	}
	for _, n := range big {
		put(n.start, n.data)
	}
	return out
}
