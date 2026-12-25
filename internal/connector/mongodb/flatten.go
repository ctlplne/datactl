package mongodb

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"

	"github.com/ctlplne/datactl/internal/connector"
)

// A document becomes rows of text values addressed by field path.
//
//	customer.addresses[].street   key "street" of every element of the array "addresses"
//	tags[]                        every element of an array of scalars
//	matrix[][]                    arrays of arrays
//
// A key that contains a dot, a bracket or a backslash is written with a
// backslash before that character, so that two different documents never
// share a path. Several values at one path (array elements) are joined with a
// newline in one cell. A path that is absent from a document, a null, and a
// value that is never read as text (binary, encrypted) are nil cells; the
// difference is counted in flatStats.

// Limits that bound the work for one document.
const (
	maxDepth      = 24
	maxLeaves     = 20000
	maxDocText    = 8 << 20
	maxCellText   = 256 << 10
	maxColumns    = 1000
	maxPathLength = 1024
)

// skip says why a value has no text.
type skip uint8

const (
	skipNone skip = iota
	skipNull
	skipBinary
	skipEncrypted
	skipEmpty // an empty document or array, which has no leaf to read
)

// leaf is one scalar of a document.
type leaf struct {
	path string
	typ  string
	text string
	skip skip
}

// flatStats counts what a flattening left out, without a value in sight.
type flatStats struct {
	docs        int64
	leaves      int64
	truncated   int64 // cells cut at the cell limit
	docsCut     int64 // documents whose flattening stopped at a limit
	invalidUTF8 int64 // strings that held bytes that are not UTF-8 and were repaired
	encrypted   int64
	binary      int64
	deep        int64 // subtrees below the depth limit, kept as one text value
}

// flatten visits every scalar of doc. A limit that stops it is counted in
// st.docsCut.
func flatten(doc bson.Raw, st *flatStats, visit func(leaf)) {
	f := &flattener{st: st, visit: visit}
	f.walkDoc(bsoncore.Document(doc), "", 0)
	if f.cut {
		st.docsCut++
	}
}

type flattener struct {
	st     *flatStats
	visit  func(leaf)
	leaves int
	text   int
	cut    bool
}

func escapeKey(k string) string {
	if !strings.ContainsAny(k, `\.[]`) {
		return k
	}
	return strings.NewReplacer(`\`, `\\`, ".", `\.`, "[", `\[`, "]", `\]`).Replace(k)
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return escapeKey(key)
	}
	return prefix + "." + escapeKey(key)
}

func (f *flattener) walkDoc(d bsoncore.Document, prefix string, depth int) {
	elems, err := d.Elements()
	if err != nil {
		f.cut = true
		return
	}
	if len(elems) == 0 && prefix != "" {
		f.emit(leaf{path: prefix, typ: "document", skip: skipEmpty})
		return
	}
	for _, e := range elems {
		if f.cut {
			return
		}
		f.value(joinPath(prefix, e.Key()), e.Value(), depth)
	}
}

func (f *flattener) walkArray(a bsoncore.Array, path string, depth int) {
	vals, err := bsoncore.Document(a).Elements()
	if err != nil {
		f.cut = true
		return
	}
	if len(vals) == 0 {
		f.emit(leaf{path: path, typ: "array", skip: skipEmpty})
		return
	}
	for _, e := range vals {
		if f.cut {
			return
		}
		f.value(path+"[]", e.Value(), depth)
	}
}

func (f *flattener) value(path string, v bsoncore.Value, depth int) {
	if len(path) > maxPathLength {
		f.cut = true
		return
	}
	switch v.Type {
	case bsoncore.TypeEmbeddedDocument:
		if depth >= maxDepth {
			f.deepText(path, v)
			return
		}
		f.walkDoc(v.Document(), path, depth+1)
	case bsoncore.TypeArray:
		if depth >= maxDepth {
			f.deepText(path, v)
			return
		}
		f.walkArray(v.Array(), path, depth+1)
	default:
		f.emit(scalar(path, v, f.st))
	}
}

// deepText keeps a subtree below the depth limit as one text value, so that
// nothing in it is lost to the classifier.
func (f *flattener) deepText(path string, v bsoncore.Value) {
	f.st.deep++
	rv := bson.RawValue{Type: bson.Type(v.Type), Value: v.Data}
	f.emit(leaf{path: path, typ: "document", text: f.clip(rv.String())})
}

func (f *flattener) clip(s string) string {
	if !utf8.ValidString(s) {
		f.st.invalidUTF8++
		s = strings.ToValidUTF8(s, "�")
	}
	if len(s) > maxCellText {
		f.st.truncated++
		s = strings.ToValidUTF8(s[:maxCellText], "")
	}
	return s
}

func (f *flattener) emit(l leaf) {
	f.leaves++
	f.st.leaves++
	f.text += len(l.text)
	if f.leaves > maxLeaves || f.text > maxDocText {
		f.cut = true
		return
	}
	switch l.skip {
	case skipEncrypted:
		f.st.encrypted++
	case skipBinary:
		f.st.binary++
	}
	f.visit(l)
}

func scalar(path string, v bsoncore.Value, st *flatStats) leaf {
	l := leaf{path: path}
	switch v.Type {
	case bsoncore.TypeString:
		s, _ := v.StringValueOK()
		l.typ, l.text = "string", s
	case bsoncore.TypeInt32:
		l.typ, l.text = "int", strconv.FormatInt(int64(v.Int32()), 10)
	case bsoncore.TypeInt64:
		l.typ, l.text = "long", strconv.FormatInt(v.Int64(), 10)
	case bsoncore.TypeDouble:
		d := v.Double()
		l.typ = "double"
		switch {
		case math.IsNaN(d):
			l.text = "NaN"
		case math.IsInf(d, 0):
			l.text = "Infinity"
		default:
			l.text = strconv.FormatFloat(d, 'g', -1, 64)
		}
	case bsoncore.TypeDecimal128:
		h, lo := v.Decimal128()
		l.typ, l.text = "decimal", bson.NewDecimal128(h, lo).String()
	case bsoncore.TypeBoolean:
		l.typ, l.text = "bool", strconv.FormatBool(v.Boolean())
	case bsoncore.TypeDateTime:
		l.typ, l.text = "date", time.UnixMilli(v.DateTime()).UTC().Format(time.RFC3339Nano)
	case bsoncore.TypeObjectID:
		oid := v.ObjectID()
		l.typ, l.text = "objectId", fmt.Sprintf("%x", oid[:])
	case bsoncore.TypeNull, bsoncore.TypeUndefined:
		l.typ, l.skip = "null", skipNull
	case bsoncore.TypeBinary:
		sub, data := v.Binary()
		switch {
		case sub == bson.TypeBinaryEncrypted:
			l.typ, l.skip = "encrypted", skipEncrypted
		case sub == bson.TypeBinaryUUID && len(data) == 16:
			l.typ, l.text = "uuid", fmt.Sprintf("%x-%x-%x-%x-%x", data[0:4], data[4:6], data[6:8], data[8:10], data[10:16])
		default:
			l.typ, l.skip = "binary", skipBinary
		}
	case bsoncore.TypeRegex:
		p, o := v.Regex()
		l.typ, l.text = "regex", "/"+p+"/"+o
	case bsoncore.TypeTimestamp:
		t, i := v.Timestamp()
		l.typ, l.text = "timestamp", fmt.Sprintf("%d:%d", t, i)
	case bsoncore.TypeJavaScript:
		l.typ, l.text = "javascript", v.JavaScript()
	case bsoncore.TypeCodeWithScope:
		code, _ := v.CodeWithScope()
		l.typ, l.text = "javascript", code
	case bsoncore.TypeSymbol:
		l.typ, l.text = "symbol", v.Symbol()
	case bsoncore.TypeMinKey:
		l.typ, l.text = "minKey", "MinKey"
	case bsoncore.TypeMaxKey:
		l.typ, l.text = "maxKey", "MaxKey"
	case bsoncore.TypeDBPointer:
		l.typ, l.skip = "dbPointer", skipBinary
	default:
		l.typ, l.skip = "unknown", skipBinary
	}
	if l.skip == skipNone {
		if !utf8.ValidString(l.text) {
			st.invalidUTF8++
			l.text = strings.ToValidUTF8(l.text, "�")
		}
		if len(l.text) > maxCellText {
			st.truncated++
			l.text = strings.ToValidUTF8(l.text[:maxCellText], "")
		}
	}
	return l
}

// schema accumulates the paths seen in a set of documents.
type schema struct {
	docs  int64
	paths map[string]*pathInfo
}

type pathInfo struct {
	types   map[string]bool
	present int64 // documents that have the path
	nulls   bool
}

func newSchema() *schema { return &schema{paths: map[string]*pathInfo{}} }

func (s *schema) add(doc bson.Raw) {
	s.docs++
	var st flatStats
	seen := map[string]bool{}
	flatten(doc, &st, func(l leaf) {
		p := s.paths[l.path]
		if p == nil {
			if len(s.paths) >= 4*maxColumns {
				return // a document that invents keys cannot grow the schema without bound
			}
			p = &pathInfo{types: map[string]bool{}}
			s.paths[l.path] = p
		}
		p.types[l.typ] = true
		if l.skip == skipNull {
			p.nulls = true
		}
		if !seen[l.path] {
			seen[l.path] = true
			p.present++
		}
	})
}

// columns returns the schema as columns in path order, and the number of paths
// that did not fit.
func (s *schema) columns() (cols []connector.Column, dropped int) {
	names := make([]string, 0, len(s.paths))
	for p := range s.paths {
		names = append(names, p)
	}
	if len(names) > maxColumns {
		// keep the paths most documents have; ties by name
		sort.Slice(names, func(i, j int) bool {
			a, b := s.paths[names[i]], s.paths[names[j]]
			if a.present != b.present {
				return a.present > b.present
			}
			return names[i] < names[j]
		})
		dropped = len(names) - maxColumns
		names = names[:maxColumns]
	}
	slices.Sort(names)
	for _, n := range names {
		p := s.paths[n]
		ts := make([]string, 0, len(p.types))
		for t := range p.types {
			ts = append(ts, t)
		}
		slices.Sort(ts)
		c := connector.Column{Name: n, Type: strings.Join(ts, "|"), Nullable: p.nulls || p.present < s.docs}
		switch {
		case len(ts) == 1 && ts[0] == "encrypted":
			c.Masked = "encrypted by the application; the ciphertext is never read"
		case slices.Contains(ts, "encrypted"):
			c.Masked = "some values are encrypted by the application; their ciphertext is never read"
		case len(ts) == 1 && (ts[0] == "binary" || ts[0] == "dbPointer"):
			c.Masked = "binary; not read as text"
		}
		cols = append(cols, c)
	}
	return cols, dropped
}
