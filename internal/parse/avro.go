package parse

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/snappy"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// The Avro reader covers object container files (Avro 1.x) with the codecs
// null, deflate, bzip2, snappy, zstandard and xz. It hands values out while it
// reads. Every length and count comes from the file and is not trusted: nothing
// is allocated from a number before it was compared with a limit, and each
// decoded value costs from a budget, so blocks that claim endless items of no
// size end early.

const (
	avroMaxSchema  = 4 << 20
	avroMaxMeta    = 4096
	avroMaxNesting = 64 // of the schema itself
	avroMaxBlock   = 64 << 20
	avroMaxValues  = 200_000_000
)

var errAvro = errors.New("parse: not a valid Avro file")

type avroKind uint8

const (
	avroNull avroKind = iota
	avroBoolean
	avroInt
	avroLong
	avroFloat
	avroDouble
	avroBytesKind
	avroString
	avroRecord
	avroEnum
	avroArray
	avroMap
	avroUnion
	avroFixed
)

type avroType struct {
	kind    avroKind
	fields  []avroField
	item    *avroType   // array and map
	options []*avroType // union
	symbols []string
	size    int // fixed
	logical string
	scale   int
}

type avroField struct {
	name string
	typ  *avroType
}

var avroPrimitives = map[string]avroKind{"null": avroNull, "boolean": avroBoolean, "int": avroInt, "long": avroLong, "float": avroFloat, "double": avroDouble, "bytes": avroBytesKind, "string": avroString}

// avroSchema compiles a schema. Named types may refer to themselves.
type avroSchema struct {
	named map[string]*avroType
}

func fullName(name, space string) string {
	if strings.Contains(name, ".") || space == "" {
		return name
	}
	return space + "." + name
}

func (s *avroSchema) compile(v any, space string, depth int) (*avroType, error) {
	if depth > avroMaxNesting {
		return nil, errAvro
	}
	switch t := v.(type) {
	case string:
		if k, ok := avroPrimitives[t]; ok {
			return &avroType{kind: k}, nil
		}
		if n := s.named[fullName(t, space)]; n != nil {
			return n, nil
		}
		if n := s.named[t]; n != nil {
			return n, nil
		}
		return nil, errAvro
	case []any:
		u := &avroType{kind: avroUnion}
		for _, o := range t {
			x, err := s.compile(o, space, depth+1)
			if err != nil {
				return nil, err
			}
			u.options = append(u.options, x)
		}
		if len(u.options) == 0 {
			return nil, errAvro
		}
		return u, nil
	case map[string]any:
		return s.complex(t, space, depth)
	}
	return nil, errAvro
}

func (s *avroSchema) complex(m map[string]any, space string, depth int) (*avroType, error) {
	kind, ok := m["type"].(string)
	if !ok { // {"type": {...}} or {"type": [...]}
		return s.compile(m["type"], space, depth+1)
	}
	out := &avroType{}
	if ns, ok := m["namespace"].(string); ok {
		space = ns
	}
	if name, ok := m["name"].(string); ok && (kind == "record" || kind == "error" || kind == "enum" || kind == "fixed") {
		full := fullName(name, space)
		if i := strings.LastIndexByte(full, '.'); i >= 0 {
			space = full[:i]
		}
		s.named[full] = out // before the fields, which may refer to it
	}
	switch kind {
	case "record", "error":
		out.kind = avroRecord
		fields, ok := m["fields"].([]any)
		if !ok {
			return nil, errAvro
		}
		for _, f := range fields {
			fm, ok := f.(map[string]any)
			if !ok {
				return nil, errAvro
			}
			name, _ := fm["name"].(string)
			t, err := s.compile(fm["type"], space, depth+1)
			if err != nil {
				return nil, err
			}
			out.fields = append(out.fields, avroField{name, t})
		}
	case "enum":
		out.kind = avroEnum
		list, _ := m["symbols"].([]any)
		for _, x := range list {
			sym, _ := x.(string)
			out.symbols = append(out.symbols, sym)
		}
	case "array", "map":
		out.kind = avroArray
		key := "items"
		if kind == "map" {
			out.kind, key = avroMap, "values"
		}
		item, err := s.compile(m[key], space, depth+1)
		if err != nil {
			return nil, err
		}
		out.item = item
	case "fixed":
		out.kind = avroFixed
		size, _ := m["size"].(float64)
		if size < 0 || size > 1<<20 || size != math.Trunc(size) {
			return nil, errAvro
		}
		out.size = int(size)
	default:
		x, err := s.compile(kind, space, depth+1)
		if err != nil {
			return nil, err
		}
		*out = *x
	}
	if l, ok := m["logicalType"].(string); ok {
		out.logical = l
		if sc, ok := m["scale"].(float64); ok && sc >= 0 && sc <= 1000 {
			out.scale = int(sc)
		}
	}
	return out, nil
}

// noSize reports whether values of a type take no bytes in the file. A count of
// such values costs the writer nothing, so the reader must not work it off.
func (t *avroType) noSize() bool {
	switch t.kind {
	case avroNull:
		return true
	case avroFixed:
		return t.size == 0
	case avroRecord:
		return !slices.ContainsFunc(t.fields, func(f avroField) bool { return !f.typ.noSize() })
	}
	return false
}

// finite reports whether a value of the type can end. A record that must hold
// itself cannot; one that may hold itself, as a list link does, can.
func (t *avroType) finite(open map[*avroType]bool) bool {
	switch t.kind {
	case avroRecord:
		if open[t] {
			return false
		}
		open[t] = true
		defer delete(open, t)
		return !slices.ContainsFunc(t.fields, func(f avroField) bool { return !f.typ.finite(open) })
	case avroUnion:
		return slices.ContainsFunc(t.options, func(o *avroType) bool { return o.finite(open) })
	}
	return true
}

const avroMaxEmpty = 1 << 20 // values without size that one block may count

// avroSource is one decoded block or the file header.
type avroSource struct {
	*bufio.Reader
}

func (s avroSource) long() (int64, error) {
	var u uint64
	for shift := uint(0); shift < 64; shift += 7 {
		b, err := s.ReadByte()
		if err != nil {
			return 0, err
		}
		if shift == 63 && b > 1 {
			return 0, errAvro
		}
		u |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return int64(u>>1) ^ -int64(u&1), nil //nolint:gosec // zigzag decoding
		}
	}
	return 0, errAvro
}

// count reads the item count of an array or map block. A negative count is
// followed by the size of the block in bytes.
func (s avroSource) count() (int64, error) {
	n, err := s.long()
	if err != nil || n >= 0 {
		return n, err
	}
	if n == math.MinInt64 {
		return 0, errAvro
	}
	size, err := s.long()
	if err == nil && size < 0 {
		err = errAvro
	}
	return -n, err
}

// take reads a value of n bytes and keeps at most limit of them. It grows with
// the data that is really there, not with the length the file claims.
func (s avroSource) take(n, limit int64) (kept []byte, cut bool, err error) {
	if n < 0 {
		return nil, false, errAvro
	}
	if n == 0 {
		return nil, false, nil
	}
	var b bytes.Buffer
	if _, err := io.CopyN(&b, s.Reader, min(n, limit)); err != nil {
		return nil, false, err
	}
	if n > limit {
		if _, err := io.CopyN(io.Discard, s.Reader, n-limit); err != nil {
			return nil, false, err
		}
		cut = true
	}
	return b.Bytes(), cut, nil
}

func (r *run) parseAvro(br *bufio.Reader) error {
	head := avroSource{br}
	magic := make([]byte, 4)
	if _, err := io.ReadFull(br, magic); err != nil || string(magic) != "Obj\x01" {
		r.fail(StatusCorrupt, "corrupt_document", "", "the Avro header could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	meta := map[string][]byte{}
	for seen := int64(0); ; {
		n, err := head.count()
		if seen += n; err != nil || seen > avroMaxMeta || seen < 0 {
			r.fail(StatusCorrupt, "corrupt_document", "", "the Avro header could not be read")
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		if n == 0 {
			break
		}
		for range n {
			kn, err := head.long()
			if err != nil {
				r.fail(StatusCorrupt, "corrupt_document", "", "the Avro header could not be read")
				return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
			}
			k, _, err := head.take(kn, 1024)
			if err != nil {
				r.fail(StatusCorrupt, "corrupt_document", "", "the Avro header could not be read")
				return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
			}
			vn, err := head.long()
			if err != nil {
				r.fail(StatusCorrupt, "corrupt_document", "", "the Avro header could not be read")
				return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
			}
			v, cut, err := head.take(vn, avroMaxSchema)
			if err != nil || cut {
				r.fail(StatusCorrupt, "corrupt_document", "", "the Avro header could not be read")
				return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
			}
			if strings.HasPrefix(string(k), "avro.") {
				meta[string(k)] = v
			}
		}
	}
	var sync, tail [16]byte
	if _, err := io.ReadFull(br, sync[:]); err != nil {
		r.fail(StatusCorrupt, "corrupt_document", "", "the Avro header could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	var raw any
	if err := json.Unmarshal(meta["avro.schema"], &raw); err != nil {
		r.fail(StatusCorrupt, "corrupt_document", "", "the Avro schema could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	typ, err := (&avroSchema{named: map[string]*avroType{}}).compile(raw, "", 0)
	if err != nil || !typ.finite(map[*avroType]bool{}) {
		r.fail(StatusCorrupt, "corrupt_document", "", "the Avro schema could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	codec := string(meta["avro.codec"])
	d := &avroDecoder{r: r}
	var row int64
	defer func() { r.prop("rows", strconv.FormatInt(row, 10)) }()
	for block := 1; ; block++ {
		if err := r.ctxErr(); err != nil {
			return err
		}
		if _, err := br.Peek(1); errors.Is(err, io.EOF) {
			return nil
		}
		count, err := head.long()
		if err != nil || count < 0 {
			r.degrade("corrupt_entry", "records", "the container ended unexpectedly")
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		size, err := head.long()
		if err != nil || size < 0 || size > avroMaxBlock {
			r.degrade("corrupt_entry", "records", "a block has an impossible size")
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		comp := &countingReader{rd: io.LimitReader(br, size)}
		data, closer, err := avroCodec(codec, comp, size)
		if err != nil {
			r.fail(StatusUnsupported, "unsupported_compression", "records", "the compression codec is not supported")
			return nil
		}
		g := r.guard(data, "records", func() int64 { return comp.n })
		src := avroSource{bufio.NewReaderSize(g, 64<<10)}
		if typ.noSize() {
			if count > avroMaxEmpty {
				r.degrade("corrupt_entry", "records", "a block counts more empty records than a file can mean")
				return nil
			}
			row, count = row+count, 0
		}
		for range count {
			row++
			w := &flattener{r: r, row: row, rec: r.nextRecord(), part: "records"}
			if err = d.value(src, w, "", typ, 0); err != nil {
				break
			}
		}
		if closer != nil {
			closer()
		}
		if err != nil {
			if r.halted || r.sinkErr != nil {
				return err
			}
			r.degrade("corrupt_entry", "records", "a record could not be decoded")
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		// Whatever the codec left unread belongs to the block.
		if _, err := io.Copy(io.Discard, comp); err != nil {
			r.degrade("corrupt_entry", "records", "the container ended unexpectedly")
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		if _, err := io.ReadFull(br, tail[:]); err != nil || tail != sync {
			r.degrade("corrupt_entry", "records", "a block does not end with its marker")
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
	}
}

// avroCodec opens a block's decompressor.
func avroCodec(name string, rd io.Reader, size int64) (io.Reader, func(), error) {
	switch name {
	case "", "null":
		return rd, nil, nil
	case "deflate":
		f := flate.NewReader(rd)
		return f, func() { _ = f.Close() }, nil
	case "bzip2":
		return bzip2.NewReader(rd), nil, nil
	case "zstandard":
		z, err := zstd.NewReader(rd, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(256<<20), zstd.WithDecoderMaxWindow(64<<20))
		if err != nil {
			return nil, nil, err
		}
		return safeReader{z}, z.Close, nil
	case "xz":
		return &lazyReader{open: func() (io.Reader, error) {
			var x *xz.Reader
			var err error
			if cerr := catch(func() { x, err = xz.NewReader(rd) }); cerr != nil {
				return nil, cerr
			}
			return safeReader{x}, err
		}}, nil, nil
	case "snappy":
		return &lazyReader{open: func() (io.Reader, error) { return snappyBlock(rd, size) }}, nil, nil
	}
	return nil, nil, errAvro
}

// lazyReader opens a codec at the first read, so that its errors count as a
// damaged block and not as an unknown codec.
type lazyReader struct {
	open func() (io.Reader, error)
	rd   io.Reader
	err  error
}

func (l *lazyReader) Read(p []byte) (int, error) {
	if l.rd == nil && l.err == nil {
		l.rd, l.err = l.open()
	}
	if l.err != nil {
		return 0, l.err
	}
	return l.rd.Read(p)
}

// snappyBlock decodes the raw snappy format followed by a checksum of the
// decompressed data.
func snappyBlock(rd io.Reader, size int64) (io.Reader, error) {
	b, err := io.ReadAll(io.LimitReader(rd, size))
	if err != nil || len(b) < 4 {
		return nil, errAvro
	}
	body := b[:len(b)-4]
	n, err := snappy.DecodedLen(body)
	if err != nil || n > avroMaxBlock || int64(n) > max(int64(len(body))*200, 1<<20) {
		return nil, errAvro
	}
	out, err := snappy.Decode(nil, body)
	if err != nil || crc32.ChecksumIEEE(out) != binary.BigEndian.Uint32(b[len(b)-4:]) {
		return nil, errAvro
	}
	return bytes.NewReader(out), nil
}

// avroDecoder walks values and hands text to a flattener.
type avroDecoder struct {
	r      *run
	values int64
}

func (d *avroDecoder) spend() error {
	if d.values++; d.values > avroMaxValues {
		d.r.degrade("max_segments", "records", "the file holds more values than the reader examines")
		return errAvro
	}
	if d.values&0xfff == 0 {
		return d.r.ctxErr()
	}
	return nil
}

func (d *avroDecoder) value(s avroSource, w *flattener, path string, t *avroType, depth int) error {
	if err := d.spend(); err != nil {
		return err
	}
	if depth > 4*avroMaxNesting {
		return errAvro
	}
	switch t.kind {
	case avroNull:
		return nil
	case avroBoolean:
		_, err := s.ReadByte()
		return err
	case avroInt, avroLong:
		n, err := s.long()
		if err != nil {
			return err
		}
		return w.value(path, avroTime(n, t.logical), depth)
	case avroFloat:
		b, _, err := s.take(4, 4)
		if err != nil {
			return err
		}
		return w.value(path, strconv.FormatFloat(float64(math.Float32frombits(binary.LittleEndian.Uint32(b))), 'g', -1, 32), depth)
	case avroDouble:
		b, _, err := s.take(8, 8)
		if err != nil {
			return err
		}
		return w.value(path, strconv.FormatFloat(math.Float64frombits(binary.LittleEndian.Uint64(b)), 'g', -1, 64), depth)
	case avroString, avroBytesKind:
		n, err := s.long()
		if err != nil {
			return err
		}
		return d.binary(s, w, path, t, n, depth)
	case avroFixed:
		return d.binary(s, w, path, t, int64(t.size), depth)
	case avroEnum:
		n, err := s.long()
		if err != nil {
			return err
		}
		if n < 0 || n >= int64(len(t.symbols)) {
			return errAvro
		}
		return w.value(path, t.symbols[n], depth)
	case avroUnion:
		n, err := s.long()
		if err != nil {
			return err
		}
		if n < 0 || n >= int64(len(t.options)) {
			return errAvro
		}
		return d.value(s, w, path, t.options[n], depth+1)
	case avroRecord:
		for _, f := range t.fields {
			if err := d.value(s, w, joinPath(path, f.name), f.typ, depth+1); err != nil {
				return err
			}
		}
		return nil
	case avroArray, avroMap:
		for {
			n, err := s.count()
			if err != nil || n == 0 {
				return err
			}
			if t.kind == avroArray && t.item.noSize() {
				if n > avroMaxEmpty {
					return errAvro
				}
				continue
			}
			for range n {
				at := path
				if t.kind == avroMap {
					if at, err = d.key(s, w, path, depth); err != nil {
						return err
					}
				}
				if err := d.value(s, w, at, t.item, depth+1); err != nil {
					return err
				}
			}
		}
	}
	return errAvro
}

// key reads a map key. Keys of maps are data as often as they are names.
func (d *avroDecoder) key(s avroSource, w *flattener, path string, depth int) (string, error) {
	n, err := s.long()
	if err != nil {
		return "", err
	}
	b, _, err := s.take(n, 4096)
	if err != nil {
		return "", err
	}
	name, isData := fieldKey(string(b))
	if isData {
		if err := w.value(joinPath(path, name), string(b), depth); err != nil {
			return "", err
		}
	}
	return joinPath(path, name), nil
}

const avroMaxText = 1 << 20

func (d *avroDecoder) binary(s avroSource, w *flattener, path string, t *avroType, n int64, depth int) error {
	b, cut, err := s.take(n, avroMaxText)
	if err != nil {
		return err
	}
	if cut {
		d.r.degrade("max_segment", "records", "a long value was read only in part")
	}
	if t.logical == "decimal" && len(b) > 0 && len(b) <= 64 {
		v := new(big.Int).SetBytes(b)
		if b[0]&0x80 != 0 {
			v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(len(b))*8)) //nolint:gosec // at most 64 bytes
		}
		return w.value(path, decimalText(v, t.scale), depth)
	}
	if t.kind == avroString {
		return w.value(path, string(b), depth)
	}
	return w.value(path, b, depth)
}

func decimalText(v *big.Int, scale int) string {
	s := new(big.Int).Abs(v).String()
	if scale > 0 {
		if len(s) <= scale {
			s = strings.Repeat("0", scale-len(s)+1) + s
		}
		s = s[:len(s)-scale] + "." + s[len(s)-scale:]
	}
	if v.Sign() < 0 {
		s = "-" + s
	}
	return s
}

func avroTime(n int64, logical string) any {
	var t time.Time
	switch logical {
	case "date":
		if n < -1_000_000 || n > 10_000_000 {
			return n
		}
		return time.Unix(0, 0).UTC().AddDate(0, 0, int(n)).Format(time.DateOnly)
	case "timestamp-millis", "local-timestamp-millis":
		t = time.UnixMilli(n)
	case "timestamp-micros", "local-timestamp-micros":
		t = time.UnixMicro(n)
	case "timestamp-nanos", "local-timestamp-nanos":
		t = time.Unix(0, n)
	default:
		return fmt.Sprint(n)
	}
	if y := t.UTC().Year(); y < 0 || y > 9999 {
		return fmt.Sprint(n)
	}
	return t
}
