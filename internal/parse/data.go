package parse

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hamba/avro/v2"
	"github.com/hamba/avro/v2/ocf"
	"github.com/parquet-go/parquet-go"
)

// --- Parquet -------------------------------------------------------------------------

func pathField(path []string) string {
	field := ""
	for _, p := range path {
		field = joinPath(field, p)
	}
	return field
}

func printable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}

func (r *run) parseParquet(br *bufio.Reader) error {
	data := r.loadBytes(br, "")
	if r.status != "" || len(data) == 0 {
		return nil
	}
	var f *parquet.File
	var err error
	if cerr := catch(func() {
		f, err = parquet.OpenFile(bytes.NewReader(data), int64(len(data)),
			parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true), parquet.ReadBufferSize(256<<10))
	}); cerr != nil || err != nil {
		r.fail(StatusCorrupt, "corrupt_document", "", "the Parquet footer could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	schema := f.Schema()
	columns := schema.Columns()
	if len(columns) > 4096 {
		r.degrade("max_columns", "schema", "columns beyond the limit were skipped")
		columns = columns[:4096]
	}
	keys := make([]string, len(columns))
	for i, c := range columns {
		keys[i] = pathField(c)
		if err := r.emit(Segment{Kind: KindHeader, Field: keys[i], Text: strings.Join(c, "."), Loc: Location{Part: "schema"}}); err != nil {
			return err
		}
	}
	r.prop("rows", strconv.FormatInt(f.NumRows(), 10))
	meta := f.Metadata()
	var row int64
	for gi, rg := range f.RowGroups() {
		part := fmt.Sprintf("row group %d", gi+1)
		if err := r.entry(part); err != nil {
			return err
		}
		// A row group that claims to expand beyond the limits is not read:
		// the page decoder would allocate what the footer claims.
		if gi < len(meta.RowGroups) {
			var comp, unc int64
			for _, c := range meta.RowGroups[gi].Columns {
				comp += c.MetaData.TotalCompressedSize
				unc += c.MetaData.TotalUncompressedSize
			}
			if unc > ratioGrace && unc/max(comp, 1) > r.lim.MaxRatio {
				r.degrade("max_ratio", part, "declared decompression ratio exceeds the limit")
				continue
			}
			if unc > r.lim.MaxExtractedBytes-r.used {
				r.degrade("max_extracted_bytes", part, "row group larger than the remaining budget")
				continue
			}
		}
		if err := r.parquetRows(rg, keys, part, &row); err != nil {
			return err
		}
	}
	return nil
}

func (r *run) parquetRows(rg parquet.RowGroup, keys []string, part string, row *int64) (err error) {
	rows := rg.Rows()
	defer rows.Close()
	buf := make([]parquet.Row, 64)
	for {
		if err := r.ctxErr(); err != nil {
			return err
		}
		var n int
		var rerr error
		if cerr := catch(func() { n, rerr = rows.ReadRows(buf) }); cerr != nil {
			r.degrade("corrupt_entry", part, "the row group could not be read to the end")
			return nil
		}
		for _, rw := range buf[:n] {
			*row++
			id := r.nextRecord()
			for _, v := range rw {
				if v.IsNull() {
					continue
				}
				col := v.Column()
				if col < 0 || col >= len(keys) {
					continue
				}
				var text string
				switch v.Kind() {
				case parquet.ByteArray, parquet.FixedLenByteArray:
					if b := v.ByteArray(); printable(b) {
						text = string(b)
					}
				case parquet.Boolean, parquet.Int96:
				default:
					text = v.String()
				}
				if text == "" {
					continue
				}
				if err := r.emit(Segment{Kind: KindCell, Field: keys[col], Text: text, Record: id, Loc: Location{Part: part, Row: *row}}); err != nil {
					return err
				}
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				r.degrade("corrupt_entry", part, "the row group could not be read to the end")
			}
			return nil
		}
		if n == 0 {
			return nil
		}
	}
}

// --- Avro ----------------------------------------------------------------------------

func (r *run) parseAvro(br *bufio.Reader) error {
	cfg := avro.Config{MaxByteSliceSize: 1 << 20, MaxSliceAllocSize: 64 << 20}.Freeze()
	var dec *ocf.Decoder
	var derr error
	if err := catch(func() { dec, derr = ocf.NewDecoder(safeReader{br}, ocf.WithDecoderConfig(cfg)) }); err != nil || derr != nil {
		r.fail(StatusCorrupt, "corrupt_document", "", "the Avro header could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	var row int64
	for {
		if err := r.ctxErr(); err != nil {
			return err
		}
		var v any
		var more bool
		var decErr error
		if err := catch(func() {
			if more = dec.HasNext(); more {
				decErr = dec.Decode(&v)
			}
		}); err != nil {
			r.degrade("corrupt_entry", "records", "the container could not be read to the end")
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		if !more {
			break
		}
		if decErr != nil {
			r.degrade("corrupt_entry", "records", "a record could not be decoded")
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		row++
		w := &flattener{r: r, row: row, rec: r.nextRecord(), part: "records"}
		if err := w.value("", v, 0); err != nil {
			return err
		}
	}
	if err := dec.Error(); err != nil && !errors.Is(err, io.EOF) {
		if errors.Is(err, errLimit) || errors.Is(err, errHalt) || r.ctx.Err() != nil {
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		r.degrade("corrupt_entry", "records", "the container ended unexpectedly")
	}
	r.prop("rows", strconv.FormatInt(row, 10))
	return nil
}

// flattener turns nested Go values into dotted-path cell segments.
type flattener struct {
	r      *run
	row    int64
	rec    int64
	part   string
	warned bool
}

func (w *flattener) value(path string, v any, depth int) error {
	if depth > w.r.lim.MaxDepth {
		if !w.warned {
			w.r.degrade("max_depth", w.part, "nesting deeper than the limit was skipped")
			w.warned = true
		}
		return nil
	}
	text := ""
	switch t := v.(type) {
	case nil, bool:
		return nil
	case string:
		text = t
	case []byte:
		if printable(t) {
			text = string(t)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := w.value(joinPath(path, k), t[k], depth+1); err != nil {
				return err
			}
		}
		return nil
	case []any:
		for _, e := range t {
			if err := w.value(path, e, depth+1); err != nil {
				return err
			}
		}
		return nil
	case time.Time:
		text = t.UTC().Format(time.RFC3339Nano)
	case time.Duration:
		text = t.String()
	case *big.Rat:
		text = t.FloatString(6)
	default:
		text = fmt.Sprint(t)
	}
	if text == "" {
		return nil
	}
	return w.r.emit(Segment{Kind: KindCell, Field: path, Text: text, Record: w.rec, Loc: Location{Part: w.part, Row: w.row}})
}
