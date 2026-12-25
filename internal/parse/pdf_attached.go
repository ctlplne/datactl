package parse

import (
	"bytes"
	"fmt"
	"slices"
)

// attached reads the files that travel inside a document, such as the data file
// of an electronic invoice, and the data of an XFA form, whose pages show
// something else than what it holds. It looks at every object instead of the
// lists that a reader program shows, because a file that no list names is in
// the document all the same.
func (d *pdfDoc) attached() error {
	if form := d.dictOf(d.dictOf(d.trailer["Root"])["AcroForm"]); form != nil {
		if err := d.formData(form["XFA"]); err != nil {
			return err
		}
	}
	if !d.mentions("/EF") {
		return nil
	}
	nums := make([]int, 0, len(d.offsets)+len(d.inStm))
	for n := range d.offsets {
		nums = append(nums, n)
	}
	for n := range d.inStm {
		if _, twice := d.offsets[n]; !twice {
			nums = append(nums, n)
		}
	}
	slices.Sort(nums)
	seen := map[*pdfStream]bool{}
	for _, n := range nums {
		if err := d.r.ctxErr(); err != nil {
			return err
		}
		if err := d.files(d.get(n), 0, seen); err != nil {
			return err
		}
	}
	return nil
}

// mentions reports whether a name occurs in the file or in its packed objects.
func (d *pdfDoc) mentions(name string) bool {
	if bytes.Contains(d.data, []byte(name)) {
		return true
	}
	packed := map[int]bool{}
	for _, ref := range d.inStm {
		if !packed[ref.stm] {
			packed[ref.stm] = true
			if bytes.Contains(d.stmData(ref.stm), []byte(name)) {
				return true
			}
		}
	}
	return false
}

// files finds file specifications in one object. References lead to objects
// that have their own turn.
func (d *pdfDoc) files(v any, depth int, seen map[*pdfStream]bool) error {
	if depth > 6 {
		return nil
	}
	if st, ok := v.(*pdfStream); ok {
		v = st.dict
	}
	switch t := v.(type) {
	case pdfArr:
		for _, x := range t {
			if err := d.files(x, depth+1, seen); err != nil {
				return err
			}
		}
	case pdfDict:
		if ef := d.dictOf(t["EF"]); ef != nil {
			if err := d.file(t, ef, seen); err != nil {
				return err
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if k == "EF" {
				continue
			}
			if err := d.files(t[k], depth+1, seen); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *pdfDoc) file(spec, ef pdfDict, seen map[*pdfStream]bool) error {
	name := ""
	for _, k := range []string{"UF", "F", "Unix", "Mac", "DOS"} {
		if s, ok := d.res(spec[k]).(pdfStr); ok && name == "" {
			name = pdfTextString(s)
		}
	}
	name = orDefault(name, "attached file")
	for _, k := range []string{"UF", "F", "Unix", "Mac", "DOS"} {
		st, ok := d.res(ef[k]).(*pdfStream)
		if !ok || seen[st] {
			continue
		}
		seen[st] = true
		if err := d.r.entry(name); err != nil {
			return err
		}
		data, ok := d.decode(st, name)
		if !ok {
			d.r.degrade("unsupported_filter", name, "an attached file uses an unsupported filter")
			continue
		}
		if err := d.r.nested(name, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

// formData reads an XFA form: one stream, or names and streams in turns.
func (d *pdfDoc) formData(v any) error {
	v = d.res(v)
	parts := pdfArr{v}
	if list, ok := v.(pdfArr); ok {
		parts = list
	}
	for i, p := range parts {
		st, ok := d.res(p).(*pdfStream)
		if !ok {
			continue
		}
		name := fmt.Sprintf("form part %d.xml", i+1)
		if err := d.r.entry(name); err != nil {
			return err
		}
		data, ok := d.decode(st, name)
		if !ok {
			d.r.degrade("unsupported_filter", name, "the data of the form uses an unsupported filter")
			continue
		}
		if len(bytes.TrimSpace(data)) == 0 {
			continue
		}
		if err := d.r.nested(name, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
