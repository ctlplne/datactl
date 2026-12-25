package load

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/docfmt"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// writer produces the text of one document. It puts every wanted class in at
// least once and the values of no other judged class.
type writer struct {
	r      *synth.Rand
	wanted []string
	used   int
}

var words = strings.Fields(`the quarterly review of our regional programme covers delivery quality budget progress open
questions and the plan for the coming months teams meet weekly to compare estimates with actual results and record what
changed warehouse schedules supplier terms training material product notes meeting minutes roadmap milestones risks and
follow up actions are kept together so that everybody works from the same page before decisions are taken about next
steps priorities staffing tooling travel equipment support coverage release timing and customer feedback`)

func (w *writer) sentence() string {
	n := w.r.Range(7, 16)
	out := make([]string, n)
	for i := range out {
		out[i] = words[w.r.Intn(len(words))]
	}
	s := strings.Join(out, " ")
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// value writes one value of a class and the name of the field that holds it.
func (w *writer) value(class string) (field, value string) {
	switch class {
	case "personal.email":
		return "email", synth.Email(w.r, synth.Intl(w.r), "people.example")
	case "personal.phone":
		return "phone", synth.Phone(w.r, synth.Pick(w.r, synth.Regions), w.r.Intn(2))
	case "personal.gov_id.us_ssn":
		v := synth.SSN(w.r)
		return "social security number", v[:3] + "-" + v[3:5] + "-" + v[5:]
	case "payment.pan":
		return "card number", synth.PAN(w.r, synth.Pick(w.r, []string{"visa", "mastercard"}))
	default:
		return "IBAN", synth.IBAN(w.r, synth.Pick(w.r, []string{"DE", "FR", "GB", "NL"}))
	}
}

func (w *writer) labelled() string {
	class := w.wanted[w.used%len(w.wanted)]
	w.used++
	field, v := w.value(class)
	return fmt.Sprintf("Customer %s: %s", field, v)
}

// lines returns about n bytes of prose. With wanted classes, every class
// appears at least once, and one line in forty holds a value.
func (w *writer) lines(n int) []string {
	var out []string
	for size := 0; size < n; {
		s := w.sentence()
		if len(w.wanted) > 0 && w.r.Chance(1, 40) {
			s = w.labelled()
		}
		out = append(out, s)
		size += len(s) + 1
	}
	for range w.wanted {
		out = append(out, w.labelled())
	}
	return out
}

func (w *writer) columns() []string {
	cols := []string{"reference", "note"}
	for _, c := range w.wanted {
		field, _ := w.value(c)
		cols = append(cols, field)
	}
	return cols
}

func (w *writer) record(k int) []string {
	row := []string{fmt.Sprintf("R-%06d", k), w.sentence()}
	for _, c := range w.wanted {
		_, v := w.value(c)
		row = append(row, v)
	}
	return row
}

func (w *writer) csv(n int) []byte {
	var b strings.Builder
	b.WriteString(strings.Join(w.columns(), ",") + "\n")
	for k := 0; b.Len() < n || k < 3; k++ {
		b.WriteString(strings.Join(w.record(k), ",") + "\n")
	}
	return []byte(b.String())
}

func (w *writer) json(title string, n int) []byte {
	cols := w.columns()
	var rows []map[string]string
	for size, k := 0, 0; size < n || k < 3; k++ {
		m := map[string]string{}
		for i, v := range w.record(k) {
			m[strings.ReplaceAll(cols[i], " ", "_")] = v
			size += len(v) + 16
		}
		rows = append(rows, m)
	}
	b, err := json.Marshal(map[string]any{"title": title, "records": rows})
	if err != nil {
		panic(err) // strings always marshal
	}
	return b
}

func (w *writer) mail(title string, n int) []byte {
	from, to := "noreply@company.example", "team@company.example"
	head := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: Wed, 01 Oct 2025 09:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n", from, to, title)
	return []byte(head + strings.Join(w.lines(n), "\r\n") + "\r\n")
}

func (w *writer) xlsx(n int) []byte {
	text := func(row []string) []docfmt.Cell {
		out := make([]docfmt.Cell, len(row))
		for i, v := range row {
			out[i] = docfmt.T(v)
		}
		return out
	}
	rows := [][]docfmt.Cell{text(w.columns())}
	for size, k := 0, 0; size < n || k < 3; k++ {
		r := w.record(k)
		for _, v := range r {
			size += len(v)
		}
		rows = append(rows, text(r))
	}
	return docfmt.XLSX("Records", rows)
}
