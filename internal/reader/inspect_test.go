package reader

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/parse"
)

type oneTable struct {
	connector.Session
	values []string
}

func (s oneTable) ReadTable(_ context.Context, _ connector.Ref, _ connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	for i, v := range s.values {
		if err := emit(connector.Row{Number: int64(i + 1), Values: []*string{&v}}); err != nil {
			return connector.ReadStats{}, err
		}
	}
	return connector.ReadStats{Rows: int64(len(s.values)), Complete: true}, nil
}

// TestJSONInATableIsReadWithoutAParser: values of a column are read where the
// rows are, and a field inside them is found under its own path.
func TestJSONInATableIsReadWithoutAParser(t *testing.T) {
	var values []string
	for range 50 {
		values = append(values, `{"contact":{"email":"ann.lee@people.example"}}`)
	}
	// Broken, too deep, or not JSON at all: each is classified as text.
	values = append(values, `{"contact":`+strings.Repeat(`{"a":`, 20)+`"x"`+strings.Repeat("}", 21), `{bob.ray@people.example}`, `{"email": "cy.moss@people.example",`+"}")
	look := Inspector{Engine: classify.NewEngine(classify.Options{Detectors: detect.Builtin()}), Limits: parse.DefaultLimits(),
		Parse: func(context.Context, string, io.Reader, parse.Limits, parse.Sink) (parse.Result, error) {
			t.Fatal("a parser was asked for a value of a column")
			return parse.Result{}, nil
		}}
	found, err := look.Inspect(context.Background(), oneTable{values: values}, "full", Item{ID: "x", Name: "people", Columns: []connector.Column{{Name: "doc"}}})
	if err != nil || found.State != "complete" {
		t.Fatal(found.State, err)
	}
	fields := map[string]int64{}
	for _, f := range found.Report.Findings {
		if f.Class == "personal.email" {
			fields[f.Field] = f.Occurrences
		}
	}
	if fields["doc.contact.email"] != 50 || fields["doc"] == 0 || found.Detail["nested_values"] != int64(50) {
		var names []string
		for k := range fields {
			names = append(names, k)
		}
		slices.Sort(names)
		t.Errorf("addresses by field %v (%v), nested values %v", fields, names, found.Detail["nested_values"])
	}
}
