package ai

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/ids"
)

// scrub removes credentials from text that came from outside before any of it
// is stored. A server can put a secret into a description or a default value,
// by mistake or to see where it ends up.
func (s *Service) scrub(ctx context.Context, tenant ids.UUID, b *batch, o *outcome) {
	if s.Engine == nil {
		return
	}
	eng, err := s.Engine(ctx, tenant)
	if err != nil {
		// What cannot be checked is not kept.
		o.worse("failed", "What was found could not be checked for secrets, so it was not kept.")
		b.Seen, b.Edges = nil, nil
		return
	}
	one := func(field, text string) string { return redact(eng, field, text) }
	for i := range b.Seen {
		x := &b.Seen[i]
		x.Name, x.Description = one("name", x.Name), one("description", x.Description)
		if k := one("", x.Key); k != x.Key {
			x.Key, x.Parent = k, one("", x.Parent)
		}
		for j := range x.Facts {
			if x.Facts[j].Attribute != "digest" && x.Facts[j].Attribute != "secret_in_file" {
				x.Facts[j].Value = one(x.Facts[j].Attribute, x.Facts[j].Value)
			}
		}
		if x.Definition != nil {
			var v any
			if json.Unmarshal(x.Definition, &v) == nil {
				raw, err := json.Marshal(walkStrings(v, "", 0, one))
				if err == nil {
					x.Definition = raw
					continue
				}
			}
			x.Definition = []byte("{}")
		}
	}
	for i := range b.Edges {
		b.Edges[i].From, b.Edges[i].To = one("", b.Edges[i].From), one("", b.Edges[i].To)
	}
}

func walkStrings(v any, field string, depth int, f func(field, text string) string) any {
	if depth > 16 {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			out[f("", k)] = walkStrings(x, k, depth+1, f)
		}
		return out
	case []any:
		for i := range t {
			t[i] = walkStrings(t[i], field, depth+1, f)
		}
		return t
	case string:
		return f(field, t)
	}
	return v
}

func redact(eng *classify.Engine, field, text string) string {
	if len(text) < 8 {
		return text
	}
	var cut [][2]int
	for _, m := range eng.Scan(&classify.Input{Text: text, Field: strings.ToLower(field)}) {
		if strings.HasPrefix(m.Class, "credential.") && m.Start >= 0 && m.End <= len(text) && m.Start < m.End {
			cut = append(cut, [2]int{m.Start, m.End})
		}
	}
	if cut == nil {
		return text
	}
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		hidden := false
		for _, c := range cut {
			if i == c[0] {
				out.WriteString("[removed: a credential]")
			}
			hidden = hidden || i >= c[0] && i < c[1]
		}
		if !hidden {
			out.WriteByte(text[i])
		}
	}
	return out.String()
}
