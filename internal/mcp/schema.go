package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// SchemaFor derives a JSON Schema (draft 2020-12 subset) from a Go type. It
// understands json tags, treats fields without omitempty as required, forbids
// additional properties on structs, and reads descriptions from a
// `jsonschema:"..."` tag. Cyclic or very deep types degrade to {}.
func SchemaFor[T any]() (json.RawMessage, error) {
	var zero T
	t := reflect.TypeOf(&zero).Elem()
	s := schemaOf(t, 0)
	if m, ok := s.(map[string]any); ok && len(m) > 0 {
		m["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	}
	return json.Marshal(s)
}

var (
	timeType = reflect.TypeOf(time.Time{})
	rawType  = reflect.TypeOf(json.RawMessage{})
)

func schemaOf(t reflect.Type, depth int) any {
	if depth > 8 {
		return map[string]any{}
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t {
	case timeType:
		return map[string]any{"type": "string", "format": "date-time"}
	case rawType:
		return map[string]any{}
	}
	switch t.Kind() {
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 && t.Kind() == reflect.Slice {
			return map[string]any{"type": "string", "contentEncoding": "base64"}
		}
		return map[string]any{"type": "array", "items": schemaOf(t.Elem(), depth+1)}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": schemaOf(t.Elem(), depth+1)}
	case reflect.Struct:
		props := map[string]any{}
		var req []string
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" && opts == "" {
				continue
			}
			if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
				if sub, ok := schemaOf(f.Type, depth+1).(map[string]any); ok {
					if sp, ok := sub["properties"].(map[string]any); ok {
						for k, v := range sp {
							props[k] = v
						}
					}
					if sr, ok := sub["required"].([]string); ok {
						req = append(req, sr...)
					}
				}
				continue
			}
			if name == "" {
				name = f.Name
			}
			ps := schemaOf(f.Type, depth+1)
			if m, ok := ps.(map[string]any); ok {
				if d := f.Tag.Get("jsonschema"); d != "" {
					m["description"] = d
				}
			}
			props[name] = ps
			if !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero") && f.Type.Kind() != reflect.Pointer {
				req = append(req, name)
			}
		}
		out := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(req) > 0 {
			slices.Sort(req)
			out["required"] = req
		}
		return out
	}
	return map[string]any{}
}

// ErrSchema is returned for instances that violate a schema. The message
// names the path and keyword only, never a value.
var ErrSchema = errors.New("mcp: value does not satisfy schema")

// ValidateSchema checks an instance against the schema subset the server
// uses for tool input: type, properties, required, additionalProperties,
// items, enum, const, minimum, maximum, minLength, maxLength, pattern,
// minItems, maxItems, allOf, anyOf, oneOf. Unknown keywords and $ref are
// ignored, so a schema that relies on them is enforced only by the tool
// itself.
func ValidateSchema(schema, instance json.RawMessage) error {
	var s any
	if err := json.Unmarshal(schema, &s); err != nil {
		return fmt.Errorf("mcp: bad schema: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(instance)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("%w: not JSON", ErrSchema)
	}
	return validate(s, v, "$", 0)
}

func schemaErr(path, kw string) error {
	return fmt.Errorf("%w: %s violates %s", ErrSchema, path, kw)
}

func validate(s, v any, path string, depth int) error {
	if depth > 64 {
		return schemaErr(path, "depth")
	}
	sm, ok := s.(map[string]any)
	if !ok {
		if b, isb := s.(bool); isb && !b {
			return schemaErr(path, "false")
		}
		return nil
	}
	if t, ok := sm["type"]; ok {
		var types []string
		switch tt := t.(type) {
		case string:
			types = []string{tt}
		case []any:
			for _, x := range tt {
				if xs, ok := x.(string); ok {
					types = append(types, xs)
				}
			}
		}
		match := false
		for _, ty := range types {
			if typeMatches(ty, v) {
				match = true
			}
		}
		if len(types) > 0 && !match {
			return schemaErr(path, "type")
		}
	}
	if e, ok := sm["enum"].([]any); ok {
		found := false
		for _, x := range e {
			if jsonEqual(x, v) {
				found = true
			}
		}
		if !found {
			return schemaErr(path, "enum")
		}
	}
	if c, ok := sm["const"]; ok && !jsonEqual(c, v) {
		return schemaErr(path, "const")
	}
	switch x := v.(type) {
	case json.Number:
		f, _ := x.Float64()
		if mn, ok := num(sm["minimum"]); ok && f < mn {
			return schemaErr(path, "minimum")
		}
		if mx, ok := num(sm["maximum"]); ok && f > mx {
			return schemaErr(path, "maximum")
		}
	case string:
		n := utf8.RuneCountInString(x)
		if mn, ok := num(sm["minLength"]); ok && float64(n) < mn {
			return schemaErr(path, "minLength")
		}
		if mx, ok := num(sm["maxLength"]); ok && float64(n) > mx {
			return schemaErr(path, "maxLength")
		}
		if p, ok := sm["pattern"].(string); ok && len(p) <= 512 {
			re, err := regexp.Compile(p) // RE2: linear time
			if err == nil && !re.MatchString(x) {
				return schemaErr(path, "pattern")
			}
		}
	case []any:
		if mn, ok := num(sm["minItems"]); ok && float64(len(x)) < mn {
			return schemaErr(path, "minItems")
		}
		if mx, ok := num(sm["maxItems"]); ok && float64(len(x)) > mx {
			return schemaErr(path, "maxItems")
		}
		if is, ok := sm["items"]; ok {
			for i, el := range x {
				if err := validate(is, el, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		props, _ := sm["properties"].(map[string]any)
		if req, ok := sm["required"].([]any); ok {
			for _, r := range req {
				if k, ok := r.(string); ok {
					if _, present := x[k]; !present {
						return schemaErr(path+"."+k, "required")
					}
				}
			}
		}
		for k, el := range x {
			if ps, ok := props[k]; ok {
				if err := validate(ps, el, path+"."+k, depth+1); err != nil {
					return err
				}
				continue
			}
			switch ap := sm["additionalProperties"].(type) {
			case bool:
				if !ap {
					return schemaErr(path, "additionalProperties")
				}
			case map[string]any:
				if err := validate(ap, el, path+"."+k, depth+1); err != nil {
					return err
				}
			}
		}
	}
	if all, ok := sm["allOf"].([]any); ok {
		for _, sub := range all {
			if err := validate(sub, v, path, depth+1); err != nil {
				return err
			}
		}
	}
	if anyOf, ok := sm["anyOf"].([]any); ok {
		okAny := false
		for _, sub := range anyOf {
			if validate(sub, v, path, depth+1) == nil {
				okAny = true
				break
			}
		}
		if !okAny {
			return schemaErr(path, "anyOf")
		}
	}
	if oneOf, ok := sm["oneOf"].([]any); ok {
		n := 0
		for _, sub := range oneOf {
			if validate(sub, v, path, depth+1) == nil {
				n++
			}
		}
		if n != 1 {
			return schemaErr(path, "oneOf")
		}
	}
	return nil
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}

func typeMatches(t string, v any) bool {
	switch t {
	case "null":
		return v == nil
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "number":
		_, ok := v.(json.Number)
		return ok
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return false
		}
		if _, err := n.Int64(); err == nil {
			return true
		}
		f, err := n.Float64()
		return err == nil && f == float64(int64(f))
	}
	return true
}

func jsonEqual(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}
