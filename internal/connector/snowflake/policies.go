package snowflake

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// policies are the masking and row access policies and the tags of the
// account. When they cannot be read, every answer about masking is unknown.
type policies struct {
	known bool
	// by the key of database, schema and table
	rowAccess map[string]string
	masked    map[string]map[string]string // table key -> column -> policy
	maskTags  map[string]string            // tag key -> policy
	// tags by the key of what carries them: database, schema, table or
	// column, each with its domain
	tags map[string]map[string]string // object key -> tag key -> value
}

func key(parts ...string) string { return strings.Join(parts, "\x00") }

func upperWords(s string) string {
	return strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(s)), " ", "_")
}

func (s *session) loadPolicies(ctx context.Context) (*policies, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policies != nil {
		return s.policies, nil
	}
	p := &policies{known: true, rowAccess: map[string]string{}, masked: map[string]map[string]string{}, maskTags: map[string]string{}, tags: map[string]map[string]string{}}
	err := s.all(ctx, statement{sql: qPolicyReference}, func(r row) error {
		kind := upperWords(r.str("policy_kind"))
		name := objectPath(r.str("policy_db"), r.str("policy_schema"), r.str("policy_name"))
		table := key(r.str("ref_database_name"), r.str("ref_schema_name"), r.str("ref_entity_name"))
		switch {
		case upperWords(r.str("ref_entity_domain")) == "TAG":
			// A masking policy on a tag. The page does not say whether the tag
			// is named by the reference or by the tag columns, so both count.
			if strings.Contains(kind, "MASKING") {
				p.maskTags[key(r.str("ref_database_name"), r.str("ref_schema_name"), r.str("ref_entity_name"))] = name
				if r.str("tag_name") != "" {
					p.maskTags[key(r.str("tag_database"), r.str("tag_schema"), r.str("tag_name"))] = name
				}
			}
		case strings.Contains(kind, "ROW_ACCESS"):
			p.rowAccess[table] = name
		case strings.Contains(kind, "MASKING") && r.str("ref_column_name") != "":
			if p.masked[table] == nil {
				p.masked[table] = map[string]string{}
			}
			p.masked[table][r.str("ref_column_name")] = name
		}
		return nil
	})
	if err == nil {
		err = s.all(ctx, statement{sql: qTagReferences}, func(r row) error {
			tag := key(r.str("tag_database"), r.str("tag_schema"), r.str("tag_name"))
			var on string
			switch upperWords(r.str("domain")) {
			case "DATABASE":
				on = key("database", r.str("object_name"))
			case "SCHEMA":
				on = key("schema", r.str("object_database"), r.str("object_name"))
			case "TABLE", "VIEW", "MATERIALIZED_VIEW", "EXTERNAL_TABLE":
				on = key("table", r.str("object_database"), r.str("object_schema"), r.str("object_name"))
			case "COLUMN":
				on = key("column", r.str("object_database"), r.str("object_schema"), r.str("object_name"), r.str("column_name"))
			default:
				return nil
			}
			if p.tags[on] == nil {
				p.tags[on] = map[string]string{}
			}
			p.tags[on][tag] = r.str("tag_value")
			return nil
		})
	}
	switch {
	case errors.Is(err, connector.ErrDenied), errors.Is(err, connector.ErrIncomplete):
		p = &policies{}
	case err != nil:
		return nil, err
	}
	s.policies = p
	return p, nil
}

// mask names the masking policy that may hide the values of a column, or "".
// A policy that is set on a tag masks every column that carries the tag,
// directly or through its table, schema or database. The data type of the
// policy is not compared, so a column can be reported as masked when it is not.
func (p *policies) mask(db, schema, table, column string) string {
	if m := p.masked[key(db, schema, table)][column]; m != "" {
		return m
	}
	for _, on := range []string{key("column", db, schema, table, column), key("table", db, schema, table), key("schema", db, schema), key("database", db)} {
		var found []string
		for tag := range p.tags[on] {
			if m := p.maskTags[tag]; m != "" {
				found = append(found, m)
			}
		}
		if len(found) > 0 {
			return slices.Min(found)
		}
	}
	return ""
}

// tagText lists the tags of an object for its attributes.
func (p *policies) tagText(on string) string {
	var out []string
	for tag, v := range p.tags[on] {
		parts := strings.Split(tag, "\x00")
		out = append(out, parts[len(parts)-1]+"="+v)
	}
	slices.Sort(out)
	s := strings.Join(out, ", ")
	if len(s) > 500 {
		s = strings.ToValidUTF8(s[:500], "")
	}
	return s
}
