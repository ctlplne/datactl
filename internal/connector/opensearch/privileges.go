package opensearch

import (
	"regexp"
	"slices"
	"strings"
)

// The actions of datactl.
const (
	aRead   = "read"
	aWrite  = "write"
	aDelete = "delete"
	aAdmin  = "admin"
	aList   = "list"
)

var everyAction = []string{aRead, aWrite, aDelete, aAdmin, aList}

// probes are transport actions that stand for an action of datactl: whoever may
// call one of them may do it.
var probes = []struct {
	action string
	names  []string
}{
	{aRead, []string{"indices:data/read/search", "indices:data/read/get"}},
	{aWrite, []string{"indices:data/write/index", "indices:data/write/update"}},
	{aDelete, []string{"indices:data/write/delete", "indices:admin/delete"}},
	{aAdmin, []string{"indices:admin/settings/update", "indices:admin/aliases", "indices:admin/close"}},
	{aList, []string{"indices:admin/mappings/get", "indices:monitor/stats"}},
}

// elasticIndex are the named index privileges of Elasticsearch. A name that is
// not here and is not a transport action is not understood.
var elasticIndex = map[string][]string{
	"all": everyAction, "read": {aRead}, "read_cross_cluster": {aRead},
	"write": {aWrite, aDelete}, "index": {aWrite}, "create": {aWrite}, "create_doc": {aWrite},
	"delete": {aDelete}, "delete_index": {aDelete}, "manage": {aDelete, aAdmin, aList},
	"view_index_metadata": {aList}, "monitor": {aList}, "manage_ilm": {aAdmin},
	"manage_data_stream_lifecycle": {aAdmin}, "manage_follow_index": {aAdmin}, "manage_leader_index": {aAdmin},
	"create_index": {}, "maintenance": {}, "auto_configure": {}, "none": {},
}

// fromActions says which actions of datactl a pattern of transport actions
// gives.
func fromActions(pattern string) []string {
	var out []string
	re := wildcard(pattern)
	for _, p := range probes {
		if slices.ContainsFunc(p.names, re.MatchString) {
			out = append(out, p.action)
		}
	}
	return out
}

// expand follows action groups to the patterns in them. unknown is a name that
// is neither a group nor a transport action.
func expand(names []string, groups map[string][]string) (patterns []string, unknown bool) {
	seen := map[string]bool{}
	var walk func(n string, depth int)
	walk = func(n string, depth int) {
		if seen[n] || depth > 20 {
			return
		}
		seen[n] = true
		switch members, ok := groups[n]; {
		case ok:
			for _, m := range members {
				walk(m, depth+1)
			}
		case n == "*" || strings.Contains(n, ":"):
			patterns = append(patterns, n)
		default:
			unknown = true
		}
	}
	for _, n := range names {
		walk(n, 0)
	}
	return patterns, unknown
}

// wildcard compiles a pattern in which * stands for any text and ? for one
// character.
func wildcard(pattern string) *regexp.Regexp {
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(strings.ReplaceAll(q, `\*`, ".*"), `\?`, ".")
	return regexp.MustCompile("^(?:" + q + ")$")
}

var variable = regexp.MustCompile(`\$\{[^}]*\}`)

// matcher tells which names an index pattern of a role covers. open says why a
// match is only a possibility.
type matcher struct {
	re   *regexp.Regexp
	open string
}

func (m matcher) matches(name string) bool { return m.re.MatchString(name) }

func indexMatcher(pattern string) matcher {
	const notUnderstood = "the index pattern of the role is not understood, so it may or may not cover this"
	if variable.MatchString(pattern) {
		return matcher{wildcard(variable.ReplaceAllString(pattern, "*")), "only the indices named after who signs in"}
	}
	if len(pattern) > 1 && strings.HasPrefix(pattern, "/") && strings.HasSuffix(pattern, "/") {
		body := pattern[1 : len(pattern)-1]
		// The regular expressions of Lucene have operators that Go has not.
		if !strings.ContainsAny(body, "&~<>@#\"") {
			if re, err := regexp.Compile("^(?:" + body + ")$"); err == nil {
				return matcher{re: re}
			}
		}
		return matcher{wildcard("*"), notUnderstood}
	}
	return matcher{re: wildcard(pattern)}
}
