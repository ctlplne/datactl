package awsaccount

import (
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector/s3"
)

func fields(s string) []string { return strings.Fields(s) }
func lower(s string) string    { return strings.ToLower(s) }

// prefixMatch says whether the pattern, with its wildcards * and ?, can match
// a text that begins with prefix, and whether it matches every such text.
func prefixMatch(pattern, prefix string) (some, every bool) {
	// states are the positions in the pattern that the text read so far allows.
	states := map[int]bool{}
	var add func(int)
	add = func(i int) {
		if states[i] {
			return
		}
		states[i] = true
		if i < len(pattern) && pattern[i] == '*' {
			add(i + 1)
		}
	}
	add(0)
	for k := 0; k < len(prefix) && len(states) > 0; k++ {
		old := states
		states = map[int]bool{}
		for i := range old {
			switch {
			case i >= len(pattern):
			case pattern[i] == '*':
				add(i)
			case pattern[i] == '?' || pattern[i] == prefix[k]:
				add(i + 1)
			}
		}
	}
	for i := range states {
		some = true
		if i < len(pattern) && strings.Trim(pattern[i:], "*") == "" {
			every = true
		}
	}
	return some, every
}

// matched is what a list of action patterns names of the actions on a kind of
// store.
type matched struct {
	classes []string
	// foreign: the actions name another kind of resource than the store.
	foreign map[string][]string // service to classes
}

func (m *matched) add(set *[]string, classes ...string) {
	for _, c := range classes {
		if !slices.Contains(*set, c) {
			*set = append(*set, c)
		}
	}
	slices.Sort(*set)
}

// classesFor returns what the action patterns of a statement give on a kind of
// store other than a bucket. negate is NotAction: everything that is not named.
func classesFor(kind string, patterns []string, negate bool) matched {
	list := storeActions[kind]
	m := matched{foreign: map[string][]string{}}
	prefixes := map[string]bool{}
	named := map[string]bool{}
	for a := range list {
		service, _, _ := strings.Cut(a, ":")
		prefixes[service] = true
	}
	var unlisted []string
	for _, p := range patterns {
		p = lower(p)
		wild := strings.ContainsAny(p, "*?")
		known := false
		for a := range list {
			if s3.Glob(p, a) {
				named[a], known = true, true
			}
		}
		service, verb, ok := strings.Cut(p, ":")
		if !known && !wild && ok && prefixes[service] {
			// Named and not listed: judged by the verb, never dropped.
			unlisted = append(unlisted, s3.VerbClass(verb))
		}
	}
	give := func(a string) {
		service, _, _ := strings.Cut(a, ":")
		if otherResources[service] {
			s := m.foreign[service]
			m.add(&s, list[a]...)
			m.foreign[service] = s
			return
		}
		m.add(&m.classes, list[a]...)
	}
	for a := range list {
		if named[a] != negate {
			give(a)
		}
	}
	if !negate {
		m.add(&m.classes, unlisted...)
	}
	return m
}

// onStore is what one statement gives on one store.
type onStore struct {
	classes []string
	notes   []string // limits that keep the answer open
}

// partly is the note of a denial that does not take away every action of a
// class. It keeps the answer open instead of removing the access.
const partly = "denies only some of these actions"

// evaluate applies the actions and resources of one statement to one store, as
// an identity policy of the given account. It returns nothing when the
// statement does not apply. A Deny can return two results: the classes that it
// takes away and the classes of which it takes only a part.
func evaluate(st s3.Statement, account string, f found) []onStore {
	out := apply(st, f)
	if len(out.classes) == 0 {
		return nil
	}
	if st.Condition != "" {
		out.notes = append(out.notes, st.Condition)
	}
	if st.Effect != "Deny" {
		if f.account != account {
			out.notes = append(out.notes, "the resource policy in account "+f.account+" has to allow this too")
		}
		return []onStore{out}
	}
	var all, some onStore
	for _, c := range out.classes {
		if deniesWhole(st, f, c) {
			all.classes = append(all.classes, c)
		} else {
			some.classes = append(some.classes, c)
		}
	}
	var results []onStore
	if len(all.classes) > 0 {
		if st.Condition != "" {
			all.notes = []string{st.Condition}
		}
		results = append(results, all)
	}
	if len(some.classes) > 0 {
		some.notes = append(out.notes, partly)
		results = append(results, some)
	}
	return results
}

// deniesWhole reports that a statement names every action of a class on every
// part of a store.
func deniesWhole(st s3.Statement, f found, class string) bool {
	named := func(action string) bool {
		if len(st.NotActions) > 0 {
			return !slices.ContainsFunc(st.NotActions, func(p string) bool { return s3.Glob(lower(p), action) })
		}
		return slices.ContainsFunc(st.Actions, func(p string) bool { return s3.Glob(lower(p), action) })
	}
	covers := func(prefixed bool) bool {
		touches := func(r string) bool {
			if !prefixed {
				return s3.Glob(r, f.id)
			}
			_, every := prefixMatch(r, f.id+"/")
			return every
		}
		if len(st.NotResources) > 0 {
			return !slices.ContainsFunc(st.NotResources, func(n string) bool {
				some, _ := prefixMatch(n, f.id)
				return some
			})
		}
		return slices.ContainsFunc(st.Resources, touches)
	}
	if f.kind == "s3_bucket" {
		for _, objects := range []bool{false, true} {
			for a, c := range s3.Actions(objects) {
				if c == class && (!named(a) || !covers(objects)) {
					return false
				}
			}
		}
		return true
	}
	for a, classes := range storeActions[f.kind] {
		service, _, _ := strings.Cut(a, ":")
		if slices.Contains(classes, class) && !otherResources[service] && !named(a) {
			return false
		}
	}
	return covers(false)
}

// apply finds the classes of a statement on a store, and what limits them.
func apply(st s3.Statement, f found) onStore {
	// A statement about another ARN of the store is about the store.
	for _, alias := range f.also {
		names := func(id string) func(string) bool {
			return func(r string) bool { some, _ := prefixMatch(r, id); return some }
		}
		if slices.ContainsFunc(st.Resources, names(alias)) && !slices.ContainsFunc(st.Resources, names(f.id)) {
			f.id = alias
		}
	}
	negate := len(st.NotActions) > 0
	patterns := st.Actions
	if negate {
		patterns = st.NotActions
	}
	var out onStore
	add := func(classes []string, note string) {
		if len(classes) == 0 {
			return
		}
		var m matched
		m.add(&out.classes, classes...)
		if note != "" && !slices.Contains(out.notes, note) {
			out.notes = append(out.notes, note)
		}
	}
	resources := st.Resources
	var excluded []string
	if len(st.NotResources) > 0 {
		resources = []string{"*"}
		for _, n := range st.NotResources {
			// A store that is excluded as a whole is not touched. One that is
			// excluded in part keeps the answer open.
			if s3.Glob(n, f.id) {
				if _, every := prefixMatch(n, f.id+"/"); every || f.kind != "s3_bucket" {
					return onStore{}
				}
			}
			if some, _ := prefixMatch(n, f.id); some {
				excluded = append(excluded, "not for the resources "+n)
			}
		}
	}
	for _, r := range resources {
		if f.kind == "s3_bucket" {
			if s3.Glob(r, f.id) {
				add(s3.ActionClasses(patterns, negate, false), "")
			}
			some, every := prefixMatch(r, f.id+"/")
			if some {
				note := ""
				if !every {
					note = "only for the objects " + r
				}
				add(s3.ActionClasses(patterns, negate, true), note)
			}
			continue
		}
		m := classesFor(f.kind, patterns, negate)
		if s3.Glob(r, f.id) {
			add(m.classes, "")
		} else if some, _ := prefixMatch(r, f.id+"/"); some {
			add(m.classes, "only for the part "+r)
		}
		for service, classes := range m.foreign {
			// The resource of these actions is not the store. A pattern for any
			// resource of that service in the account may mean this store.
			prefix := "arn:aws:" + service + ":" + f.region + ":" + f.account + ":"
			if service == "ebs" {
				prefix = "arn:aws:ec2:" + f.region + "::snapshot/"
			}
			if r == "*" {
				add(classes, "")
			} else if some, _ := prefixMatch(r, prefix); some {
				add(classes, "only for the resources "+r)
			}
		}
	}
	if len(out.classes) > 0 {
		out.notes = append(out.notes, excluded...)
	}
	return out
}

// appliesEverywhere reports a statement that names every resource.
func appliesEverywhere(st s3.Statement) bool {
	return len(st.NotResources) == 0 && slices.Contains(st.Resources, "*")
}
