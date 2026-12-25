package connector

import (
	"path"
	"strings"
)

// Match reports whether an object path is in scope and, when it is not, the
// pattern that excluded it. Paths use forward slashes without a leading slash.
func (s Scope) Match(p string) (bool, string) {
	p = strings.Trim(p, "/")
	for _, ex := range s.Exclude {
		if matchPath(ex, p) {
			return false, ex
		}
	}
	if len(s.Include) == 0 {
		return true, ""
	}
	for _, in := range s.Include {
		if matchPath(in, p) {
			return true, ""
		}
	}
	return false, "not included"
}

// MayContain reports whether a container path could hold objects in scope, so
// that a listing can skip whole branches safely.
func (s Scope) MayContain(container string) bool {
	container = strings.Trim(container, "/")
	for _, ex := range s.Exclude {
		if strings.HasSuffix(ex, "/**") && matchPath(ex, path.Join(container, "x")) && matchPath(strings.TrimSuffix(ex, "/**"), container) {
			return false
		}
	}
	if len(s.Include) == 0 || container == "" {
		return true
	}
	cs := strings.Split(container, "/")
	for _, in := range s.Include {
		is := strings.Split(strings.Trim(in, "/"), "/")
		ok := true
		for i, c := range cs {
			if i >= len(is) {
				ok = matchPath(strings.Join(is, "/"), container) // include names an ancestor
				break
			}
			if is[i] == "**" {
				break
			}
			if m, _ := path.Match(is[i], c); !m {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// matchPath matches a glob where * covers one path element and ** covers any
// number. A pattern without wildcards also covers everything below it.
func matchPath(pattern, p string) bool {
	pattern = strings.Trim(pattern, "/")
	if pattern == "**" || pattern == p {
		return true
	}
	if !strings.ContainsAny(pattern, "*?[") {
		return strings.HasPrefix(p, pattern+"/")
	}
	return matchParts(strings.Split(pattern, "/"), strings.Split(p, "/"))
}

func matchParts(pat, parts []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			if len(pat) == 1 {
				return true
			}
			for i := range parts {
				if matchParts(pat[1:], parts[i:]) {
					return true
				}
			}
			return matchParts(pat[1:], nil)
		}
		if len(parts) == 0 {
			return false
		}
		if ok, err := path.Match(pat[0], parts[0]); err != nil || !ok {
			return false
		}
		pat, parts = pat[1:], parts[1:]
	}
	return len(parts) == 0
}
