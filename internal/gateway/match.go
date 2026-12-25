package gateway

import (
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ledger remembers, for one task, the values that minimisation withheld, so
// that they cannot reach a model or destination later in the same task by
// being copied into free text. Values live in memory only and expire with the
// task.
type ledger struct {
	mu    sync.Mutex
	tasks map[string]*withheld
	max   int
}

type withheld struct {
	values  map[string]string // folded value to field name
	matcher *matcher
	expires time.Time
}

const (
	maxWithheld   = 2000
	minWithheld   = 4
	taskRetention = time.Hour
)

func newLedger() *ledger { return &ledger{tasks: map[string]*withheld{}, max: 50_000} }

func (l *ledger) add(task, field, value string, until, now time.Time) {
	v := strings.ToLower(strings.TrimSpace(value))
	if utf8.RuneCountInString(v) < minWithheld || isCommon(v) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.tasks[task]
	if t == nil {
		if len(l.tasks) >= l.max {
			for k, x := range l.tasks {
				if now.After(x.expires) {
					delete(l.tasks, k)
				}
			}
		}
		t = &withheld{values: map[string]string{}}
		l.tasks[task] = t
	}
	if until.IsZero() || until.Sub(now) > taskRetention {
		until = now.Add(taskRetention)
	}
	if until.After(t.expires) {
		t.expires = until
	}
	if len(t.values) < maxWithheld {
		if _, ok := t.values[v]; !ok {
			t.values[v] = field
			t.matcher = nil
		}
	}
}

// hit is one withheld value found in outgoing text.
type hit struct {
	start, end int
	field      string
}

func (l *ledger) find(task, text string, now time.Time) []hit {
	l.mu.Lock()
	t := l.tasks[task]
	if t == nil || now.After(t.expires) {
		delete(l.tasks, task)
		l.mu.Unlock()
		return nil
	}
	if t.matcher == nil {
		t.matcher = newMatcher(t.values)
	}
	m := t.matcher
	l.mu.Unlock()
	return m.find(text)
}

// isCommon skips values that appear in ordinary text and would only cause
// false refusals, such as "true" or "shipped".
func isCommon(v string) bool {
	return slices.Contains([]string{"true", "false", "null", "none", "active", "pending", "shipped", "delivered", "unknown", "standard", "email", "phone"}, v)
}

// matcher is an Aho-Corasick automaton over folded bytes. It finds every value
// in one pass over the text.
type matcher struct {
	next  []map[byte]int32
	fail  []int32
	out   [][]int32
	words []string
	field []string
}

func newMatcher(values map[string]string) *matcher {
	m := &matcher{next: []map[byte]int32{{}}, fail: []int32{0}, out: [][]int32{nil}}
	keys := make([]string, 0, len(values))
	for v := range values {
		keys = append(keys, v)
	}
	slices.Sort(keys)
	for i, w := range keys {
		m.words = append(m.words, w)
		m.field = append(m.field, values[w])
		s := int32(0)
		for j := 0; j < len(w); j++ {
			t, ok := m.next[s][w[j]]
			if !ok {
				t = int32(len(m.next))
				m.next = append(m.next, map[byte]int32{})
				m.fail = append(m.fail, 0)
				m.out = append(m.out, nil)
				m.next[s][w[j]] = t
			}
			s = t
		}
		m.out[s] = append(m.out[s], int32(i))
	}
	queue := make([]int32, 0, len(m.next))
	for _, t := range m.next[0] {
		queue = append(queue, t)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for c, t := range m.next[s] {
			f := m.fail[s]
			for f != 0 {
				if _, ok := m.next[f][c]; ok {
					break
				}
				f = m.fail[f]
			}
			if g, ok := m.next[f][c]; ok && g != t {
				m.fail[t] = g
			}
			m.out[t] = append(m.out[t], m.out[m.fail[t]]...)
			queue = append(queue, t)
		}
	}
	return m
}

func (m *matcher) find(text string) []hit {
	folded := strings.ToLower(text)
	if len(folded) != len(text) {
		folded = text // offsets must fit the original; exact case still matches
	}
	var hits []hit
	s := int32(0)
	for i := 0; i < len(folded); i++ {
		c := folded[i]
		for s != 0 {
			if _, ok := m.next[s][c]; ok {
				break
			}
			s = m.fail[s]
		}
		if t, ok := m.next[s][c]; ok {
			s = t
		}
		for _, w := range m.out[s] {
			start := i + 1 - len(m.words[w])
			if wordEdge(folded, start, i+1) {
				hits = append(hits, hit{start, i + 1, m.field[w]})
			}
		}
	}
	return mergeHits(hits)
}

// wordEdge avoids matching inside longer words, so that a withheld "Lind" does
// not hit "Lindau".
func wordEdge(s string, start, end int) bool {
	alnum := func(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 0x80 }
	return (start == 0 || !alnum(s[start-1]) || !alnum(s[start])) && (end == len(s) || !alnum(s[end]) || !alnum(s[end-1]))
}

func mergeHits(h []hit) []hit {
	if len(h) < 2 {
		return h
	}
	slices.SortFunc(h, func(a, b hit) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	out := h[:1]
	for _, x := range h[1:] {
		last := &out[len(out)-1]
		if x.start < last.end {
			last.end = max(last.end, x.end)
			continue
		}
		out = append(out, x)
	}
	return out
}
