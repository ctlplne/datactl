package redis

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/connector"
)

func dbID(n int) string { return "rds:db:" + strconv.Itoa(n) }

func collID(db int, typ, pattern string) string {
	return fmt.Sprintf("rds:%d:%s:%s", db, typ, pattern)
}

func collPath(db int, typ, pattern string) string {
	return fmt.Sprintf("db%d/%s#%s", db, pattern, typ)
}

// keyspace returns the number of keys of every database that has any.
func (s *session) keyspace(ctx context.Context) (map[int]int64, error) {
	r, err := s.one(ctx, 0, "INFO", "keyspace")
	if err != nil {
		return nil, classify(err)
	}
	out := map[int]int64{}
	for _, l := range strings.Split(r.str, "\r\n") {
		name, rest, ok := strings.Cut(l, ":")
		if !ok || !strings.HasPrefix(name, "db") {
			continue
		}
		n, err := strconv.Atoi(name[2:])
		if err != nil {
			continue
		}
		for _, kv := range strings.Split(rest, ",") {
			if v, ok := strings.CutPrefix(kv, "keys="); ok {
				out[n], _ = strconv.ParseInt(v, 10, 64)
			}
		}
	}
	return out, nil
}

// databaseList returns the databases to look at.
func (s *session) databaseList(ctx context.Context) ([]int, map[int]int64, error) {
	ks, err := s.keyspace(ctx)
	if err != nil {
		return nil, nil, err
	}
	var out []int
	if s.st.all {
		for n := range ks {
			out = append(out, n)
		}
		if len(out) == 0 {
			out = []int{0}
		}
	} else {
		out = slices.Clone(s.st.databases)
	}
	sort.Ints(out)
	return slices.Compact(out), ks, nil
}

type group struct {
	typ, pattern string
	keys         int64
	withTTL      int64
	reps         []string // up to repKeys keys, kept in memory only
}

const repKeys = 20

type scanned struct {
	groups  map[string]*group
	keys    int64
	dbsize  int64
	partial bool
}

// scanGroups scans a database and groups its keys.
func (s *session) scanGroups(ctx context.Context, db int) (*scanned, error) {
	info, err := s.loadInfo(ctx)
	if err != nil {
		return nil, err
	}
	_ = info
	size, err := s.one(ctx, db, "DBSIZE")
	if err != nil {
		return nil, classify(err)
	}
	out := &scanned{groups: map[string]*group{}, dbsize: size.int()}
	m := newMerger(s.st.delimiters)
	type seenKey struct {
		pattern, typ string
		ttl          bool
		key          string
	}
	var all []seenKey
	cursor := "0"
	for {
		r, err := s.one(ctx, db, "SCAN", cursor, "COUNT", "500")
		if err != nil {
			return nil, classify(err)
		}
		if len(r.arr) != 2 {
			return nil, newErr(ErrServer, nil, "SCAN returned an unexpected reply")
		}
		cursor = r.arr[0].str
		keys := r.arr[1].arr
		if len(keys) > 0 {
			cmds := make([][]string, 0, 2*len(keys))
			for _, k := range keys {
				cmds = append(cmds, []string{"TYPE", k.str}, []string{"PTTL", k.str})
			}
			rs, err := s.do(ctx, db, cmds...)
			if err != nil {
				return nil, err
			}
			for i, k := range keys {
				typ, ttl := rs[2*i].str, rs[2*i+1].n
				if rs[2*i].kind != '+' || typ == "none" {
					continue // gone since SCAN returned it
				}
				p := patternOf(k.str, s.st.delimiters)
				m.add(p)
				all = append(all, seenKey{pattern: p, typ: typ, ttl: ttl > 0, key: k.str})
			}
			out.keys += int64(len(keys))
		}
		if cursor == "0" {
			break
		}
		if out.keys >= int64(s.st.discover) {
			out.partial = true
			break
		}
	}
	for _, k := range all {
		p := m.final(k.pattern)
		id := k.typ + "\x00" + p
		g := out.groups[id]
		if g == nil {
			g = &group{typ: k.typ, pattern: p}
			out.groups[id] = g
		}
		g.keys++
		if k.ttl {
			g.withTTL++
		}
		if len(g.reps) < repKeys {
			g.reps = append(g.reps, k.key)
		}
	}
	return out, nil
}

// columns reads the representative keys of a group for its column names.
func (s *session) columns(ctx context.Context, db int, g *group) ([]connector.Column, error) {
	cols := []connector.Column{{Name: "key", Type: "string"}}
	names := map[string]bool{}
	switch g.typ {
	case "string":
		cols = append(cols, connector.Column{Name: "value", Type: "string", Nullable: true})
	case "list":
		cols = append(cols, connector.Column{Name: "element[]", Type: "string", Nullable: true})
	case "set", "zset":
		cols = append(cols, connector.Column{Name: "member[]", Type: "string", Nullable: true})
	case "ReJSON-RL":
		cols = append(cols, connector.Column{Name: "json", Type: "json", Nullable: true})
	case "hash", "stream":
		for _, k := range g.reps {
			var fields []string
			var err error
			if g.typ == "hash" {
				fields, err = s.hashFields(ctx, db, k, 100)
			} else {
				fields, err = s.streamFields(ctx, db, k, 20)
			}
			if err != nil {
				return nil, err
			}
			for _, f := range fields {
				if utf8.ValidString(f) && !names[f] && len(names) < 200 {
					names[f] = true
				}
			}
		}
		sorted := make([]string, 0, len(names))
		for n := range names {
			sorted = append(sorted, n)
		}
		slices.Sort(sorted)
		for _, n := range sorted {
			cols = append(cols, connector.Column{Name: "field:" + n, Type: "string", Nullable: true})
		}
	default:
		return nil, nil
	}
	return cols, nil
}

func (s *session) hashFields(ctx context.Context, db int, key string, limit int) ([]string, error) {
	var out []string
	cursor := "0"
	for {
		r, err := s.one(ctx, db, "HSCAN", key, cursor, "COUNT", "100")
		if err != nil {
			return nil, classify(err)
		}
		if len(r.arr) != 2 {
			return out, nil
		}
		cursor = r.arr[0].str
		for i := 0; i+1 < len(r.arr[1].arr); i += 2 {
			out = append(out, r.arr[1].arr[i].str)
		}
		if cursor == "0" || len(out) >= limit {
			return out, nil
		}
	}
}

func (s *session) streamFields(ctx context.Context, db int, key string, limit int) ([]string, error) {
	r, err := s.one(ctx, db, "XRANGE", key, "-", "+", "COUNT", strconv.Itoa(limit))
	if err != nil {
		return nil, classify(err)
	}
	var out []string
	for _, e := range r.arr {
		if len(e.arr) == 2 {
			for i := 0; i < len(e.arr[1].arr); i += 2 {
				out = append(out, e.arr[1].arr[i].str)
			}
		}
	}
	return out, nil
}

// Discover emits databases and key-pattern collections.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	after := -1
	if cur != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(cur, "db"))
		if err != nil || !strings.HasPrefix(cur, "db") {
			return fmt.Errorf("redis: the listing cursor is not recognised; start a new listing")
		}
		after = n
	}
	h, err := s.loadInfo(ctx)
	if err != nil {
		return err
	}
	dbs, ks, err := s.databaseList(ctx)
	if err != nil {
		return err
	}
	for _, n := range dbs {
		if n <= after || !scope.MayContain("db"+strconv.Itoa(n)) {
			continue
		}
		if h.mode == "cluster" && n != 0 {
			continue
		}
		dbo := connector.Object{Ref: connector.Ref{Namespace: "db" + strconv.Itoa(n), ID: dbID(n), Path: "db" + strconv.Itoa(n)}, Kind: "database", Name: "db" + strconv.Itoa(n),
			Rows: ks[n], State: connector.StatePresent, Attributes: map[string]string{"product": h.product, "mode": h.mode, "keys": strconv.FormatInt(ks[n], 10)}}
		if h.mode == "cluster" {
			dbo.Attributes["cluster"] = "only the node that is connected to is read; the other masters hold other slots"
		}
		sc, err := s.scanGroups(ctx, n)
		if err != nil {
			if KindOf(err) == ErrPermission {
				dbo.State, dbo.StateNote = connector.StateDenied, "the account may not run SELECT, SCAN, TYPE or PTTL here"
				if err := emit(dbo); err != nil {
					return err
				}
				continue
			}
			return err
		}
		if sc.dbsize == 0 {
			dbo.Attributes["empty"] = "true"
		}
		if err := emit(dbo); err != nil {
			return err
		}
		gs := make([]*group, 0, len(sc.groups))
		for _, g := range sc.groups {
			gs = append(gs, g)
		}
		sort.Slice(gs, func(i, j int) bool {
			return collPath(n, gs[i].typ, gs[i].pattern) < collPath(n, gs[j].typ, gs[j].pattern)
		})
		for _, g := range gs {
			path := collPath(n, g.typ, g.pattern)
			if ok, why := scope.Match(path); !ok {
				if why == "not included" {
					continue
				}
				if err := emit(connector.Object{Ref: connector.Ref{Namespace: dbo.Name, ID: collID(n, g.typ, g.pattern), Path: path}, Parent: dbo.Ref.ID, Kind: "collection", Name: g.pattern + " (" + g.typ + ")",
					State: connector.StateExcluded, StateNote: "excluded by the pattern " + why}); err != nil {
					return err
				}
				continue
			}
			o := connector.Object{Ref: connector.Ref{Namespace: dbo.Name, ID: collID(n, g.typ, g.pattern), Path: path}, Parent: dbo.Ref.ID, Kind: "collection", Name: g.pattern + " (" + g.typ + ")",
				State: connector.StatePresent, Attributes: map[string]string{"type": g.typ, "key_pattern": g.pattern, "sampled_keys": strconv.FormatInt(g.keys, 10),
					"keys_scanned": strconv.FormatInt(sc.keys, 10), "db_keys": strconv.FormatInt(sc.dbsize, 10), "keys_with_ttl": strconv.FormatInt(g.withTTL, 10)}}
			o.Rows = g.keys
			if sc.keys < sc.dbsize && sc.keys > 0 {
				o.Rows = g.keys * sc.dbsize / sc.keys
				o.Attributes["rows_basis"] = fmt.Sprintf("estimated from %d of %d keys scanned in SCAN order", sc.keys, sc.dbsize)
			} else {
				o.Attributes["rows_basis"] = "exact at the time of the scan"
			}
			if sc.partial {
				o.Attributes["discovery"] = "partial: the scan stopped at discovery_keys, so patterns that appear only later in SCAN order are not listed"
			}
			o.Attributes["change_marker"] = "none: Redis keeps no modification time, so the object is read again at every scan"
			cols, err := s.columns(ctx, n, g)
			if err != nil {
				if KindOf(err) == ErrPermission {
					o.State, o.StateNote = connector.StateDenied, "the account may not read this type of key"
					cols = nil
				} else {
					return err
				}
			}
			if cols == nil && o.State == connector.StatePresent {
				o.State, o.StateNote = connector.StateUnsupported, "the key type "+g.typ+" is not read"
			}
			o.Columns = cols
			if err := emit(o); err != nil {
				return err
			}
		}
		if err := checkpoint("db" + strconv.Itoa(n)); err != nil {
			return err
		}
	}
	return nil
}

// Estimate predicts counts from INFO keyspace.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	dbs, ks, err := s.databaseList(ctx)
	if err != nil {
		return connector.Estimate{}, err
	}
	est := connector.Estimate{ObjectsKnown: false, Requests: 2}
	for _, n := range dbs {
		if scope.MayContain("db" + strconv.Itoa(n)) {
			est.Objects += ks[n]
			est.Requests += ks[n]/500 + 1
		}
	}
	return est, nil
}

// Reading -----------------------------------------------------------------

type resumeToken struct {
	Version int    `json:"v"`
	Coll    string `json:"c"`
	Cursor  string `json:"s"`
	Rows    int64  `json:"n"`
	// Skip is the number of keys of the batch at Cursor that were already
	// delivered when the read stopped inside it.
	Skip int `json:"k,omitempty"`
}

func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	var stats connector.ReadStats
	var db int
	var typ, pattern string
	if _, err := fmt.Sscanf(ref.ID, "rds:%d:", &db); err != nil {
		return stats, newErr(ErrNotFound, connector.ErrNotFound, "%q is not a key collection of this connector", ref.Path)
	}
	rest := strings.TrimPrefix(ref.ID, fmt.Sprintf("rds:%d:", db))
	typ, pattern, _ = strings.Cut(rest, ":")
	cols := plan.Columns
	if len(cols) == 0 {
		return stats, newErr(ErrServer, nil, "a read needs the columns of the collection in the plan")
	}
	idx := map[string]int{}
	for i, c := range cols {
		idx[c] = i
	}
	cursor, rows, skip := "0", int64(0), 0
	var notes []string
	if plan.Since != "" {
		raw, err := base64.RawURLEncoding.DecodeString(plan.Since)
		var t resumeToken
		if err != nil || json.Unmarshal(raw, &t) != nil || t.Version != 1 {
			return stats, fmt.Errorf("redis: Since is not a resume token of this connector")
		}
		if t.Coll == ref.ID {
			cursor, rows, skip = t.Cursor, t.Rows, t.Skip
			notes = append(notes, "continued from the SCAN cursor of the resume token; keys before it were not read in this run")
		} else {
			notes = append(notes, "the resume token belongs to another collection and was ignored")
		}
	}
	seen := map[uint64]struct{}{}
	var read, bytesRead, gone, binary, cut, unlisted int64
	var complete bool
	inBatch := 0
	scanned := func() string { // the resume token: the batch in progress and how much of it was delivered
		b, _ := json.Marshal(resumeToken{Version: 1, Coll: ref.ID, Cursor: cursor, Rows: rows, Skip: inBatch})
		return base64.RawURLEncoding.EncodeToString(b)
	}
	stats.Method = fmt.Sprintf("SCAN MATCH %s TYPE %s COUNT 500, bounded reads per key (resumable with the cursor)", pattern, typ)
	for {
		args := []string{"SCAN", cursor, "MATCH", glob(pattern), "COUNT", "500"}
		if typ != "ReJSON-RL" {
			args = append(args, "TYPE", typ)
		}
		r, err := s.one(ctx, db, args...)
		if err != nil {
			stats.Resume = scanned()
			s.finishStats(&stats, read, bytesRead, notes, gone, binary, cut, unlisted, false)
			return stats, classify(err)
		}
		next := r.arr[0].str
		var keys []string
		for _, k := range r.arr[1].arr {
			h := fnv.New64a()
			h.Write([]byte(k.str))
			if _, dup := seen[h.Sum64()]; dup || !belongs(k.str, pattern, s.st.delimiters) {
				continue
			}
			if len(seen) < 5_000_000 {
				seen[h.Sum64()] = struct{}{}
			}
			keys = append(keys, k.str)
		}
		if skip > 0 {
			keys = keys[min(skip, len(keys)):]
		}
		base := skip
		skip = 0
		vals, err := s.fetch(ctx, db, typ, keys)
		if err != nil {
			stats.Resume = scanned()
			s.finishStats(&stats, read, bytesRead, notes, gone, binary, cut, unlisted, false)
			return stats, err
		}
		for i, k := range keys {
			v := vals[i]
			if v.gone {
				gone++
				continue
			}
			row := connector.Row{Number: rows + 1, Values: make([]*string, len(cols))}
			put := func(col, text string) {
				j, ok := idx[col]
				if !ok {
					unlisted++
					return
				}
				if !utf8.ValidString(text) {
					binary++
					return
				}
				if row.Values[j] == nil {
					row.Values[j] = &text
				} else {
					joined := *row.Values[j] + "\n" + text
					row.Values[j] = &joined
				}
				bytesRead += int64(len(text))
			}
			put("key", k)
			for col, texts := range v.cols {
				for _, t := range texts {
					put(col, t)
				}
			}
			cut += v.cut
			rows++
			read++
			inBatch = base + i + 1
			if err := emit(row); err != nil {
				return stats, err
			}
			if (plan.MaxRows > 0 && read >= plan.MaxRows) || (plan.MaxBytes > 0 && bytesRead >= plan.MaxBytes) {
				stats.Resume = scanned() // the cursor of this batch with the number of its keys already delivered
				notes = append(notes, "stopped at the row or byte limit; the resume token continues the read")
				s.finishStats(&stats, read, bytesRead, notes, gone, binary, cut, unlisted, false)
				return stats, nil
			}
		}
		cursor, inBatch = next, 0
		if cursor == "0" {
			complete = true
			break
		}
	}
	stats.Resume = scanned()
	s.finishStats(&stats, read, bytesRead, notes, gone, binary, cut, unlisted, complete)
	return stats, nil
}

func (s *session) finishStats(st *connector.ReadStats, rows, bytes int64, notes []string, gone, binary, cut, unlisted int64, complete bool) {
	st.Rows, st.Bytes = rows, bytes
	if gone > 0 {
		notes = append(notes, fmt.Sprintf("%d keys expired or were deleted between the scan and the read", gone))
	}
	if binary > 0 {
		notes = append(notes, fmt.Sprintf("%d values are not text (binary) and were not read", binary))
	}
	if cut > 0 {
		notes = append(notes, fmt.Sprintf("%d values were cut at value_bytes or at the number of elements", cut))
	}
	if unlisted > 0 {
		notes = append(notes, fmt.Sprintf("%d values belong to fields that are not columns of the collection; they were not read", unlisted))
	}
	if complete {
		notes = append(notes, "SCAN returns every key that exists during the whole scan at least once and may return a key that is added or removed meanwhile; repeats are removed")
	}
	st.Complete = complete && unlisted == 0
	st.Note = strings.Join(notes, "; ")
}

// belongs reports whether a key is one of the keys that a pattern stands for:
// the same delimiters in the same places, and every segment equal to the
// pattern's word or covered by its *.
func belongs(key, pattern, delims string) bool {
	kp, ks := segments(key, delims)
	if len(kp) > maxSegments {
		kp, ks = append(slices.Clone(kp[:maxSegments-1]), strings.Join(kp[maxSegments-1:], "")), ks[:maxSegments-1]
	}
	pp, ps := segments(pattern, delims)
	if len(kp) != len(pp) || !slices.Equal(ks, ps) {
		return false
	}
	for i := range pp {
		if pp[i] != "*" && pp[i] != kp[i] {
			return false
		}
	}
	return true
}

type value struct {
	cols map[string][]string
	gone bool
	cut  int64
}

// fetch reads the values of keys of one type with bounded commands, pipelined.
func (s *session) fetch(ctx context.Context, db int, typ string, keys []string) ([]value, error) {
	out := make([]value, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	vb, el := strconv.Itoa(s.st.valueBytes-1), strconv.Itoa(s.st.elements-1)
	var cmds [][]string
	per := 1
	for _, k := range keys {
		switch typ {
		case "string":
			per = 2
			cmds = append(cmds, []string{"STRLEN", k}, []string{"GETRANGE", k, "0", vb})
		case "hash":
			cmds = append(cmds, []string{"HSCAN", k, "0", "COUNT", strconv.Itoa(min(s.st.elements, 100))})
		case "list":
			cmds = append(cmds, []string{"LRANGE", k, "0", el})
		case "set":
			cmds = append(cmds, []string{"SSCAN", k, "0", "COUNT", strconv.Itoa(min(s.st.elements, 100))})
		case "zset":
			cmds = append(cmds, []string{"ZRANGE", k, "0", el})
		case "stream":
			cmds = append(cmds, []string{"XRANGE", k, "-", "+", "COUNT", strconv.Itoa(s.st.elements)})
		case "ReJSON-RL":
			per = 2
			cmds = append(cmds, []string{"JSON.DEBUG", "MEMORY", k}, []string{"JSON.GET", k, "$"})
		default:
			return nil, newErr(ErrUnsupported, nil, "the key type %s is not read", typ)
		}
	}
	rs, err := s.do(ctx, db, cmds...)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		v := value{cols: map[string][]string{}}
		r := rs[i*per]
		if e := r.err(); e != nil {
			var se *serverError
			if errors.As(e, &se) && se.code == "WRONGTYPE" {
				v.gone = true // changed type since SCAN returned it
				out[i] = v
				continue
			}
			return nil, classify(e)
		}
		switch typ {
		case "string":
			if rs[i*per+1].null || (r.int() == 0) {
				v.gone = r.int() == 0 && rs[i*per+1].str == ""
			}
			v.cols["value"] = []string{rs[i*per+1].str}
			if r.int() > int64(s.st.valueBytes) {
				v.cut++
			}
		case "hash":
			if len(r.arr) == 2 {
				for j := 0; j+1 < len(r.arr[1].arr); j += 2 {
					f := "field:" + r.arr[1].arr[j].str
					v.cols[f] = append(v.cols[f], r.arr[1].arr[j+1].str)
				}
				if r.arr[0].str != "0" {
					v.cut++
				}
			}
		case "list":
			for _, e := range r.arr {
				v.cols["element[]"] = append(v.cols["element[]"], e.str)
			}
			if len(r.arr) >= s.st.elements {
				v.cut++
			}
			v.gone = len(r.arr) == 0
		case "set":
			if len(r.arr) == 2 {
				for _, e := range r.arr[1].arr {
					v.cols["member[]"] = append(v.cols["member[]"], e.str)
				}
				if r.arr[0].str != "0" {
					v.cut++
				}
				v.gone = len(r.arr[1].arr) == 0 && r.arr[0].str == "0"
			}
		case "zset":
			for _, e := range r.arr {
				v.cols["member[]"] = append(v.cols["member[]"], e.str)
			}
			if len(r.arr) >= s.st.elements {
				v.cut++
			}
			v.gone = len(r.arr) == 0
		case "stream":
			for _, e := range r.arr {
				if len(e.arr) == 2 {
					for j := 0; j+1 < len(e.arr[1].arr); j += 2 {
						f := "field:" + e.arr[1].arr[j].str
						v.cols[f] = append(v.cols[f], e.arr[1].arr[j+1].str)
					}
				}
			}
			if len(r.arr) >= s.st.elements {
				v.cut++
			}
		case "ReJSON-RL":
			if r.int() > int64(s.st.valueBytes) {
				v.cut++ // too large to read in one reply; skipped, counted
			} else if rs[i*per+1].kind == '$' && !rs[i*per+1].null {
				v.cols["json"] = []string{rs[i*per+1].str}
			}
		}
		out[i] = v
	}
	return out, nil
}
