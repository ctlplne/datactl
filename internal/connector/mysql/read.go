package mysql

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	defaultSampleRows = 1000
	pageRows          = 500     // rows per statement of a full read
	pageBytes         = 4 << 20 // bytes buffered before a page is handed over
	blockRows         = 25      // consecutive rows of one sampling block
	maxSampleParts    = 32      // partitions a sample visits
)

// tableMeta is what a read needs to know about one table or view.
type tableMeta struct {
	schema, name string
	view         bool
	engine       string
	rowsEst      int64 // TABLE_ROWS; -1 when unknown
	cols         []colMeta
	key          []keyCol // empty when no usable key exists
	keyName      string
	parts        []partMeta
}

type partMeta struct {
	name string
	rows int64
}

// loadTable reads the structure of one table in a transaction already open.
func loadTable(ctx context.Context, c *sql.Conn, schema, name string) (*tableMeta, error) {
	t := &tableMeta{schema: schema, name: name}
	var ttype, opts string
	var rows sql.NullInt64
	err := c.QueryRowContext(ctx, `SELECT IFNULL(TABLE_TYPE,''), IFNULL(ENGINE,''), TABLE_ROWS, IFNULL(CREATE_OPTIONS,'')
		FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?`, schema, name).Scan(&ttype, &t.engine, &rows, &opts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, newErr(ErrNotFound, 0, connector.ErrNotFound, "the table no longer exists, or the account can no longer see it")
	}
	if err != nil {
		return nil, err
	}
	t.view = ttype == "VIEW"
	t.rowsEst = -1
	if rows.Valid {
		t.rowsEst = rows.Int64
	}
	switch {
	case ttype == "SEQUENCE":
		return nil, errors.New("mysql: sequences are not read")
	case !t.view && unsupportedEngines[strings.ToUpper(t.engine)] != "":
		return nil, fmt.Errorf("mysql: tables of engine %s are not read: %s", t.engine, unsupportedEngines[strings.ToUpper(t.engine)])
	}
	if err := each(ctx, c, `SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IFNULL(CHARACTER_SET_NAME,''), IFNULL(PRIVILEGES,''), IFNULL(EXTRA,'')
		FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION`, []any{schema, name}, func(rows *sql.Rows) error {
		var m colMeta
		var privs string
		if err := rows.Scan(&m.name, &m.dataType, &m.colType, &m.charset, &privs, &m.extra); err != nil {
			return err
		}
		m.readable = hasPrivilege(privs, "select")
		t.cols = append(t.cols, m)
		return nil
	}); err != nil {
		return nil, err
	}
	if len(t.cols) == 0 {
		return nil, newErr(ErrPermission, 0, connector.ErrDenied, "the account can see no columns of the table")
	}
	if t.view {
		return t, nil
	}
	if err := t.loadKey(ctx, c); err != nil {
		return nil, err
	}
	if strings.Contains(strings.ToLower(opts), "partitioned") {
		if err := each(ctx, c, `SELECT IFNULL(NULLIF(SUBPARTITION_NAME,''), PARTITION_NAME), IFNULL(TABLE_ROWS,0) FROM information_schema.PARTITIONS
			WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND PARTITION_NAME IS NOT NULL ORDER BY PARTITION_ORDINAL_POSITION, SUBPARTITION_ORDINAL_POSITION`, []any{schema, name}, func(rows *sql.Rows) error {
			var p partMeta
			if err := rows.Scan(&p.name, &p.rows); err != nil {
				return err
			}
			t.parts = append(t.parts, p)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// loadKey picks the key to page and sample by: the primary key, or else the
// first unique index whose columns are all NOT NULL, whole (no prefix) and of
// a type that survives a round trip through text, and that the account may read.
func (t *tableMeta) loadKey(ctx context.Context, c *sql.Conn) error {
	rows, err := c.QueryContext(ctx, `SELECT INDEX_NAME, SEQ_IN_INDEX, COLUMN_NAME, NON_UNIQUE, IFNULL(NULLABLE,''), SUB_PART, IFNULL(INDEX_TYPE,'')
		FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND NON_UNIQUE = 0 ORDER BY INDEX_NAME = 'PRIMARY' DESC, INDEX_NAME, SEQ_IN_INDEX`, t.schema, t.name)
	if err != nil {
		return err
	}
	defer rows.Close()
	type idx struct {
		name string
		cols []keyCol
		ok   bool
	}
	var order []*idx
	byName := map[string]*idx{}
	for rows.Next() {
		var name, nullable, itype string
		var seq, nonUnique int
		var col sql.NullString
		var sub sql.NullInt64
		if err := rows.Scan(&name, &seq, &col, &nonUnique, &nullable, &sub, &itype); err != nil {
			return err
		}
		x := byName[name]
		if x == nil {
			x = &idx{name: name, ok: true}
			byName[name] = x
			order = append(order, x)
		}
		i := slices.IndexFunc(t.cols, func(m colMeta) bool { return m.name == col.String })
		switch {
		case !col.Valid || i < 0, nullable != "", sub.Valid, !t.cols[i].readable, !usableKeyType(t.cols[i].dataType),
			itype != "" && !strings.EqualFold(itype, "BTREE"):
			x.ok = false
			continue
		}
		x.cols = append(x.cols, keyCol{name: col.String, dataType: t.cols[i].dataType, colType: t.cols[i].colType,
			binary: slices.Contains([]string{"binary", "varbinary"}, strings.ToLower(t.cols[i].dataType))})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, x := range order {
		if x.ok && len(x.cols) > 0 {
			t.key, t.keyName = x.cols, x.name
			return nil
		}
	}
	return nil
}

func (t *tableMeta) keyNames() []string {
	out := make([]string, len(t.key))
	for i, k := range t.key {
		out[i] = quoteIdent(k.name)
	}
	return out
}

// ReadTable reads rows from one table or view under the plan's bounds.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	var stats connector.ReadStats
	schema, name, ok := parseTableID(ref.ID)
	if !ok {
		return stats, fmt.Errorf("mysql: %q is not a table ID of this connector", ref.ID)
	}
	var meta *tableMeta
	err := s.retry(ctx, func() error {
		return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) (err error) {
			meta, err = loadTable(ctx, c, schema, name)
			return err
		})
	})
	if err != nil {
		return stats, err
	}
	r := &reader{s: s, t: meta, plan: plan, emit: emit}
	if err := r.chooseColumns(); err != nil {
		return stats, err
	}
	if plan.Mode == "sample" {
		err = r.sample(ctx)
	} else {
		err = r.full(ctx)
	}
	r.finish()
	return r.stats, err
}

// reader holds the state of one ReadTable call.
type reader struct {
	s      *session
	t      *tableMeta
	plan   connector.ReadPlan
	emit   func(connector.Row) error
	chosen []colMeta
	list   string // select list
	denied int
	stats  connector.ReadStats
	notes  []string
	rs     renderStats
	start  time.Time
	bytes  int64
	last   []keyValue // key of the last emitted row, for resume
	limit  bool       // stopped at a row or byte limit
}

func (r *reader) chooseColumns() error {
	for _, c := range r.t.cols {
		if len(r.plan.Columns) > 0 && !slices.Contains(r.plan.Columns, c.name) {
			continue
		}
		r.chosen = append(r.chosen, c)
	}
	if len(r.chosen) == 0 {
		return errors.New("mysql: none of the requested columns exist")
	}
	var exprs []string
	for _, c := range r.chosen {
		if !c.readable {
			r.denied++
		}
		exprs = append(exprs, c.selectExprs()...)
	}
	r.list = strings.Join(exprs, ", ")
	if r.denied > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d of %d requested columns are not readable by this account and are returned as nulls", r.denied, len(r.chosen)))
	}
	return nil
}

func (r *reader) finish() {
	if r.rs.invalidUTF8 > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d values held byte sequences that are not valid text and were repaired with the replacement character", r.rs.invalidUTF8))
	}
	if r.rs.truncated > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d values longer than %d characters were cut", r.rs.truncated, valueCap))
		r.stats.Complete = false
	}
	if r.rs.binary > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d binary values are reported by size only; binary columns that hold text are read as text", r.rs.binary))
	}
	if r.denied > 0 {
		r.stats.Complete = false
	}
	if r.t.view {
		if def := r.t; def.view {
			r.notes = append(r.notes, "the view may run with its definer's privileges, so what was read can differ from what other accounts see")
		}
	}
	r.stats.Note = strings.Join(r.notes, "; ")
	if len(r.last) > 0 && r.t.keyName != "" && !r.stats.Complete {
		r.stats.Resume = r.token(r.last)
	}
}

// row scanning --------------------------------------------------------------

// scanRows reads rows of a statement whose select list is r.list followed by
// the raw key columns. It returns the rows and their keys, and stops at max
// rows or when the buffered values reach pageBytes.
type scanned struct {
	values []*string
	key    []keyValue
	size   int64
}

func (r *reader) scan(rows *sql.Rows, max int, byteCap int64, carry *scanned) ([]scanned, *scanned, error) {
	nOut := 0
	for _, c := range r.chosen {
		nOut += c.outWidth()
	}
	nKey := len(r.t.key)
	var out []scanned
	var total int64
	if carry != nil {
		out = append(out, *carry)
		total = carry.size
	}
	for rows.Next() {
		vals := make([]nullStr, nOut+nKey)
		dest := make([]any, len(vals))
		for i := range dest {
			dest[i] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, nil, err
		}
		row := scanned{values: make([]*string, len(r.chosen)), key: make([]keyValue, nKey)}
		i := 0
		for j, c := range r.chosen {
			w := c.outWidth()
			row.values[j] = c.render(vals[i:i+w], &r.rs)
			if row.values[j] != nil {
				row.size += int64(len(*row.values[j]))
			}
			i += w
		}
		for k := range r.t.key {
			row.key[k] = keyValue{s: vals[nOut+k].s, bin: r.t.key[k].binary}
		}
		if len(out) >= max || (len(out) > 0 && total >= byteCap) {
			return out, &row, nil
		}
		total += row.size
		out = append(out, row)
	}
	return out, nil, rows.Err()
}

// fetch runs a query and scans its rows, up to max rows and byteCap bytes.
func (r *reader) fetch(ctx context.Context, c *sql.Conn, q string, args []any, max int, byteCap int64) ([]scanned, *scanned, error) {
	qr, err := c.QueryContext(ctx, q, args...) //nolint:gosec // identifiers are quoted by quoteIdent; values are arguments
	if err != nil {
		return nil, nil, err
	}
	defer qr.Close()
	return r.scan(qr, max, byteCap, nil)
}

// emitRows hands rows to the consumer under the byte and row limits. It reports
// whether a limit stopped it.
func (r *reader) emitRows(ctx context.Context, rows []scanned, maxRows int64) (bool, error) {
	for _, row := range rows {
		if maxRows > 0 && r.stats.Rows >= maxRows {
			r.limit = true
			return true, nil
		}
		if r.plan.MaxBytes > 0 && r.stats.Bytes+row.size > r.plan.MaxBytes && r.stats.Rows > 0 {
			r.limit = true
			return true, nil
		}
		r.stats.Rows++
		r.stats.Bytes += row.size
		r.bytes += row.size
		if err := r.emit(connector.Row{Number: r.stats.Rows, Values: row.values}); err != nil {
			return false, err
		}
		if len(row.key) > 0 {
			r.last = row.key
		}
	}
	return false, ctx.Err()
}

// pace spaces the reads to the byte budget.
func (r *reader) pace(ctx context.Context) error {
	if bps := r.s.cfg.Budget.BytesPerSecond; bps > 0 {
		due := r.start.Add(time.Duration(float64(r.bytes) / float64(bps) * float64(time.Second)))
		return sleep(ctx, time.Until(due))
	}
	return nil
}

func (r *reader) keySelect() string {
	if len(r.t.key) == 0 {
		return ""
	}
	return ", " + strings.Join(r.t.keyNames(), ", ")
}

// query helpers ------------------------------------------------------------

func (r *reader) from(partition string) string {
	f := qualified(r.t.schema, r.t.name)
	if partition != "" {
		f += " PARTITION (" + quoteIdent(partition) + ")"
	}
	return f
}

// sampling ------------------------------------------------------------------

func (r *reader) sample(ctx context.Context) error {
	r.start = time.Now()
	maxRows := r.plan.MaxRows
	if maxRows <= 0 {
		maxRows = defaultSampleRows
	}
	t := r.t
	switch {
	case t.view:
		r.stats.Method = fmt.Sprintf("first %d rows of the view (a view cannot be sampled)", maxRows)
		r.notes = append(r.notes, "rows are the first rows the view returns, not a random sample")
		return r.prefix(ctx, maxRows, false)
	case len(t.key) == 0:
		r.stats.Method = fmt.Sprintf("first %d rows in storage order (no usable primary or unique key)", maxRows)
		r.notes = append(r.notes, "the table has no primary or unique key this connector can page by, so the rows are the first rows the engine returns, not a random sample")
		return r.prefix(ctx, maxRows, true)
	case t.rowsEst >= 0 && t.rowsEst <= 2*maxRows:
		r.stats.Method = fmt.Sprintf("plain read limited to %d rows (the table is about as small as the sample)", maxRows)
		return r.prefix(ctx, maxRows, true)
	case t.rowsEst == 0:
		// An estimate of zero is not proof of an empty table; find out cheaply.
		r.stats.Method = fmt.Sprintf("plain read limited to %d rows (the engine's row estimate is zero)", maxRows)
		return r.prefix(ctx, maxRows, true)
	}
	ok, err := r.blocks(ctx, maxRows)
	if err != nil {
		return err
	}
	if !ok {
		r.stats.Method = fmt.Sprintf("first %d rows in key order (the key type cannot be probed)", maxRows)
		r.notes = append(r.notes, "the first key column is of a type that cannot be probed for random positions; the rows are the first rows in key order, not a random sample")
		r.stats.Rows, r.stats.Bytes, r.last = 0, 0, nil
		return r.prefix(ctx, maxRows, true)
	}
	return nil
}

// prefix reads the first rows. complete says whether reaching the end of the
// table proves the whole table was read.
func (r *reader) prefix(ctx context.Context, maxRows int64, orderByKey bool) error {
	var rows []scanned
	var more bool
	err := r.s.retry(ctx, func() error {
		rows, more = nil, false
		return r.s.unit(ctx, true, func(ctx context.Context, c *sql.Conn) error {
			q := "SELECT " + r.list + r.keySelect() + " FROM " + r.from("")
			if orderByKey && len(r.t.key) > 0 && !r.t.view {
				q += " ORDER BY " + strings.Join(r.t.keyNames(), ", ")
			}
			q += " LIMIT " + strconv.FormatInt(maxRows+1, 10)
			var next *scanned
			var err error
			rows, next, err = r.fetch(ctx, c, q, nil, int(maxRows)+1, pageBytes*4)
			more = next != nil
			return err
		})
	})
	if err != nil {
		return err
	}
	stopped, err := r.emitRows(ctx, rows, maxRows)
	if err != nil {
		return err
	}
	r.stats.Complete = !more && !stopped && len(rows) <= int(maxRows)
	if len(rows) > int(maxRows) || more {
		r.stats.Complete = false
	}
	return nil
}

// maxGroups is the number of distinct values of the first key column up to
// which a composite key is sampled inside each value separately. Keys such as
// (tenant, id) have few leading values and many rows for each, and probing
// between the smallest and largest tenant would find only a few blocks.
const maxGroups = 32

// source is one place blocks are taken from: a partition (or the whole
// table), and for composite keys one value of the leading key column.
type blockSource struct {
	part     string
	prefix   []keyValue // values of the leading key columns that are fixed
	weight   int64
	min, max string
	prober   *prober
	fixed    bool // no probing: the block starts at the first row of the group
}

// level is the key column probed inside the source.
func (sc *blockSource) level() int { return len(sc.prefix) }

// where builds the condition for a block starting at the probe.
func (r *reader) blockWhere(sc *blockSource) string {
	var parts []string
	for i := range sc.prefix {
		parts = append(parts, quoteIdent(r.t.key[i].name)+" = ?")
	}
	if !sc.fixed {
		parts = append(parts, quoteIdent(r.t.key[sc.level()].name)+" >= ?")
	}
	if len(parts) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(parts, " AND ")
}

func sourceKey(sc *blockSource, key []keyValue) string { return sc.part + "\x00" + keyString(key) }

// blocks samples key-range blocks. It returns false when the key cannot be
// probed, before anything was emitted.
func (r *reader) blocks(ctx context.Context, maxRows int64) (bool, error) {
	t := r.t
	seed := r.plan.Seed
	if seed < 0 {
		seed = -seed
	}
	rng := rand.New(rand.NewSource(seed)) //nolint:gosec // sampling positions, not security
	// Which partitions to visit.
	var srcs []*blockSource
	if len(t.parts) > 1 {
		order := rng.Perm(len(t.parts))
		for _, i := range order {
			if len(srcs) >= maxSampleParts {
				break
			}
			srcs = append(srcs, &blockSource{part: t.parts[i].name, weight: max(1, t.parts[i].rows)})
		}
		if len(srcs) < len(t.parts) {
			r.notes = append(r.notes, fmt.Sprintf("%d of %d partitions were visited", len(srcs), len(t.parts)))
		}
	} else {
		srcs = []*blockSource{{weight: 1}}
	}
	blockSize := int64(blockRows)
	if maxRows < 10*blockSize {
		blockSize = max(1, maxRows/10)
	}
	wantBlocks := int((maxRows + blockSize - 1) / blockSize)
	var live []*blockSource
	var totalWeight int64
	groups := 0
	err := r.s.retry(ctx, func() error {
		live, totalWeight, groups = nil, 0, 0
		return r.s.unit(ctx, true, func(ctx context.Context, c *sql.Conn) error {
			for _, sc := range srcs {
				expanded, err := r.expand(ctx, c, sc, len(srcs) <= 8)
				if err != nil {
					return err
				}
				for _, x := range expanded {
					live = append(live, x)
					totalWeight += x.weight
				}
				if len(expanded) > 1 || (len(expanded) == 1 && expanded[0].level() > 0) {
					groups += len(expanded)
				}
			}
			return nil
		})
	})
	if err != nil {
		return false, err
	}
	if len(live) == 0 {
		r.stats.Method = "key-range blocks: the table is empty"
		r.stats.Complete = true
		return true, nil
	}
	for _, sc := range live {
		if sc.fixed {
			continue
		}
		p, ok := newProber(t.key[sc.level()], sc.min, sc.max)
		if !ok {
			if sc.level() == 0 {
				return false, nil
			}
			sc.fixed = true // a group whose second key column cannot be probed contributes its first rows
			continue
		}
		sc.prober = p
	}
	seen := map[string]bool{}
	starts := map[string]bool{}
	attempts, blocksDone, dup := 0, 0, 0
	maxAttempts := 3*wantBlocks + 10 + len(live)
	err = r.s.retry(ctx, func() error {
		return r.s.unit(ctx, true, func(ctx context.Context, c *sql.Conn) error {
			for attempts < maxAttempts && r.stats.Rows < maxRows && !r.limit {
				sc := live[pickWeighted(rng, live, func(s *blockSource) int64 { return s.weight }, totalWeight)]
				attempts++
				var args []any
				for _, v := range sc.prefix {
					args = append(args, v.arg())
				}
				if !sc.fixed {
					probe, _ := sc.prober.next(rng)
					args = append(args, probe)
				}
				if err := r.s.throttle(ctx); err != nil {
					return err
				}
				q := "SELECT " + r.list + r.keySelect() + " FROM " + r.from(sc.part) + r.blockWhere(sc) + " ORDER BY " + strings.Join(t.keyNames(), ", ") +
					" LIMIT " + strconv.FormatInt(blockSize, 10)
				rows, _, err := r.fetch(ctx, c, q, args, int(blockSize), pageBytes)
				if err != nil {
					return err
				}
				if len(rows) == 0 {
					continue
				}
				start := sourceKey(sc, rows[0].key)
				if starts[start] {
					continue // the probe landed in a gap and found a block already taken
				}
				starts[start] = true
				var fresh []scanned
				for _, row := range rows {
					ks := sourceKey(sc, row.key)
					if seen[ks] {
						dup++
						continue
					}
					seen[ks] = true
					fresh = append(fresh, row)
				}
				blocksDone++
				if _, err := r.emitRows(ctx, fresh, maxRows); err != nil {
					return err
				}
				if err := r.pace(ctx); err != nil {
					return err
				}
			}
			return nil
		})
	})
	if err != nil {
		return true, err
	}
	// A table whose keys are clustered with big gaps leaves probes unproductive;
	// top up from the start so that the sample is not empty.
	topped := false
	if r.stats.Rows < maxRows && !r.limit && r.stats.Rows < int64(wantBlocks)*blockSize/2 {
		remaining := maxRows - r.stats.Rows
		var rows []scanned
		err := r.s.retry(ctx, func() error {
			rows = nil
			return r.s.unit(ctx, true, func(ctx context.Context, c *sql.Conn) error {
				q := "SELECT " + r.list + r.keySelect() + " FROM " + r.from("") + " ORDER BY " + strings.Join(t.keyNames(), ", ") + " LIMIT " + strconv.FormatInt(maxRows, 10)
				var err error
				rows, _, err = r.fetch(ctx, c, q, nil, int(maxRows), pageBytes*4)
				return err
			})
		})
		if err != nil {
			return true, err
		}
		// Rows already taken from a partition are told apart from the top-up by key
		// alone: the top-up reads the whole table, so the key identifies the row.
		takenKeys := map[string]bool{}
		for k := range seen {
			_, key, _ := strings.Cut(k, "\x00")
			takenKeys[key] = true
		}
		var fresh []scanned
		for _, row := range rows {
			if int64(len(fresh)) >= remaining {
				break
			}
			if ks := keyString(row.key); !takenKeys[ks] {
				takenKeys[ks] = true
				fresh = append(fresh, row)
			}
		}
		if _, err := r.emitRows(ctx, fresh, maxRows); err != nil {
			return true, err
		}
		topped = len(fresh) > 0
	}
	r.stats.Method = fmt.Sprintf("key-range blocks on %s (%s): %d blocks of up to %d rows from %d probes, seed %d", t.keyName, strings.Join(keyColNames(t.key), ", "), blocksDone, blockSize, attempts, seed)
	if groups > 0 {
		r.stats.Method += fmt.Sprintf(", inside %d values of %s", groups, t.key[0].name)
	}
	r.notes = append(r.notes, "blocks start at positions interpolated between the smallest and largest value of a key column, so rows after a large gap in the key are over-represented")
	if topped {
		r.notes = append(r.notes, "the probes found too few distinct blocks, so rows from the start of the key order were added")
	}
	if dup > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d rows of overlapping blocks were dropped", dup))
	}
	if r.stats.Rows < maxRows && !r.limit {
		r.notes = append(r.notes, fmt.Sprintf("the sample returned %d of the %d requested rows", r.stats.Rows, maxRows))
	}
	if len(t.parts) > 1 {
		r.stats.Method += fmt.Sprintf(", over %d partitions", len(srcs))
	}
	r.stats.Complete = false
	return true, nil
}

// expand finds the extremes of the leading key column of a source and, for a
// composite key with few leading values, splits the source into one source per
// value with the extremes of the second key column inside it. The table is
// probed by index dives only: one for each extreme, and one for each leading
// value.
func (r *reader) expand(ctx context.Context, c *sql.Conn, sc *blockSource, allowGroups bool) ([]*blockSource, error) {
	t := r.t
	first := t.key[0]
	var lo, hi sql.NullString
	q := "SELECT MIN(" + quoteIdent(first.name) + "), MAX(" + quoteIdent(first.name) + ") FROM " + r.from(sc.part)
	if err := c.QueryRowContext(ctx, q).Scan(&lo, &hi); err != nil {
		return nil, err
	}
	if !lo.Valid || !hi.Valid {
		return nil, nil // empty partition
	}
	if len(t.key) == 1 || !allowGroups {
		sc.min, sc.max = lo.String, hi.String
		return []*blockSource{sc}, nil
	}
	// The distinct leading values, one dive each, up to maxGroups.
	var values []keyValue
	cur := keyValue{s: lo.String, bin: first.binary}
	values = append(values, cur)
	for len(values) <= maxGroups {
		var next nullStr
		qn := "SELECT " + quoteIdent(first.name) + " FROM " + r.from(sc.part) + " WHERE " + quoteIdent(first.name) + " > ? ORDER BY " + quoteIdent(first.name) + " LIMIT 1"
		err := c.QueryRowContext(ctx, qn, cur.arg()).Scan(&next)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return nil, err
		}
		cur = keyValue{s: next.s, bin: first.binary}
		values = append(values, cur)
	}
	if len(values) > maxGroups {
		sc.min, sc.max = lo.String, hi.String
		return []*blockSource{sc}, nil
	}
	var out []*blockSource
	second := t.key[1]
	for _, v := range values {
		var l2, h2 sql.NullString
		q2 := "SELECT MIN(" + quoteIdent(second.name) + "), MAX(" + quoteIdent(second.name) + ") FROM " + r.from(sc.part) + " WHERE " + quoteIdent(first.name) + " = ?"
		if err := c.QueryRowContext(ctx, q2, v.arg()).Scan(&l2, &h2); err != nil {
			return nil, err
		}
		if !l2.Valid || !h2.Valid {
			continue
		}
		out = append(out, &blockSource{part: sc.part, prefix: []keyValue{v}, weight: 1, min: l2.String, max: h2.String})
	}
	return out, nil
}

func keyColNames(k []keyCol) []string {
	out := make([]string, len(k))
	for i, c := range k {
		out[i] = c.name
	}
	return out
}

func keyString(k []keyValue) string {
	var b strings.Builder
	for _, v := range k {
		b.WriteString(strconv.Itoa(len(v.s)))
		b.WriteByte(':')
		b.WriteString(v.s)
	}
	return b.String()
}

func pickWeighted[T any](rng *rand.Rand, items []T, w func(T) int64, total int64) int {
	if len(items) == 1 || total <= 0 {
		return 0
	}
	n := rng.Int63n(total)
	for i, it := range items {
		n -= w(it)
		if n < 0 {
			return i
		}
	}
	return len(items) - 1
}

// full reads ---------------------------------------------------------------

// resumeToken records the key of the last row emitted.
type resumeToken struct {
	Version int      `json:"v"`
	Table   string   `json:"t"`
	Key     []string `json:"k"`
	Cols    []string `json:"c"`
	Bin     []bool   `json:"b"`
}

func (r *reader) token(k []keyValue) string {
	t := resumeToken{Version: 1, Table: tableID(r.t.schema, r.t.name), Cols: keyColNames(r.t.key)}
	for _, v := range k {
		if v.bin {
			t.Key = append(t.Key, base64.StdEncoding.EncodeToString([]byte(v.s)))
		} else {
			t.Key = append(t.Key, v.s)
		}
		t.Bin = append(t.Bin, v.bin)
	}
	b, _ := json.Marshal(t)
	return "k1:" + base64.RawURLEncoding.EncodeToString(b)
}

func (r *reader) parseToken(s string) ([]keyValue, error) {
	raw, ok := strings.CutPrefix(s, "k1:")
	if !ok {
		return nil, errors.New("mysql: Since is not a resume token of this connector")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	var t resumeToken
	if err != nil || json.Unmarshal(b, &t) != nil || t.Version != 1 {
		return nil, errors.New("mysql: the resume token is not valid")
	}
	if t.Table != tableID(r.t.schema, r.t.name) || !slices.Equal(t.Cols, keyColNames(r.t.key)) || len(t.Key) != len(r.t.key) {
		return nil, errors.New("mysql: the resume token is for another table or for a key that has changed; start the read again")
	}
	out := make([]keyValue, len(t.Key))
	for i, v := range t.Key {
		if t.Bin[i] {
			d, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, errors.New("mysql: the resume token is not valid")
			}
			v = string(d)
		}
		out[i] = keyValue{s: v, bin: t.Bin[i]}
	}
	return out, nil
}

// after builds the condition "key is after k" for a composite key.
func (r *reader) after(k []keyValue) (string, []any) {
	var terms []string
	var args []any
	for i, last := range k {
		var parts []string
		for j, fixed := range k[:i] {
			parts = append(parts, quoteIdent(r.t.key[min(j, len(r.t.key)-1)].name)+" = ?")
			args = append(args, fixed.arg())
		}
		parts = append(parts, quoteIdent(r.t.key[min(i, len(r.t.key)-1)].name)+" > ?")
		args = append(args, last.arg())
		terms = append(terms, "("+strings.Join(parts, " AND ")+")")
	}
	return strings.Join(terms, " OR "), args
}

func (r *reader) full(ctx context.Context) error {
	r.start = time.Now()
	if len(r.t.key) == 0 || r.t.view {
		return r.stream(ctx)
	}
	r.stats.Method = fmt.Sprintf("keyset paging on %s (%s), up to %d rows per statement, resumable", r.t.keyName, strings.Join(keyColNames(r.t.key), ", "), pageRows)
	var after []keyValue
	if r.plan.Since != "" {
		k, err := r.parseToken(r.plan.Since)
		if err != nil {
			return err
		}
		after = k
		r.notes = append(r.notes, "continued after the row named by the resume token")
	}
	order := strings.Join(r.t.keyNames(), ", ")
	for {
		batch := int64(pageRows)
		if r.plan.MaxRows > 0 {
			batch = min(batch, r.plan.MaxRows-r.stats.Rows+1)
		}
		var rows []scanned
		var more bool
		err := r.s.retry(ctx, func() error {
			rows, more = nil, false
			return r.s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
				q := "SELECT " + r.list + r.keySelect() + " FROM " + r.from("")
				var args []any
				if len(after) > 0 {
					cond, a := r.after(after)
					q += " WHERE " + cond
					args = a
				}
				q += " ORDER BY " + order + " LIMIT " + strconv.FormatInt(batch, 10)
				var next *scanned
				var err error
				rows, next, err = r.fetch(ctx, c, q, args, int(batch), pageBytes)
				more = next != nil
				return err
			})
		})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			r.stats.Complete = true
			return nil
		}
		stopped, err := r.emitRows(ctx, rows, r.plan.MaxRows)
		if err != nil {
			return err
		}
		if stopped {
			r.notes = append(r.notes, "stopped at the configured row or byte limit; more rows may exist, and the resume token continues the read")
			return nil
		}
		// Rows past a byte-capped page are read again by the next statement.
		after = rows[len(rows)-1].key
		if !more && int64(len(rows)) < batch {
			r.stats.Complete = true
			return nil
		}
		if err := r.pace(ctx); err != nil {
			return err
		}
	}
}

// stream reads a table without a usable key, or a view, in one statement. It
// cannot resume.
func (r *reader) stream(ctx context.Context) error {
	r.stats.Method = "single streamed read (no usable primary or unique key), not resumable"
	r.notes = append(r.notes, "the table has no key this connector can page by, so it was read in one statement and a failure restarts it")
	err := r.s.unit(ctx, true, func(ctx context.Context, c *sql.Conn) error {
		q := "SELECT " + r.list + " FROM " + r.from("") //nolint:gosec // identifiers are quoted by quoteIdent
		qr, err := c.QueryContext(ctx, q)
		if err != nil {
			return err
		}
		defer qr.Close()
		var carry *scanned
		for {
			rows, next, err := r.scan(qr, pageRows, pageBytes, carry)
			carry = next
			more := next != nil
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				r.stats.Complete = true
				return nil
			}
			stopped, err := r.emitRows(ctx, rows, r.plan.MaxRows)
			if err != nil {
				return err
			}
			if stopped {
				r.notes = append(r.notes, "stopped at the configured row or byte limit; more rows exist")
				return nil
			}
			if !more {
				r.stats.Complete = true
				return nil
			}
			if err := r.pace(ctx); err != nil {
				return err
			}
		}
	})
	return err
}
