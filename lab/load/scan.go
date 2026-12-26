package load

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// scanned is what one scan of one source reported and how long it took.
type scanned struct {
	ID     string
	Status string
	Counts struct {
		Listed    int64            `json:"listed"`
		BytesRead int64            `json:"bytes_read"`
		RowsRead  int64            `json:"rows_read"`
		Inspected map[string]int64 `json:"inspected"`
	}
	Error *struct{ Code, Detail string }
	// The times of the database.
	Created, Started, Finished time.Time
}

func (x scanned) seconds() float64 { return x.Finished.Sub(x.Started).Seconds() }

func (s *site) startScan(ctx context.Context, source string) (string, error) {
	var x struct{ ID string }
	err := s.admin.Call(ctx, "POST", "/api/v1/sources/"+source+"/scans", map[string]any{"kind": "full"}, &x)
	return x.ID, err
}

// awaitScan asks for the state of a scan the way the console does until it has
// ended.
func (s *site) awaitScan(ctx context.Context, id string) (scanned, error) {
	var x scanned
	said := time.Now()
	for {
		x = scanned{}
		if err := s.admin.Call(ctx, "GET", "/api/v1/scans/"+id, nil, &x); err != nil {
			return x, err
		}
		if slices.Contains([]string{"succeeded", "partial", "failed", "cancelled"}, x.Status) {
			break
		}
		if time.Since(said) > time.Minute {
			said = time.Now()
			s.logf("scan %s: %d listed, inspected %v", x.Status, x.Counts.Listed, x.Counts.Inspected)
		}
		select {
		case <-ctx.Done():
			return x, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	x.ID = id
	err := s.owner.QueryRow(ctx, "SELECT created_at, started_at, finished_at FROM datactl.scans WHERE id = "+uuid, id).Scan(&x.Created, &x.Started, &x.Finished)
	if err == nil && x.Status != "succeeded" && x.Status != "partial" {
		err = fmt.Errorf("the scan ended as %s: %v", x.Status, x.Error)
	}
	return x, err
}

// drain waits until no job is due or running and says how long that took.
func (s *site) drain(ctx context.Context) (time.Duration, error) {
	begin := time.Now()
	for {
		n, err := s.number(ctx, "SELECT count(*)::float8 FROM datactl.jobs WHERE state = 'leased' OR state = 'queued' AND run_at <= now()")
		if err != nil || n == 0 {
			return time.Since(begin), err
		}
		if time.Since(begin) > 30*time.Minute {
			return time.Since(begin), fmt.Errorf("%g jobs are still waiting after 30 minutes", n)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// scanBoth reads the object store and then the database, and waits for the work
// that follows a scan.
func (s *site) scanBoth(ctx context.Context, name string) (files, database scanned, err error) {
	for _, x := range []struct {
		source string
		out    *scanned
		label  string
	}{{s.files, &files, "files"}, {s.db, &database, "database"}} {
		id, err := s.startScan(ctx, x.source)
		if err != nil {
			return files, database, err
		}
		if *x.out, err = s.awaitScan(ctx, id); err != nil {
			return files, database, fmt.Errorf("%s: %w", x.label, err)
		}
		s.res.metric(name+"."+x.label+".seconds", x.out.seconds(), "s", "from the start to the end of the scan, by the clock of the database")
		s.res.metric(name+"."+x.label+".queue_seconds", x.out.Started.Sub(x.out.Created).Seconds(), "s", "from the request until a worker took the scan")
		s.res.metric(name+"."+x.label+".bytes_examined", float64(x.out.Counts.BytesRead), "bytes", "content that the scan says it inspected")
		s.res.metric(name+"."+x.label+".rows_examined", float64(x.out.Counts.RowsRead), "rows", "rows that the scan says it inspected")
		var sum int64
		for _, n := range x.out.Counts.Inspected {
			sum += n
		}
		s.res.metric(name+"."+x.label+".objects_inspected", float64(sum), "objects", "objects and tables that the scan says it inspected")
	}
	d, err := s.drain(ctx)
	s.res.metric(name+".queue_drain_seconds", d.Seconds(), "s", "from the end of the scans until no job was due or running")
	return files, database, err
}

// stored is one file object in the product's inventory.
type stored struct {
	state, tier            string
	firstSeen              time.Time
	contentAt, missingFrom *time.Time
}

func (s *site) inventory(ctx context.Context, source string) (map[string]stored, error) {
	rows, err := s.owner.Query(ctx, `SELECT path, content_state, max_tier, first_seen_at, content_at, missing_since FROM datactl.objects
		WHERE source_id = `+uuid+` AND kind = 'file' AND removed_at IS NULL`, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]stored{}
	for rows.Next() {
		var k string
		var o stored
		if err := rows.Scan(&k, &o.state, &o.tier, &o.firstSeen, &o.contentAt, &o.missingFrom); err != nil {
			return nil, err
		}
		if _, twice := out[k]; twice {
			return nil, errors.New("one key is stored twice")
		}
		out[k] = o
	}
	return out, rows.Err()
}

// some names at most five of a list of differences.
func some(list []string) string {
	slices.Sort(list)
	if len(list) == 0 {
		return "none"
	}
	return fmt.Sprintf("%d, for example %s", len(list), strings.Join(list[:min(5, len(list))], "; "))
}

// checkFirstScan compares the inventory with the truth: the objects, their
// states, the findings per class and the tables with their columns.
func (s *site) checkFirstScan(ctx context.Context) error {
	inv, err := s.inventory(ctx, s.files)
	if err != nil {
		return err
	}
	var missing, states []string
	for _, o := range s.truth {
		got, ok := inv[o.Key]
		switch {
		case !ok:
			missing = append(missing, o.Key)
		case got.state != o.State:
			states = append(states, fmt.Sprintf("%s is %s and should be %s", o.Key, got.state, o.State))
		}
	}
	s.res.check("objects.listed", len(missing) == 0 && len(inv) == len(s.truth), "%d objects in the store, %d listed, missing %s", len(s.truth), len(inv), some(missing))
	if s.opt.MetadataOnly {
		return s.checkTables(ctx)
	}
	s.res.check("objects.states", len(states) == 0, "objects in another state than the truth: %s", some(states))

	found := map[string]map[string]bool{} // key to classes; true when the finding says that somebody is exposed
	rows, err := s.owner.Query(ctx, `SELECT o.path, f.class_id, f.data_state <> ALL($2) FROM datactl.findings f JOIN datactl.objects o ON o.id = f.object_id
		WHERE f.source_id = `+uuid+` AND f.status IN ('open','confirmed')`, s.files, harmless)
	if err != nil {
		return err
	}
	defer rows.Close()
	others := map[string]int{}
	for rows.Next() {
		var k, c string
		var exposed bool
		if err := rows.Scan(&k, &c, &exposed); err != nil {
			return err
		}
		if !slices.Contains(judgedClasses, c) {
			others[c]++
			continue
		}
		if found[k] == nil {
			found[k] = map[string]bool{}
		}
		found[k][c] = found[k][c] || exposed
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, class := range judgedClasses {
		var want, hit, extra int
		var lost, invented []string
		for _, o := range s.truth {
			exposed, has := found[o.Key][class]
			switch {
			// Only what was read in full says something about the detectors.
			case o.State == stateSampled:
			case slices.Contains(o.Classes, class):
				want++
				if has {
					hit++
				} else {
					lost = append(lost, o.Key)
				}
			case exposed:
				extra++
				invented = append(invented, o.Key)
			}
		}
		recall, precision := 1.0, 1.0
		if want > 0 {
			recall = float64(hit) / float64(want)
		}
		if hit+extra > 0 {
			precision = float64(hit) / float64(hit+extra)
		}
		s.res.metric("findings.expected."+class, float64(want), "objects", "fully judged objects labeled with the class")
		s.res.metric("findings.detected."+class, float64(hit), "objects", "labeled objects with a finding of the class")
		s.res.metric("findings.unexpected."+class, float64(extra), "objects", "judged objects with an unexpected finding that exposed someone")
		s.res.metric("findings.recall."+class, recall, "share", "objects that hold the class and have a finding of it")
		s.res.metric("findings.precision."+class, precision, "share", "objects with a finding of the class that hold it")
		s.res.check("findings."+class, recall >= 0.98 && precision >= 0.98, "%d objects hold it, %d found, recall %.4f (at least 0.98), precision %.4f (at least 0.98); missed: %s; wrong: %s",
			want, hit, recall, precision, some(lost), some(invented))
	}
	s.res.check("findings.other_classes", true, "findings of classes that the harness does not judge, not checked: %v", others)
	return s.checkTables(ctx)
}

// harmless are the states in which a finding itself says that it exposes nobody,
// such as an address of an example domain or the telephone number of a company.
// Such a finding is no mistake where the truth names nothing.
var harmless = []string{"test", "masked", "tokenized", "anonymized", "unattributed"}

func (s *site) checkTables(ctx context.Context) error {
	rows, err := s.owner.Query(ctx, `SELECT o.path, o.name, o.content_state, f.field, f.class_id, f.data_state <> ALL($2) FROM datactl.objects o
		LEFT JOIN datactl.findings f ON f.object_id = o.id AND f.status IN ('open','confirmed')
		WHERE o.source_id = `+uuid+` AND o.kind = 'table' AND o.removed_at IS NULL`, s.db, harmless)
	if err != nil {
		return err
	}
	defer rows.Close()
	got := map[string]map[string]map[string]bool{} // table to column to judged classes; true when somebody is exposed
	states := map[string]string{}
	for rows.Next() {
		var path, name, state string
		var field, class *string
		var exposed *bool
		if err := rows.Scan(&path, &name, &state, &field, &class, &exposed); err != nil {
			return err
		}
		key := path
		for _, t := range s.tables {
			if strings.HasSuffix(path, strings.ReplaceAll(t.Name, ".", "/")) || strings.HasSuffix(path, t.Name) {
				key = t.Name
			}
		}
		states[key] = state
		if got[key] == nil {
			got[key] = map[string]map[string]bool{}
		}
		if field != nil && slices.Contains(judgedClasses, *class) {
			if got[key][*field] == nil {
				got[key][*field] = map[string]bool{}
			}
			got[key][*field][*class] = *exposed
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var absent, unread, wrong []string
	columns := 0
	for _, t := range s.tables {
		if _, ok := states[t.Name]; !ok {
			absent = append(absent, t.Name)
			continue
		}
		if st := states[t.Name]; !s.opt.MetadataOnly && st != stateComplete && st != stateSampled {
			unread = append(unread, t.Name+" is "+st)
		}
		for column, want := range t.Columns {
			have := got[t.Name][column]
			columns++
			if !s.opt.MetadataOnly && !agrees(have, want) {
				wrong = append(wrong, fmt.Sprintf("%s.%s has %v and should have %v", t.Name, column, have, want))
			}
		}
	}
	s.res.check("database.tables", len(absent) == 0 && len(unread) == 0 && len(states) == len(s.tables), "%d tables, %d listed; missing: %s; not read: %s", len(s.tables), len(states), some(absent), some(unread))
	s.res.check("database.columns", len(wrong) == 0, "%d columns judged; wrong: %s", columns, some(wrong))
	return nil
}

// agrees reports whether every class that a column holds was found, and nothing
// else that would expose somebody.
func agrees(have map[string]bool, want []string) bool {
	for _, c := range want {
		if _, ok := have[c]; !ok {
			return false
		}
	}
	for c, exposed := range have {
		if exposed && !slices.Contains(want, c) {
			return false
		}
	}
	return true
}

// checkReaders asks the API who can read a sample of 200 objects and tables.
func (s *site) checkReaders(ctx context.Context) error {
	type target struct {
		id, what string
		want     []string
		prefix   string // the names that the truth covers
	}
	var targets []target
	rows, err := s.owner.Query(ctx, `SELECT 'obj_', id::text, path, kind, name FROM datactl.objects WHERE source_id = `+uuid+` AND kind = 'table' AND removed_at IS NULL ORDER BY path`, s.db)
	if err != nil {
		return err
	}
	tables := map[string]string{} // uuid to truth name
	for rows.Next() {
		var prefix, id, path, kind, name string
		if err := rows.Scan(&prefix, &id, &path, &kind, &name); err != nil {
			rows.Close()
			return err
		}
		for _, t := range s.tables {
			if strings.HasSuffix(path, strings.ReplaceAll(t.Name, ".", "/")) || strings.HasSuffix(path, t.Name) {
				tables[id] = t.Name
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	list, err := s.listedIDs(ctx)
	if err != nil {
		return err
	}
	for id, name := range tables {
		i := slices.IndexFunc(s.tables, func(t Table) bool { return t.Name == name })
		targets = append(targets, target{id: list.api(id), what: name, want: s.tables[i].Readers, prefix: "u_clerk_"})
	}
	slices.SortFunc(targets, func(a, b target) int { return strings.Compare(a.what, b.what) })
	files := 200 - len(targets)
	for k := range min(files, len(s.truth)) {
		o := s.truth[k*len(s.truth)/min(files, len(s.truth))]
		id, ok := list.byPath[o.Key]
		if !ok {
			continue // objects.listed reports it
		}
		targets = append(targets, target{id: list.api(id), what: o.Key, want: StoreReaders(o.Key, storeUsers(s.data.Objects)), prefix: "u-person-"})
	}
	// A few questions at a time, as a few people would ask them.
	var wrong []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := make([]error, len(targets))
	free := make(chan struct{}, 4)
	for i, t := range targets {
		free <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-free }()
			have, err := s.readers(ctx, t.id, t.prefix)
			if err != nil {
				errs[i] = fmt.Errorf("readers of %s: %w", t.what, err)
				return
			}
			want := slices.Sorted(slices.Values(t.want))
			if !slices.Equal(have, want) {
				mu.Lock()
				defer mu.Unlock()
				wrong = append(wrong, fmt.Sprintf("%s: %d readers, should be %d", t.what, len(have), len(want)))
			}
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	s.res.check("access.readers", len(wrong) == 0 && len(targets) >= min(200, len(s.truth)), "%d objects and tables asked; wrong: %s", len(targets), some(wrong))
	return nil
}

// readers asks who may read an object and keeps the accounts that the truth
// covers, in the order of their names.
func (s *site) readers(ctx context.Context, object, prefix string) ([]string, error) {
	var have []string
	for after := ""; ; {
		var page struct {
			Items []struct {
				Principal struct{ Name string } `json:"principal"`
			} `json:"items"`
			Next string `json:"next"`
		}
		if err := get(ctx, s.admin, s.url+"/api/v1/objects/"+object+"/access?state=allowed&limit=500"+after, &page); err != nil {
			return nil, err
		}
		for _, r := range page.Items {
			if strings.HasPrefix(r.Principal.Name, prefix) {
				have = append(have, r.Principal.Name)
			}
		}
		if page.Next == "" {
			slices.Sort(have)
			return have, nil
		}
		after = "&after=" + page.Next
	}
}

// ids finds the identifiers that the API gives to stored objects.
type idList struct {
	byPath map[string]string // path of a file to its value in the database
	byUUID map[string]string // to the identifier of the API
}

func (l idList) api(uuid string) string { return l.byUUID[uuid] }

func (s *site) listedIDs(ctx context.Context) (idList, error) {
	out := idList{byPath: map[string]string{}, byUUID: map[string]string{}}
	rows, err := s.owner.Query(ctx, `SELECT id::text, path, kind FROM datactl.objects WHERE (source_id = `+uuid+` OR source_id = datactl.id_from_text($2)) AND kind IN ('file','table') AND removed_at IS NULL`, s.files, s.db)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, path, kind string
		if err := rows.Scan(&id, &path, &kind); err != nil {
			return out, err
		}
		if kind == "file" {
			out.byPath[path] = id
		}
		api, err := apiID("obj", id)
		if err != nil {
			return out, err
		}
		out.byUUID[id] = api
	}
	return out, rows.Err()
}

// change applies the one percent of changes to the store.
func (s *site) change(ctx context.Context, changes []Change) (contentBytes int64, err error) {
	up := newUploader(ctx, s.store)
	defer func() { err = errors.Join(err, up.close()) }()
	for _, c := range changes {
		switch c.Op {
		case "edit", "new":
			o, body, contentType := s.data.Make(c.Index, c.Version)
			contentBytes += toRead(o)
			if err := up.put(o, body, contentType); err != nil {
				return 0, err
			}
		case "rename":
			contentBytes += toRead(s.truth[c.Index])
			if err := s.store.Rename(ctx, bucket, c.Key, c.NewKey); err != nil {
				return 0, err
			}
		case "delete":
			if err := s.store.Delete(ctx, bucket, c.Key); err != nil {
				return 0, err
			}
		}
	}
	return contentBytes, nil
}

// toRead is what the source has to serve for an object that is read.
func toRead(o Object) int64 {
	if o.State == stateDenied {
		return 0
	}
	return int64(min(o.Bytes, sampleLimit))
}

// checkChanged compares what the scan after the changes did with what was
// changed: nothing more and nothing less.
func (s *site) checkChanged(ctx context.Context, changes []Change, scan scanned) error {
	inv, err := s.inventory(ctx, s.files)
	if err != nil {
		return err
	}
	want := map[string]map[string]bool{"new": {}, "edited": {}, "missing": {}}
	for _, c := range changes {
		switch c.Op {
		case "new":
			want["new"][c.Key] = true
		case "edit":
			want["edited"][c.Key] = true
		case "rename":
			want["new"][c.NewKey], want["missing"][c.Key] = true, true
		case "delete":
			want["missing"][c.Key] = true
		}
	}
	got := map[string]map[string]bool{"new": {}, "edited": {}, "missing": {}}
	for k, o := range inv {
		at := func(t *time.Time) bool { return t != nil && t.Equal(scan.Started) }
		switch {
		case o.firstSeen.Equal(scan.Started):
			got["new"][k] = true
		case at(o.missingFrom):
			got["missing"][k] = true
		// An object that the scanning account may not read is tried again every
		// time; that is no change.
		case at(o.contentAt) && o.state != stateDenied:
			got["edited"][k] = true
		}
	}
	kinds := []string{"new", "edited", "missing"}
	if s.opt.MetadataOnly {
		kinds = []string{"new", "missing"} // an edit shows only when content is read
	}
	for _, kind := range kinds {
		var lost, extra []string
		for k := range want[kind] {
			if !got[kind][k] {
				lost = append(lost, k)
			}
		}
		for k := range got[kind] {
			if !want[kind][k] {
				extra = append(extra, k)
			}
		}
		s.res.check("changed."+kind, len(lost) == 0 && len(extra) == 0, "%d expected, %d found; not found: %s; found without a change: %s", len(want[kind]), len(got[kind]), some(lost), some(extra))
	}
	return nil
}
