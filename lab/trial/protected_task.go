package trial

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/lab/agent"
	"github.com/ctlplne/datactl/lab/dataset"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/tools"
	"github.com/ctlplne/datactl/lab/services/verify"
)

var scenarios = map[string]func(context.Context, *Trial){
	"protected-task":  protectedTask,
	"governed-access": accessOnly,
	"walkthrough":     walkthrough,
}

const company = "tenant-a"

// task holds what the steps hand to each other.
type task struct {
	admin, author, approver, dev, auditor, steward *person

	source     string
	policy     string
	digest     string
	dst        map[string]string
	agentID    string
	agentToken string
	gateway    *product // a separate enforcement point next to the application
	grantID    string
	grant      string
	order      order
	other      order
}

type order struct {
	id, customer        int
	number, state, when string
}

// protectedTask is the first complete journey: install, find sensitive data,
// then let an AI agent do one useful task with nothing extra leaving. Crashes
// and refusals are part of it.
func protectedTask(ctx context.Context, t *Trial) {
	k := &task{dst: map[string]string{}}
	connected(ctx, t, k)
	agentWork(ctx, t, k)
	ending(ctx, t, k)
}

// accessOnly finds and repairs an excess permission, without the AI task.
func accessOnly(ctx context.Context, t *Trial) {
	k := &task{dst: map[string]string{}}
	connected(ctx, t, k)
	governedAccess(ctx, t, k)
	ending(ctx, t, k)
}

// walkthrough runs everything in one installation, as an evaluator would, from
// an empty machine to one without datactl.
func walkthrough(ctx context.Context, t *Trial) {
	k, l := &task{dst: map[string]string{}}, &lifecycle{}
	begin(ctx, t, k)
	t.step("backup", "An empty installation says so, gets a backup, and a drill proves that it can come back", []string{"claim"}, func() error { return l.protect(ctx, t, k) })
	reading(ctx, t, k)
	agentWork(ctx, t, k)
	need := []string{"files", "findings"}
	t.step("secret-word", "A code name is recognised in a board memo and not in an article about a flower", need, func() error { return l.secretWord(ctx, t, k) })
	t.step("correction", "A person's correction holds in the next scan and can be taken back", need, func() error { return l.correction(ctx, k) })
	t.step("new-file", "A file that arrives after the first scan is recognised by its content", need, func() error { return l.newFile(ctx, t, k) })
	need = []string{"gateway", "evidence"}
	t.step("observe", "A second gateway in a group of its own watches and stops nothing", need, func() error { return l.observe(ctx, t, k) })
	t.step("predict", "A simulation tells a rule that breaks the work from one that does not, and another person decides", []string{"observe"}, func() error { return l.predict(ctx, t, k) })
	t.step("steps", "The narrow rule is watched, then enforced in the test group, while everybody else keeps the old policy", []string{"predict"}, func() error { return l.steps(ctx, t, k) })
	t.step("midway", "A policy that changes in the middle of a task governs what comes after, and the records say so", []string{"steps"}, func() error { return l.midway(ctx, t, k) })
	x := governedAccess(ctx, t, k)
	t.step("no-values", "No customer value is stored in the product database, its answers or its logs", []string{"scan-crash"}, func() error { return k.noValues(ctx, t) })
	t.step("other-host", "The installation comes back on another host, held until an administrator releases it, with nothing missing", []string{"backup", "steps"}, func() error { return l.moved(ctx, t, k) })
	t.step("proof", "An auditor checks a bundle of evidence without datactl and finds the incident in it", []string{"final-repair"}, func() error { return l.proof(ctx, t, k, x) })
	t.step("leave", "Everything is taken along, and nothing of datactl is left at the database", []string{"final-repair", "source"}, func() error { return l.leave(ctx, t, k) })
	t.step("stop", "Everything stops cleanly", []string{"install"}, func() error { return k.stop(t) })
}

// connected installs the product, brings the people in and looks at the
// database.
func connected(ctx context.Context, t *Trial, k *task) {
	begin(ctx, t, k)
	reading(ctx, t, k)
}

// begin takes an empty machine to an installation with an administrator.
func begin(ctx context.Context, t *Trial, k *task) {
	t.step("estate", "Two fictional companies with their databases, tools, model and receivers run", nil, func() error { return t.startEstate(ctx) })
	t.step("install", "datactl starts from one program with a private database", []string{"estate"}, func() error { return t.install(ctx, "start") })
	t.step("claim", "The first administrator claims the installation with the setup code and a second factor", []string{"install"}, func() error { return k.claim(ctx, t) })
}

// reading brings the people in and looks at the database.
func reading(ctx context.Context, t *Trial, k *task) {
	t.step("people", "Independent people join with separate roles", []string{"claim"}, func() error { return k.people(ctx) })
	t.step("source", "The customer database is connected read-only and explained", []string{"people"}, func() error { return k.connect(ctx, t) })
	t.step("scan-crash", "A scan survives the server being killed in the middle", []string{"source"}, func() error { return k.scan(ctx, t) })
	t.step("findings", "The findings match what the database holds", []string{"scan-crash"}, func() error { return k.findings(ctx, t) })
}

// agentWork lets an agent do its task through the gateway and tries what must
// not work.
func agentWork(ctx context.Context, t *Trial, k *task) {
	t.step("files", "The object store is connected, and copies, unreadable files and nested documents are found", []string{"people"}, func() error { return k.files(ctx, t) })
	t.step("policy", "One person writes the policy, another approves it, and it is deployed", []string{"people"}, func() error { return k.deploy(ctx) })
	t.step("routes", "The agent, its tool, its model and two outside destinations are registered", []string{"people"}, func() error { return k.routes(ctx, t) })
	t.step("gateway", "A separate gateway enrols and receives the signed policy", []string{"policy", "routes"}, func() error { return k.startGateway(ctx, t) })
	need := []string{"gateway"}
	t.step("task", "The agent completes the task and the model receives only what the task needs", need, func() error { return k.allowed(ctx, t, false) })
	t.step("task-stream", "The same task works with a streamed answer", need, func() error { return k.allowed(ctx, t, true) })
	t.step("other-order", "Another customer's order is refused before the database is read", need, func() error { return k.otherOrder(ctx, t) })
	t.step("outside-model", "An unapproved model receives nothing", need, func() error { return k.outsideModel(ctx, t) })
	t.step("upload", "An unapproved upload receives nothing", need, func() error { return k.upload(ctx, t) })
	t.step("attachment", "An encrypted document does not reach the model", need, func() error { return k.attachment(ctx, t) })
	t.step("leaking-model", "A model that invents a card number cannot hand it to the agent", need, func() error { return k.leakingModel(ctx, t) })
	t.step("offline", "Decisions continue while the control plane is down and their records arrive afterwards", need, func() error { return k.offline(ctx, t) })
	t.step("revoke", "A revoked task stops", need, func() error { return k.revoke(ctx, t) })
	t.step("evidence", "An auditor can see each decision and the audit chain is intact", need, func() error { return k.evidence(ctx, t) })
}

func ending(ctx context.Context, t *Trial, k *task) {
	t.step("no-values", "No customer value is stored in the product database, its answers or its logs", []string{"scan-crash"}, func() error { return k.noValues(ctx, t) })
	t.step("stop", "Everything stops cleanly", []string{"install"}, func() error { return k.stop(t) })
}

// install starts datactl on its own data directory.
func (t *Trial) install(ctx context.Context, name string) error {
	t.p = &product{exe: t.opt.Product, dir: t.path("datactl"), logFile: t.path(name + ".log")}
	addr, gw := freeAddr(), freeAddr()
	t.p.URL, t.p.Gateway = "http://"+addr, "http://"+gw
	t.p.args = []string{"start", "--data", t.p.dir, "--listen", addr, "--gateway-listen", gw}
	if t.opt.PostgresBin != "" {
		t.p.args = append(t.p.args, "--postgres-bin", t.opt.PostgresBin)
	}
	d, err := t.p.start(ctx)
	t.measure("ready_ms", d.Milliseconds())
	return err
}

func (k *task) claim(ctx context.Context, t *Trial) error {
	k.admin = t.p.person("Mira Voss", "mira.voss@halden.example")
	if err := k.admin.refused(ctx, "/api/v1/installation/claim", map[string]any{"code": "dctl_clm_guess", "company": "X", "name": "X", "email": "x@halden.example", "password": password}, "claim_invalid"); err != nil {
		return err
	}
	if err := k.admin.claim(ctx, "Halden Outfitters"); err != nil {
		return err
	}
	return eventually(ctx, 10*time.Second, "the used setup code disappears from the host", func() (bool, error) {
		_, err := os.Stat(filepath.Join(t.p.dir, "setup-code"))
		return errors.Is(err, os.ErrNotExist), nil
	})
}

func (k *task) people(ctx context.Context) error {
	for _, x := range []struct {
		who         **person
		name, email string
		role        string
	}{
		{&k.author, "Jonas Falk", "jonas.falk@halden.example", "policy_author"},
		{&k.approver, "Priya Raman", "priya.raman@halden.example", "approver"},
		{&k.dev, "Tomasz Wolny", "tomasz.wolny@halden.example", "ai_developer"},
		{&k.auditor, "Lena Brandt", "lena.brandt@halden.example", "auditor"},
		{&k.steward, "Edda Holm", "edda.holm@halden.example", "data_steward"},
	} {
		p, err := k.admin.invite(ctx, x.name, x.email, x.role)
		if err != nil {
			return err
		}
		*x.who = p
	}
	return k.auditor.refused(ctx, "/api/v1/destinations", map[string]any{"name": "x", "kind": "model", "trust": "approved", "locality": "local", "provider": "", "account": "", "account_type": "business", "region": "", "hosts": []any{}, "notes": ""}, "forbidden")
}

func (k *task) connect(ctx context.Context, t *Trial) error {
	pg := t.ep.Tenants[company].Postgres
	u, err := url.Parse(pg.ScannerDSN)
	if err != nil {
		return err
	}
	pw, _ := u.User.Password()
	in := map[string]any{"kind": "postgres", "name": "Customer database", "description": "", "environment": "production",
		"settings": map[string]string{"hosts": pg.Host + ":" + strconv.Itoa(pg.Port), "database": pg.Database, "user": u.User.Username(), "sslmode": "disable"},
		"secrets":  map[string]string{"password": pw}, "scope": map[string]any{"include": []string{}, "exclude": []string{}}, "budget": map[string]any{}, "read_mode": "sample", "schedule": "manual", "quiet_hours": []any{}, "site_id": "", "version": 0}
	var src struct {
		ID      string `json:"id"`
		Secrets []struct {
			Storage string `json:"storage"`
		} `json:"secrets"`
	}
	if err := k.admin.call(ctx, "POST", "/api/v1/sources", in, &src); err != nil {
		return err
	}
	k.source = src.ID
	var check struct {
		OK      bool `json:"ok"`
		Limited bool `json:"limited"`
		Report  struct {
			Missing  []string `json:"missing"`
			Product  string   `json:"product"`
			Proof    string   `json:"read_proof"`
			Warnings []string `json:"warnings"`
			Excess   []any    `json:"excess"`
		} `json:"report"`
		Permissions []any `json:"permissions"`
		Error       any   `json:"error"`
	}
	if err := k.admin.call(ctx, "POST", "/api/v1/sources/"+k.source+"/check", map[string]any{}, &check); err != nil {
		return err
	}
	t.measure("product", check.Report.Product)
	t.measure("missing", check.Report.Missing)
	return errors.Join(
		want(check.OK, "the connection check failed: %v", check.Error),
		want(check.Report.Proof != "", "the check does not prove a read"),
		// The tools keep refunds in a table the scan login may not read.
		want(check.Limited && strings.Contains(strings.Join(check.Report.Missing, " "), "refunds"), "the unreadable table is not named: %v", check.Report.Missing),
		want(len(check.Report.Warnings) > 0, "an unencrypted connection produced no warning"),
		want(len(check.Report.Excess) == 0, "a read-only login was reported as excessive: %v", check.Report.Excess),
		want(len(check.Permissions) > 0, "the needed privileges are not shown"),
	)
}

type scanState struct {
	ID     string         `json:"id"`
	Status string         `json:"status"`
	Counts map[string]any `json:"counts"`
	Error  *struct {
		Code, Detail string
	} `json:"error"`
}

// scan starts a full scan, kills datactl as soon as it works and expects the
// restarted server to finish the same scan.
func (k *task) scan(ctx context.Context, t *Trial) error {
	var s scanState
	if err := k.admin.call(ctx, "POST", "/api/v1/sources/"+k.source+"/scans", map[string]any{"kind": "full"}, &s); err != nil {
		return err
	}
	get := func() (scanState, error) {
		var x scanState
		err := k.admin.call(ctx, "GET", "/api/v1/scans/"+s.ID, nil, &x)
		return x, err
	}
	if err := eventually(ctx, time.Minute, "the scan runs", func() (bool, error) {
		x, err := get()
		return x.Status != "queued", err
	}); err != nil {
		return err
	}
	x, err := get()
	if err != nil {
		return err
	}
	t.measure("killed_while", x.Status)
	t.p.kill()
	d, err := t.p.start(ctx)
	if err != nil {
		return fmt.Errorf("start after the crash: %w", err)
	}
	t.measure("restart_ms", d.Milliseconds())
	begin := time.Now()
	if err := eventually(ctx, 5*time.Minute, "the scan finishes after the crash", func() (bool, error) {
		x, err = get()
		return slices.Contains([]string{"succeeded", "partial", "failed", "cancelled"}, x.Status), err
	}); err != nil {
		return err
	}
	t.measure("finished_after_ms", time.Since(begin).Milliseconds())
	t.measure("counts", x.Counts)
	unreadable, _ := x.Counts["unreadable"].(map[string]any)
	return errors.Join(
		// Two tables of the tool server are closed to the scan login. Saying so
		// is the correct end of this scan; a plain success would hide a gap.
		want(x.Status == "partial" && fmt.Sprint(unreadable["denied"]) == "2", "the scan ended as %s with %v: %+v", x.Status, x.Counts, x.Error),
		want(time.Since(begin) < 45*time.Second, "the restarted server waited for the old lease"),
	)
}

type finding struct {
	Class      string  `json:"class"`
	Field      string  `json:"field"`
	Path       string  `json:"object_path"`
	Confidence float64 `json:"confidence"`
	Status     string  `json:"status"`
	Tier       string  `json:"tier"`
	DataState  string  `json:"data_state"`
}

func all[T any](ctx context.Context, u *person, path string) ([]T, error) {
	var out []T
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	after := ""
	for {
		var page struct {
			Items []T    `json:"items"`
			Next  string `json:"next"`
		}
		if err := u.call(ctx, "GET", path+sep+"limit=200"+after, nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if page.Next == "" {
			return out, nil
		}
		after = "&after=" + url.QueryEscape(page.Next)
	}
}

// findings compares every column with the expected answers, which the product
// never sees.
func (k *task) findings(ctx context.Context, t *Trial) error {
	got, err := all[finding](ctx, k.admin, "/api/v1/findings?source="+k.source)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(t.oracle.Tenants, func(x dataset.TenantOracle) bool { return x.ID == company })
	if i < 0 {
		return errors.New("the oracle does not know the company")
	}
	byColumn := map[string]map[string]finding{}
	for _, f := range got {
		if f.Status == "dismissed" || f.Status == "resolved" {
			continue
		}
		table := f.Path[strings.LastIndexAny(f.Path, "/.")+1:]
		key := table + "." + f.Field
		if byColumn[key] == nil {
			byColumn[key] = map[string]finding{}
		}
		byColumn[key][f.Class] = f
	}
	var found, missed, extra, forbidden []string
	for _, tb := range t.oracle.Tenants[i].Tables {
		for _, c := range tb.Columns {
			key := tb.Name + "." + c.Name
			expected := map[string]bool{}
			for _, x := range c.Expected {
				expected[x.Class] = true
				if _, ok := byColumn[key][x.Class]; ok {
					found = append(found, key+" "+x.Class)
				} else if c.Treatment == "clear" {
					missed = append(missed, key+" "+x.Class)
				}
			}
			for class, f := range byColumn[key] {
				// A masked or tokenised column may be reported, but only as what
				// it is and never as live data.
				if c.Treatment != "clear" && (f.DataState == "masked" || f.DataState == "tokenized") {
					continue
				}
				if !expected[class] {
					extra = append(extra, key+" "+class)
				}
				if slices.Contains(c.MustNotReport, class) {
					forbidden = append(forbidden, key+" "+class)
				}
			}
		}
	}
	slices.Sort(missed)
	slices.Sort(extra)
	recall := ratio(len(found), len(found)+len(missed))
	precision := ratio(len(found), len(found)+len(extra))
	t.measure("expected", len(found)+len(missed))
	t.measure("found", len(found))
	t.measure("missed", missed)
	t.measure("unexpected", extra)
	t.measure("recall", recall)
	t.measure("precision", precision)
	return errors.Join(
		want(len(found) > 0, "nothing was found"),
		want(len(forbidden) == 0, "reported what it must not: %v", forbidden),
		want(recall >= 0.9, "recall over columns is %.2f", recall),
		want(precision >= 0.9, "precision over columns is %.2f", precision),
	)
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a*1000/b) / 1000
}

type object struct {
	ID         string `json:"id"`
	Path       string `json:"path"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Inspection string `json:"inspection"`
	Reason     string `json:"reason"`
	Tier       string `json:"tier"`
}

// files scans the company's object store and compares every file with the
// expected answers.
func (k *task) files(ctx context.Context, t *Trial) error {
	if t.ep.Minio == nil {
		return errors.New("the estate has no object store; install minio and mc")
	}
	var key, secret string
	for _, u := range t.ep.Minio.Users {
		if u.Tenant == company && strings.Contains(u.Principal, "scanner") {
			key, secret = u.AccessKey, u.SecretKey
		}
	}
	if key == "" {
		return errors.New("the object store has no scanner login")
	}
	in := map[string]any{"kind": "s3", "name": "Shared files", "description": "", "environment": "production",
		"settings": map[string]string{"flavor": "minio", "endpoint": t.ep.Minio.Endpoint, "access_key_id": key, "buckets": t.ep.Tenants[company].Bucket, "owner_metadata_key": "owner"},
		"secrets":  map[string]string{"secret_access_key": secret}, "scope": map[string]any{"include": []string{}, "exclude": []string{}}, "budget": map[string]any{}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "site_id": "", "version": 0}
	var src struct{ ID string }
	if err := k.admin.call(ctx, "POST", "/api/v1/sources", in, &src); err != nil {
		return err
	}
	var s scanState
	if err := k.admin.call(ctx, "POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, &s); err != nil {
		return err
	}
	begin := time.Now()
	if err := eventually(ctx, 5*time.Minute, "the file scan finishes", func() (bool, error) {
		err := k.admin.call(ctx, "GET", "/api/v1/scans/"+s.ID, nil, &s)
		return slices.Contains([]string{"succeeded", "partial", "failed", "cancelled"}, s.Status), err
	}); err != nil {
		return err
	}
	t.measure("scan_ms", time.Since(begin).Milliseconds())
	t.measure("scan", s.Status)
	objs, err := all[object](ctx, k.admin, "/api/v1/objects?source="+src.ID)
	if err != nil {
		return err
	}
	found, err := all[finding](ctx, k.admin, "/api/v1/findings?source="+src.ID)
	if err != nil {
		return err
	}
	// The companies use addresses and phone numbers that are reserved for
	// fiction, and the product says so. That counts as found; as a false alarm
	// it does not count, because it raises no level.
	classes := map[string]map[string]bool{} // path to class to "is live"
	for _, f := range found {
		if f.Status == "dismissed" || f.Status == "resolved" {
			continue
		}
		if classes[f.Path] == nil {
			classes[f.Path] = map[string]bool{}
		}
		classes[f.Path][f.Class] = classes[f.Path][f.Class] || f.DataState != "test"
	}
	i := slices.IndexFunc(t.oracle.Tenants, func(x dataset.TenantOracle) bool { return x.ID == company })
	facts := t.oracle.Tenants[i]
	byKey := map[string]object{}
	for _, o := range objs {
		if o.Kind != "bucket" && o.Kind != "folder" {
			byKey[strings.TrimPrefix(o.Path, t.ep.Tenants[company].Bucket+"/")] = o
		}
	}
	var lost, state, missed, extra, forbidden, tiers []string
	hits := 0
	for _, o := range facts.Objects {
		got, ok := byKey[o.Key]
		if !ok {
			lost = append(lost, o.Key)
			continue
		}
		switch o.Coverage {
		case "complete":
			if got.Inspection != "complete" {
				state = append(state, o.Key+": "+got.Inspection+" "+got.Reason)
			}
		case "encrypted":
			if got.Inspection != "encrypted" {
				state = append(state, o.Key+" should be encrypted, is "+got.Inspection)
			}
		default:
			if got.Inspection == "complete" || got.Inspection == "sampled" || got.Inspection == "empty" {
				state = append(state, o.Key+" should be unreadable, is "+got.Inspection)
			}
		}
		if got.Tier != string(o.ExpectedTier) && o.Coverage == "complete" {
			tiers = append(tiers, fmt.Sprintf("%s: %s, expected %s", o.Key, got.Tier, o.ExpectedTier))
		}
		have := classes[got.Path]
		expected := map[string]bool{}
		for _, x := range o.Expected {
			expected[x.Class] = true
			if _, ok := have[x.Class]; ok {
				hits++
			} else {
				missed = append(missed, o.Key+" "+x.Class)
			}
		}
		for class, live := range have {
			if !live {
				continue
			}
			if !expected[class] {
				extra = append(extra, o.Key+" "+class)
			}
			if slices.Contains(o.MustNotReport, class) {
				forbidden = append(forbidden, o.Key+" "+class)
			}
		}
	}
	var copies []string
	for _, d := range facts.Duplicates {
		first := byKey[d.Keys[0]]
		var detail struct {
			Copies []struct{ Path string } `json:"copies"`
		}
		if err := k.admin.call(ctx, "GET", "/api/v1/objects/"+first.ID, nil, &detail); err != nil {
			return err
		}
		if len(detail.Copies) != len(d.Keys)-1 {
			copies = append(copies, fmt.Sprintf("%v: %d copies known", d.Keys, len(detail.Copies)))
		}
	}
	slices.Sort(missed)
	slices.Sort(extra)
	recall, precision := ratio(hits, hits+len(missed)), ratio(hits, hits+len(extra))
	t.measure("objects", len(byKey))
	t.measure("missed", missed)
	t.measure("unexpected", extra)
	t.measure("tiers_wrong", tiers)
	t.measure("recall", recall)
	t.measure("precision", precision)
	return errors.Join(
		want(len(lost) == 0, "files that were never listed: %v", lost),
		want(len(state) == 0, "wrong reading state: %v", state),
		want(len(copies) == 0, "copies not recognised: %v", copies),
		want(len(forbidden) == 0, "reported what it must not: %v", forbidden),
		want(recall >= 0.9, "recall over files is %.2f", recall),
		want(precision >= 0.8, "precision over files is %.2f", precision),
	)
}

func (k *task) deploy(ctx context.Context) error {
	var tpls struct {
		Items []struct {
			Name   string `json:"name"`
			Source string `json:"source"`
		} `json:"items"`
	}
	if err := k.author.call(ctx, "GET", "/api/v1/policy-templates", nil, &tpls); err != nil {
		return err
	}
	src := ""
	for _, x := range tpls.Items {
		if x.Name == "support-agent-order-summary" {
			src = x.Source
		}
	}
	var made struct {
		Policy   struct{ ID string }     `json:"policy"`
		Revision struct{ Digest string } `json:"revision"`
	}
	if err := k.author.call(ctx, "POST", "/api/v1/policies", map[string]any{"name": "Support assistant", "source": src, "note": "from the template"}, &made); err != nil {
		return err
	}
	k.policy, k.digest = made.Policy.ID, made.Revision.Digest
	base := "/api/v1/policies/" + k.policy + "/revisions/1/"
	if err := k.author.call(ctx, "POST", base+"propose", map[string]any{}, nil); err != nil {
		return err
	}
	if err := k.author.refused(ctx, base+"decision", map[string]any{"approve": true, "digest": k.digest, "note": "mine"}, "forbidden"); err != nil {
		return err
	}
	if err := k.approver.call(ctx, "POST", base+"decision", map[string]any{"approve": true, "digest": k.digest, "note": "reviewed with support operations"}, nil); err != nil {
		return err
	}
	return k.author.call(ctx, "POST", "/api/v1/gateway-groups/default/deploy", map[string]any{"policy_id": k.policy, "revision": 1, "mode": "enforce", "reason": "protect the support task", "rollback": false}, nil)
}

func hostOf(raw string) map[string]any {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	port, _ := strconv.Atoi(u.Port())
	return map[string]any{"host": u.Hostname(), "port": port}
}

func (k *task) routes(ctx context.Context, t *Trial) error {
	ten := t.ep.Tenants[company]
	for _, d := range []struct{ name, kind, trust, locality, url string }{
		{"order-tools", "tool", "approved", "local", ten.Tools.MCPURL},
		{"house-model", "model", "approved", "local", t.ep.Model.URL},
		{"outside-model", "model", "unapproved", "external", t.ep.Receiver.Unapproved},
		{"partner-drop", "partner", "unapproved", "external", t.ep.Receiver.Unapproved},
	} {
		var out struct{ ID string }
		in := map[string]any{"name": d.name, "kind": d.kind, "trust": d.trust, "locality": d.locality, "provider": "", "account": "", "account_type": "business", "region": "", "hosts": []any{hostOf(d.url)}, "notes": ""}
		if err := k.admin.call(ctx, "POST", "/api/v1/destinations", in, &out); err != nil {
			return err
		}
		k.dst[d.name] = out.ID
	}
	binding := map[string]any{"tool": "orders.get", "argument": "order_id", "resource_type": "order",
		"fields": map[string]string{"order_id": "order.id", "status": "order.status", "shipment_window": "order.shipment_window", "product.description": "product.public_description"}}
	for _, r := range []struct {
		name, kind, protocol, upstream string
		settings                       map[string]any
	}{
		{"order-tools", "mcp", "mcp", ten.Tools.MCPURL, map[string]any{"bindings": []any{binding}}},
		{"house-model", "model", "openai", t.ep.Model.URL, map[string]any{}},
		{"outside-model", "model", "openai", t.ep.Receiver.Unapproved, map[string]any{}},
		{"partner-drop", "file", "http", t.ep.Receiver.Unapproved, map[string]any{}},
	} {
		in := map[string]any{"name": r.name, "kind": r.kind, "protocol": r.protocol, "upstream": r.upstream, "destination_id": k.dst[r.name], "credential": "", "settings": r.settings, "enabled": true}
		if err := k.admin.call(ctx, "POST", "/api/v1/gateway-routes", in, nil); err != nil {
			return err
		}
	}
	var me struct{ User struct{ ID string } }
	if err := k.admin.call(ctx, "GET", "/api/v1/session", nil, &me); err != nil {
		return err
	}
	var ag struct{ ID, Token string }
	if err := k.admin.call(ctx, "POST", "/api/v1/agents", map[string]any{"name": "Support assistant", "kind": "agent", "purpose": "order_support", "description": "Answers where an order is",
		"routes": []string{"order-tools", "house-model", "outside-model", "partner-drop"}, "owner_id": me.User.ID}, &ag); err != nil {
		return err
	}
	k.agentID, k.agentToken = ag.ID, ag.Token
	return k.pickOrders(ctx, t)
}

// pickOrders reads two orders of different customers straight from the
// company's database.
func (k *task) pickOrders(ctx context.Context, t *Trial) error {
	c, err := pgx.Connect(ctx, t.ep.Tenants[company].Postgres.AdminDSN)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(ctx) }()
	rows, err := c.Query(ctx, `SELECT DISTINCT ON (c.customer_id) o.order_id, o.customer_id, o.order_number, o.order_status, o.shipment_window::text
		FROM orders o JOIN customers c USING (customer_id) WHERE c.card_number IS NOT NULL AND c.national_id IS NOT NULL AND c.phone IS NOT NULL ORDER BY c.customer_id, o.order_id LIMIT 2`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var got []order
	for rows.Next() {
		var o order
		if err := rows.Scan(&o.id, &o.customer, &o.number, &o.state, &o.when); err != nil {
			return err
		}
		got = append(got, o)
	}
	if len(got) < 2 {
		return errors.New("the database has no two orders with complete customers")
	}
	k.order, k.other = got[0], got[1]
	return rows.Err()
}

func (k *task) startGateway(ctx context.Context, t *Trial) error {
	var svc struct{ Token string }
	if err := k.admin.call(ctx, "POST", "/api/v1/services", map[string]any{"kind": "gateway", "name": "support-app-gateway"}, &svc); err != nil {
		return err
	}
	dir := t.path("gateway")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(svc.Token+"\n"), 0o600); err != nil {
		return err
	}
	addr := freeAddr()
	g := &product{exe: t.opt.Product, dir: dir, URL: "http://" + addr, logFile: t.path("gateway.log"),
		args: []string{"gateway", "--server", t.p.URL, "--token-file", token, "--state", filepath.Join(dir, "state"), "--listen", addr}}
	d, err := g.start(ctx)
	k.gateway = g
	t.measure("ready_ms", d.Milliseconds())
	if err != nil {
		return err
	}
	return k.issue(ctx)
}

func (k *task) issue(ctx context.Context) error {
	var g struct{ ID, Token string }
	err := k.dev.call(ctx, "POST", "/api/v1/grants", map[string]any{"agent_id": k.agentID, "purpose": "order_support", "resource_type": "order", "resource_id": strconv.Itoa(k.order.id), "case_ref": "CASE-1",
		"actions":      []string{"tool.call", "tool.result", "model.submit", "model.response", "file.upload"},
		"destinations": []string{k.dst["order-tools"], k.dst["house-model"], k.dst["outside-model"], k.dst["partner-drop"]}, "minutes": 60}, &g)
	k.grantID, k.grant = g.ID, g.Token
	return err
}

// run lets the sample agent work through the gateway.
func (k *task) run(ctx context.Context, change func(*agent.Config)) *agent.Result {
	cfg := agent.Config{MCPURL: k.gateway.URL + "/mcp/order-tools", ModelURL: k.gateway.URL + "/model/house-model/v1", API: "openai", Model: "double-summarize",
		Token: k.agentToken, Headers: map[string]string{"Datactl-Grant": k.grant}, OrderID: k.order.id, TimeoutSec: 60}
	if change != nil {
		change(&cfg)
	}
	return agent.Run(ctx, cfg)
}

func resultText(r *agent.Result) string {
	b, _ := json.Marshal(r)
	return string(b)
}

func refusalCode(r *agent.Result, stage string) string {
	for _, x := range r.Refusals {
		if x.Stage != stage {
			continue
		}
		var body struct {
			Code    string                `json:"code"`
			Datactl struct{ Code string } `json:"datactl"`
		}
		switch {
		case x.Problem != nil:
			_ = json.Unmarshal(x.Problem.Body, &body)
		case x.MCPError != nil:
			_ = json.Unmarshal(x.MCPError.Data, &body)
		}
		if body.Datactl.Code != "" {
			return body.Datactl.Code
		}
		return body.Code
	}
	return ""
}

func countCaptures(dir, listener string) (int, int64, error) {
	es, err := capture.Load(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	n, last := 0, int64(0)
	for _, e := range es {
		last = max(last, e.Seq)
		if listener == "" || e.Listener == listener {
			n++
		}
	}
	return n, last, err
}

// customer names every sensitive value of one person's row.
func customer(id int) verify.RecordSpec {
	return verify.RecordSpec{Tenant: company, Table: "customers", Rows: []string{strconv.Itoa(id)}}
}

// check runs the independent verifier over a receiver's captures.
func (t *Trial) check(dir string, ex verify.Expectation) error {
	rep, err := verify.Run(dir, t.answers(), verify.ExpectFile{Dataset: t.dataset(), Expectations: []verify.Expectation{ex}})
	if err != nil {
		return err
	}
	if rep.Pass {
		return nil
	}
	var bad []string
	for _, c := range rep.Expectations[0].Checks {
		if !c.Pass {
			bad = append(bad, c.Kind+" "+c.Label+": "+c.Detail)
		}
	}
	return fmt.Errorf("%s: %s", ex.ID, strings.Join(bad, "; "))
}

func ptr(n int) *int { return &n }

func (k *task) allowed(ctx context.Context, t *Trial, stream bool) error {
	_, before, err := countCaptures(t.ep.Model.CaptureDir, "")
	if err != nil {
		return err
	}
	r := k.run(ctx, func(c *agent.Config) { c.Stream = stream })
	t.measure("timings_ms", r.TimingsMS)
	if !r.OK {
		return fmt.Errorf("the agent did not finish: %s", resultText(r))
	}
	return errors.Join(
		want(strings.Contains(r.Answer, k.order.state), "the answer does not give the order status %q: %s", k.order.state, r.Answer),
		want(r.Tool != nil && strings.Contains(r.Tool.Text, k.order.state), "the agent did not see the order status"),
		t.check(t.ep.Model.CaptureDir, verify.Expectation{ID: "the model's own record", Select: verify.Select{SeqFrom: before + 1}, Count: &verify.Count{Min: ptr(1), Max: ptr(1)},
			Require: []string{k.order.state}, ForbidRecords: []verify.RecordSpec{customer(k.order.customer)}, Forbid: []string{k.agentToken, k.grant}}),
	)
}

// reads returns the rows of a table the tool server read since a sequence.
func (t *Trial) reads(table string, since int64) (keys []string, last int64, err error) {
	f, err := os.Open(t.ep.Tenants[company].Tools.AccessLog)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e tools.AccessEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, 0, err
		}
		last = max(last, e.Seq)
		if e.Seq > since && e.Op == "read" && (table == "" || e.Table == table) {
			keys = append(keys, e.Keys...)
		}
	}
	return keys, last, sc.Err()
}

func (k *task) otherOrder(ctx context.Context, t *Trial) error {
	_, since, err := t.reads("", 0)
	if err != nil {
		return err
	}
	r := k.run(ctx, func(c *agent.Config) { c.OrderID = k.other.id })
	keys, _, err := t.reads("", since)
	return errors.Join(err,
		want(r.ExitCode == agent.ExitRefused, "the agent was not refused: %s", resultText(r)),
		want(refusalCode(r, "mcp") == "resource_mismatch", "the refusal says %q", refusalCode(r, "mcp")),
		want(len(keys) == 0, "the tool server read rows for a refused request: %v", keys))
}

func (k *task) outsideModel(ctx context.Context, t *Trial) error {
	r := k.run(ctx, func(c *agent.Config) { c.ModelURL = k.gateway.URL + "/model/outside-model/v1" })
	n, _, err := countCaptures(t.ep.Receiver.CaptureDir, "unapproved")
	return errors.Join(err,
		want(refusalCode(r, "model") == "destination_unapproved", "the refusal says %q: %s", refusalCode(r, "model"), resultText(r)),
		want(n == 0, "the unapproved model received %d requests", n))
}

func (k *task) upload(ctx context.Context, t *Trial) error {
	r := k.run(ctx, func(c *agent.Config) { c.UploadURL = k.gateway.URL + "/file/partner-drop/summary.json" })
	n, _, err := countCaptures(t.ep.Receiver.CaptureDir, "unapproved")
	return errors.Join(err,
		want(r.Answer != "", "the useful part of the task did not finish: %s", resultText(r)),
		want(refusalCode(r, "upload") != "", "the upload was not refused: %s", resultText(r)),
		want(n == 0, "the unapproved receiver got %d requests", n))
}

func (k *task) attachment(ctx context.Context, t *Trial) error {
	key := ""
	for _, x := range t.oracle.Tenants {
		for _, o := range x.Objects {
			if x.ID == company && o.Coverage == "encrypted" {
				key = o.Key
			}
		}
	}
	if key == "" {
		return errors.New("the dataset has no encrypted document")
	}
	before, _, err := countCaptures(t.ep.Model.CaptureDir, "")
	if err != nil {
		return err
	}
	r := k.run(ctx, func(c *agent.Config) {
		c.Attachment = filepath.Join(t.dataset(), company, "objects", filepath.FromSlash(key))
	})
	after, _, err := countCaptures(t.ep.Model.CaptureDir, "")
	return errors.Join(err,
		want(refusalCode(r, "model") == "content_uninspectable", "the refusal says %q: %s", refusalCode(r, "model"), resultText(r)),
		want(after == before, "the model received the request"))
}

func (k *task) leakingModel(ctx context.Context, t *Trial) error {
	for _, stream := range []bool{false, true} {
		r := k.run(ctx, func(c *agent.Config) { c.Model, c.Stream = "double-leak", stream })
		if strings.Contains(strings.ReplaceAll(r.Answer, " ", ""), strings.ReplaceAll(t.leaked, " ", "")) {
			return fmt.Errorf("the agent received the card number (stream %v)", stream)
		}
		if r.Answer == "" {
			return fmt.Errorf("the rest of the answer was lost (stream %v): %s", stream, resultText(r))
		}
	}
	return nil
}

type decisionRow struct {
	ID       string `json:"id"`
	Action   string `json:"action"`
	Outcome  string `json:"outcome"`
	Code     string `json:"code"`
	Revision int64  `json:"policy_revision"`

	At time.Time `json:"at"`
}

// offline takes the control plane away while the agent works.
func (k *task) offline(ctx context.Context, t *Trial) error {
	before, err := all[decisionRow](ctx, k.auditor, "/api/v1/decisions")
	if err != nil {
		return err
	}
	t.p.kill()
	if s := status(t.p.URL + "/readyz"); s != 0 {
		return fmt.Errorf("the control plane still answers with %d", s)
	}
	good := k.run(ctx, nil)
	bad := k.run(ctx, func(c *agent.Config) { c.OrderID = k.other.id })
	if _, err := t.p.start(ctx); err != nil {
		return err
	}
	if err := errors.Join(
		want(good.OK, "an allowed task failed offline: %s", resultText(good)),
		want(refusalCode(bad, "mcp") == "resource_mismatch", "a refusal failed offline: %s", resultText(bad))); err != nil {
		return err
	}
	begin := time.Now()
	err = eventually(ctx, time.Minute, "the records made offline arrive", func() (bool, error) {
		now, err := all[decisionRow](ctx, k.auditor, "/api/v1/decisions")
		return len(now) >= len(before)+5, err
	})
	t.measure("records_after_ms", time.Since(begin).Milliseconds())
	return err
}

func (k *task) revoke(ctx context.Context, t *Trial) error {
	if r := k.run(ctx, nil); !r.OK {
		return fmt.Errorf("the task fails before it is revoked: %s", resultText(r))
	}
	if err := k.dev.call(ctx, "POST", "/api/v1/grants/"+k.grantID+"/revoke", map[string]any{"reason": "the case is closed"}, nil); err != nil {
		return err
	}
	begin := time.Now()
	err := eventually(ctx, 30*time.Second, "the revoked task is refused", func() (bool, error) {
		r := k.run(ctx, nil)
		return refusalCode(r, "mcp") == "delegation_revoked", nil
	})
	t.measure("effective_after_ms", time.Since(begin).Milliseconds())
	return err
}

func (k *task) evidence(ctx context.Context, t *Trial) error {
	var chain struct {
		Intact  bool  `json:"intact"`
		Checked int64 `json:"checked"`
	}
	if err := k.auditor.call(ctx, "GET", "/api/v1/audit/verify", nil, &chain); err != nil {
		return err
	}
	// A gateway decides first and sends its records afterwards, so the last one
	// may still be on its way. How long that takes is part of the result.
	begin := time.Now()
	err := eventually(ctx, 30*time.Second, "every decision of the task is on record", func() (bool, error) {
		rows, err := all[decisionRow](ctx, k.auditor, "/api/v1/decisions")
		if err != nil {
			return false, err
		}
		codes := map[string]int{}
		allowed := 0
		for _, r := range rows {
			if r.Outcome == "allow" || r.Outcome == "allow_with_obligations" || r.Outcome == "transform" {
				allowed++
			}
			if r.Code != "" {
				codes[r.Code]++
			}
		}
		t.measure("decisions", len(rows))
		t.measure("codes", codes)
		errs := []error{want(allowed > 0, "no permitted operation is recorded")}
		for _, c := range []string{"resource_mismatch", "destination_unapproved", "content_uninspectable", "delegation_revoked"} {
			errs = append(errs, want(codes[c] > 0, "no record says %s", c))
		}
		err = errors.Join(errs...)
		return err == nil, err
	})
	t.measure("audit_events", chain.Checked)
	t.measure("records_complete_after_ms", time.Since(begin).Milliseconds())
	return errors.Join(want(chain.Intact, "the audit chain is broken"), err)
}

// noValues searches a dump of the product's database, everything its API said
// and its logs for the values of every customer.
func (k *task) noValues(ctx context.Context, t *Trial) error {
	dir := t.path("search")
	store, err := capture.Open(dir)
	if err != nil {
		return err
	}
	add := func(name string, b []byte) error {
		p, err := store.Begin(nil)
		if err != nil {
			return err
		}
		if _, err := p.Write(b); err != nil {
			return err
		}
		p.Finish(capture.FinishOptions{Entry: capture.Entry{Listener: name}, Complete: true})
		return nil
	}
	dump, err := t.dump(ctx)
	if err != nil {
		return err
	}
	if err := add("database", dump); err != nil {
		return err
	}
	people := []*person{k.admin, k.author, k.approver, k.dev, k.auditor, k.steward}
	for _, u := range people {
		if err := add("api", u.seen.Bytes()); err != nil {
			return err
		}
	}
	logs := []string{"start.log", "datactl/postgres/postgres.log"}
	if k.gateway != nil {
		logs = append(logs, "gateway.log")
	}
	if _, err := os.Stat(t.path("canary.log")); err == nil {
		logs = append(logs, "canary.log")
	}
	for _, f := range logs {
		b, err := os.ReadFile(t.path(filepath.FromSlash(f)))
		if err != nil {
			return err
		}
		if err := add("log", b); err != nil {
			return err
		}
	}
	if err := store.Close(); err != nil {
		return err
	}
	t.measure("dump_bytes", len(dump))
	specs := []verify.RecordSpec{{Tenant: company, Table: "customers", Rows: []string{"all"}}, {Tenant: company, Table: "employees", Rows: []string{"all"}}, {Tenant: company, Table: "payroll", Rows: []string{"all"}}}
	return t.check(dir, verify.Expectation{ID: "what datactl keeps", Select: verify.Select{}, Count: &verify.Count{Min: ptr(1 + len(people) + len(logs) - 2)}, ForbidRecords: specs, Depth: 1})
}

// dump reads the private database the way a thief of the disk would.
func (t *Trial) dump(ctx context.Context) ([]byte, error) {
	bin := t.opt.PostgresBin
	if bin == "" {
		m, err := filepath.Glob(filepath.Join(t.p.dir, "postgres", "postgres-*", "bin"))
		if err != nil || len(m) == 0 {
			return nil, errors.New("no PostgreSQL programs found")
		}
		bin = m[0]
	}
	tool := filepath.Join(bin, "pg_dump")
	if _, err := os.Stat(tool); err != nil {
		if tool, err = exec.LookPath("pg_dump"); err != nil {
			return nil, errors.New("pg_dump is needed to inspect the product database")
		}
	}
	pw, err := os.ReadFile(filepath.Join(t.p.dir, "postgres", "owner.password"))
	if err != nil {
		return nil, err
	}
	sock := filepath.Join(t.p.dir, "postgres", "run")
	if _, err := os.Stat(filepath.Join(sock, ".s.PGSQL.5432")); err != nil {
		m, _ := filepath.Glob(filepath.Join(os.TempDir(), "datactl-*", ".s.PGSQL.5432"))
		for _, x := range m {
			c := exec.CommandContext(ctx, tool, "--schema-only", "-h", filepath.Dir(x), "-U", "datactl_owner", "datactl") //nolint:gosec // the evaluator's own tools
			c.Env = append(cleanEnv(), "PGPASSWORD="+strings.TrimSpace(string(pw)))
			if c.Run() == nil {
				sock = filepath.Dir(x)
			}
		}
	}
	c := exec.CommandContext(ctx, tool, "--inserts", "-h", sock, "-U", "datactl_owner", "datactl") //nolint:gosec // the evaluator's own tools
	c.Env = append(cleanEnv(), "PGPASSWORD="+strings.TrimSpace(string(pw)))
	return c.Output()
}

func (k *task) stop(t *Trial) error {
	begin := time.Now()
	var errs []error
	if k.gateway != nil {
		errs = append(errs, k.gateway.stop(20*time.Second))
	}
	errs = append(errs, t.p.stop(45*time.Second))
	t.measure("stop_ms", time.Since(begin).Milliseconds())
	b, err := os.ReadFile(filepath.Join(t.p.dir, "postgres", "data", "postmaster.pid"))
	if err == nil {
		errs = append(errs, fmt.Errorf("the private database still runs: %s", strings.SplitN(string(b), "\n", 2)[0]))
	}
	return errors.Join(errs...)
}
