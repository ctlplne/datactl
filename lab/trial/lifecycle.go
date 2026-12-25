package trial

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
)

// The parts of the walkthrough that are about the installation as a whole: an
// empty start with a backup, what a person's correction changes, a policy that
// goes out in steps, a restore on another host, and leaving with everything.

// codename is the acquisition project of the company in the dataset. The same
// word is a flower in a public article.
const codename = "Larkspur"

type lifecycle struct {
	keys     string // directory of the recovery key
	backups  string
	canary   *product
	policies map[string]int64 // name of a draft to its revision
	files    string           // the source of the shared files
}

// cli runs a command of the product.
func (t *Trial) cli(ctx context.Context, args ...string) error {
	c := exec.CommandContext(ctx, t.opt.Product, args...) //nolint:gosec // the program under test
	c.Env = cleanEnv()
	out, err := c.CombinedOutput()
	if err != nil {
		text := strings.TrimSpace(string(out))
		return fmt.Errorf("datactl %s: %w: %s", strings.Join(args[:min(2, len(args))], " "), err, text[max(0, len(text)-600):])
	}
	return nil
}

func (t *Trial) postgresArgs() []string {
	if t.opt.PostgresBin == "" {
		return nil
	}
	return []string{"--postgres-bin", t.opt.PostgresBin}
}

type backupState struct {
	Protected bool     `json:"protected"`
	Problems  []string `json:"problems"`
	Last      *struct {
		Name string `json:"name"`
	} `json:"last_backup"`
	Drill *struct {
		Name string `json:"name"`
	} `json:"last_drill"`
}

// newest returns the last backup in the store.
func (l *lifecycle) newest() (string, error) {
	m, err := filepath.Glob(filepath.Join(l.backups, "*.dbk"))
	if err != nil || len(m) == 0 {
		return "", errors.New("there is no backup file")
	}
	slices.SortFunc(m, func(a, b string) int {
		x, _ := os.Stat(a)
		y, _ := os.Stat(b)
		if x == nil || y == nil {
			return strings.Compare(a, b)
		}
		return x.ModTime().Compare(y.ModTime())
	})
	return m[len(m)-1], nil
}

// protect looks at an installation that nobody has filled yet and gives it a
// backup, before anything is worth losing.
func (l *lifecycle) protect(ctx context.Context, t *Trial, k *task) error {
	sources, err := all[struct{ ID string }](ctx, k.admin, "/api/v1/sources")
	if err != nil {
		return err
	}
	found, err := all[finding](ctx, k.admin, "/api/v1/findings")
	if err != nil {
		return err
	}
	var b backupState
	if err := k.admin.call(ctx, "GET", "/api/v1/backups", nil, &b); err != nil {
		return err
	}
	if err := errors.Join(want(len(sources) == 0 && len(found) == 0, "a new installation shows %d sources and %d findings", len(sources), len(found)),
		want(!b.Protected && b.Last == nil, "an installation without a backup says that it is protected")); err != nil {
		return err
	}
	l.keys, l.backups = t.path("keys"), t.path("backups")
	if err := t.cli(ctx, "backup", "new-key", "--out", l.keys, "--root-key-file", filepath.Join(t.p.dir, "root.key")); err != nil {
		return err
	}
	if err := t.p.stop(45 * time.Second); err != nil {
		return err
	}
	t.p.args = append(t.p.args, "--backup-to", l.backups, "--recovery-key", filepath.Join(l.keys, "recovery.pub"), "--backup-every", "1h")
	if _, err := t.p.start(ctx); err != nil {
		return fmt.Errorf("start with a backup: %w", err)
	}
	if err := eventually(ctx, 2*time.Minute, "the first backup is written", func() (bool, error) {
		b = backupState{}
		err := k.admin.call(ctx, "GET", "/api/v1/backups", nil, &b)
		return b.Last != nil, err
	}); err != nil {
		return err
	}
	file, err := l.newest()
	if err != nil {
		return err
	}
	secret := []string{"--key", filepath.Join(l.keys, "recovery.key"), "--signer", filepath.Join(l.keys, "signer.pub")}
	if err := t.cli(ctx, append([]string{"backup", "check", file}, secret...)...); err != nil {
		return err
	}
	begin := time.Now()
	if err := t.cli(ctx, append(append([]string{"backup", "drill", file, "--data", t.p.dir}, secret...), t.postgresArgs()...)...); err != nil {
		return err
	}
	t.measure("drill_ms", time.Since(begin).Milliseconds())
	b = backupState{}
	if err := k.admin.call(ctx, "GET", "/api/v1/backups", nil, &b); err != nil {
		return err
	}
	return want(b.Protected && b.Drill != nil, "after a backup and a drill it is not protected: %v", b.Problems)
}

// scanFiles reads the shared files again and returns what the scan counted.
func (l *lifecycle) scanFiles(ctx context.Context, k *task, kind string) (scanState, error) {
	var s scanState
	if err := k.admin.call(ctx, "POST", "/api/v1/sources/"+l.files+"/scans", map[string]any{"kind": kind}, &s); err != nil {
		return s, err
	}
	err := eventually(ctx, 5*time.Minute, "the scan of the files finishes", func() (bool, error) {
		err := k.admin.call(ctx, "GET", "/api/v1/scans/"+s.ID, nil, &s)
		return slices.Contains([]string{"succeeded", "partial", "failed", "cancelled"}, s.Status), err
	})
	return s, err
}

// byPath returns the open findings of the shared files, by path and class.
func (l *lifecycle) byPath(ctx context.Context, k *task) (map[string]map[string]finding, error) {
	list, err := all[finding](ctx, k.admin, "/api/v1/findings?source="+l.files)
	out := map[string]map[string]finding{}
	for _, f := range list {
		if f.Status == "dismissed" || f.Status == "resolved" {
			continue
		}
		if out[f.Path] == nil {
			out[f.Path] = map[string]finding{}
		}
		out[f.Path][f.Class] = f
	}
	return out, err
}

// source finds the source of the shared files.
func (l *lifecycle) source(ctx context.Context, k *task) error {
	list, err := all[struct{ ID, Name string }](ctx, k.admin, "/api/v1/sources")
	for _, s := range list {
		if s.Name == "Shared files" {
			l.files = s.ID
		}
	}
	return errors.Join(err, want(l.files != "", "the shared files are no source"))
}

// secretWord teaches datactl a word that is secret in a board memo and a
// flower in a public article, and sees what the next scan makes of it.
func (l *lifecycle) secretWord(ctx context.Context, t *Trial, k *task) error {
	if err := l.source(ctx, k); err != nil {
		return err
	}
	var rule struct {
		ID, Class, Status string
	}
	in := map[string]any{"kind": "term", "class": "", "name": "Project " + codename, "new_class": map[string]any{"name": "Project " + codename, "tier": "restricted", "description": "The acquisition that the board is preparing"},
		"term":              map[string]any{"terms": []string{codename}, "case_sensitive": false, "bias": -0.6},
		"positive_examples": []string{"The board approved the offer under the code name Project " + codename + " before quarter end.", "Project " + codename + ": proposed acquisition, strictly confidential"},
		"negative_examples": []string{"The " + strings.ToLower(codename) + " comes into flower along the old pasture.", "Gardeners value the " + strings.ToLower(codename) + " for its late colour."}}
	if err := k.steward.call(ctx, "POST", "/api/v1/classifier-rules", in, &rule); err != nil {
		return err
	}
	if err := errors.Join(want(rule.Status == "draft", "a new rule starts as %s", rule.Status), k.steward.call(ctx, "POST", "/api/v1/classifier-rules/"+rule.ID+"/activate", map[string]any{}, &rule)); err != nil {
		return err
	}
	if _, err := l.scanFiles(ctx, k, "full"); err != nil {
		return err
	}
	after, err := l.byPath(ctx, k)
	if err != nil {
		return err
	}
	memo, article := 0, 0
	for path, classes := range after {
		if _, ok := classes[rule.Class]; !ok {
			continue
		}
		switch {
		case strings.Contains(path, "board/"):
			memo++
		case strings.Contains(path, "public/"):
			article++
		}
	}
	t.measure("class", rule.Class)
	return errors.Join(want(memo == 1, "the board memo is recognised %d times", memo), want(article == 0, "the article about the flower is called secret"))
}

// correction dismisses a class for one field and expects the next scan to
// respect that, then takes the decision back.
func (l *lifecycle) correction(ctx context.Context, k *task) error {
	phone := func() (f finding, id string, err error) {
		list, err := all[struct {
			finding
			ID string `json:"id"`
		}](ctx, k.admin, "/api/v1/findings?source="+k.source)
		for _, x := range list {
			if x.Class == "personal.phone" && strings.HasSuffix(x.Path, "customers") && x.Field == "phone" {
				return x.finding, x.ID, err
			}
		}
		return f, "", errors.Join(err, errors.New("no finding for the phone numbers of the customers"))
	}
	_, id, err := phone()
	if err != nil {
		return err
	}
	var out struct {
		Rule *struct{ ID, Status string } `json:"rule"`
	}
	if err := k.steward.call(ctx, "POST", "/api/v1/findings/"+id+"/review", map[string]any{"action": "dismiss", "apply_to": "source_field", "reason": "These are the numbers of our own service desk.", "to_class": ""}, &out); err != nil {
		return err
	}
	if out.Rule == nil || out.Rule.Status != "draft" {
		return fmt.Errorf("a dismissal for the field drafts no rule: %+v", out.Rule)
	}
	if err := k.steward.call(ctx, "POST", "/api/v1/classifier-rules/"+out.Rule.ID+"/activate", map[string]any{}, nil); err != nil {
		return err
	}
	if err := k.rescan(ctx); err != nil {
		return err
	}
	f, _, err := phone()
	if err != nil {
		return err
	}
	if err := want(f.Status == "dismissed" || f.Status == "resolved", "the next scan brought the dismissed finding back as %s", f.Status); err != nil {
		return err
	}
	// The desk was wrong about it.
	if err := errors.Join(k.steward.call(ctx, "POST", "/api/v1/classifier-rules/"+out.Rule.ID+"/retire", map[string]any{}, nil),
		k.steward.call(ctx, "POST", "/api/v1/findings/"+id+"/review", map[string]any{"action": "reopen", "apply_to": "finding", "reason": "They are numbers of customers after all.", "to_class": ""}, nil)); err != nil {
		return err
	}
	if err := k.rescan(ctx); err != nil {
		return err
	}
	f, _, err = phone()
	return errors.Join(err, want(f.Status == "open" || f.Status == "confirmed", "after the decision was taken back the finding is %s", f.Status))
}

// rescan reads the database again.
func (k *task) rescan(ctx context.Context) error {
	var s scanState
	if err := k.admin.call(ctx, "POST", "/api/v1/sources/"+k.source+"/scans", map[string]any{"kind": "full"}, &s); err != nil {
		return err
	}
	return eventually(ctx, 5*time.Minute, "the database is read again", func() (bool, error) {
		err := k.admin.call(ctx, "GET", "/api/v1/scans/"+s.ID, nil, &s)
		if s.Status == "failed" || s.Status == "cancelled" {
			return true, fmt.Errorf("the scan %s: %+v", s.Status, s.Error)
		}
		return s.Status == "succeeded" || s.Status == "partial", err
	})
}

// newFile puts a file with payroll data into the store after the first scan.
// Only this one is new, and nothing says so but its content.
func (l *lifecycle) newFile(ctx context.Context, t *Trial, k *task) error {
	c, err := pgx.Connect(ctx, t.ep.Tenants[company].Postgres.AdminDSN)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(ctx) }()
	rows, err := c.Query(ctx, "SELECT e.full_name, e.work_email, p.iban, p.tax_id, (p.salary_cents / 100)::text FROM payroll p JOIN employees e USING (employee_id) ORDER BY 1 LIMIT 25")
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"c1", "c2", "c3", "c4", "c5"})
	n := 0
	for rows.Next() {
		rec := make([]string, 5)
		if err := rows.Scan(&rec[0], &rec[1], &rec[2], &rec[3], &rec[4]); err != nil {
			return err
		}
		_ = w.Write(rec)
		n++
	}
	w.Flush()
	if err := errors.Join(rows.Err(), w.Error(), want(n > 5, "only %d rows of payroll", n)); err != nil {
		return err
	}
	const key = "inbox/untitled-7.csv"
	if err := t.estate.Upload(ctx, t.ep, company, key, "text/csv", buf.Bytes()); err != nil {
		return err
	}
	s, err := l.scanFiles(ctx, k, "incremental")
	if err != nil {
		return err
	}
	t.measure("counts", s.Counts)
	found, err := l.byPath(ctx, k)
	if err != nil {
		return err
	}
	var classes []string
	for path, m := range found {
		if strings.HasSuffix(path, key) {
			for c := range m {
				classes = append(classes, c)
			}
		}
	}
	slices.Sort(classes)
	t.measure("classes", classes)
	return errors.Join(want(fmt.Sprint(s.Counts["new"]) == "1", "the scan calls %v files new", s.Counts["new"]),
		want(slices.Contains(classes, "financial.iban"), "the new file is not recognised: %v", classes))
}

type groupState struct {
	Name     string `json:"name"`
	Mode     string `json:"mode"`
	PolicyID string `json:"policy_id"`
	Revision int64  `json:"revision"`
	Gateways []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Current bool   `json:"current"`
	} `json:"gateways"`
}

func (k *task) group(ctx context.Context, name string) (groupState, error) {
	list, err := all[groupState](ctx, k.author, "/api/v1/gateway-groups")
	i := slices.IndexFunc(list, func(g groupState) bool { return g.Name == name })
	if i < 0 {
		return groupState{}, errors.Join(err, fmt.Errorf("there is no group %s", name))
	}
	return list[i], err
}

func (k *task) put(ctx context.Context, group string, revision int64, mode string, back bool) error {
	return k.author.call(ctx, "POST", "/api/v1/gateway-groups/"+group+"/deploy", map[string]any{"policy_id": k.policy, "revision": revision, "mode": mode, "reason": "step by step", "rollback": back}, nil)
}

// adopted waits until every gateway of a group runs what the group says.
func (k *task) adopted(ctx context.Context, group string, revision int64, mode string) error {
	return eventually(ctx, time.Minute, "the gateways of "+group+" follow", func() (bool, error) {
		g, err := k.group(ctx, group)
		ok := err == nil && g.Revision == revision && g.Mode == mode && len(g.Gateways) > 0
		for _, x := range g.Gateways {
			ok = ok && x.Current
		}
		return ok, err
	})
}

// observe starts a second gateway in a group of its own that only watches.
func (l *lifecycle) observe(ctx context.Context, t *Trial, k *task) error {
	if err := k.issue(ctx); err != nil {
		return err
	}
	var svc struct{ ID, Token string }
	if err := k.admin.call(ctx, "POST", "/api/v1/services", map[string]any{"kind": "gateway", "name": "support-app-canary"}, &svc); err != nil {
		return err
	}
	dir := t.path("canary")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(svc.Token+"\n"), 0o600); err != nil {
		return err
	}
	addr := freeAddr()
	l.canary = &product{exe: t.opt.Product, dir: dir, URL: "http://" + addr, logFile: t.path("canary.log"),
		args: []string{"gateway", "--server", t.p.URL, "--token-file", token, "--state", filepath.Join(dir, "state"), "--listen", addr}}
	t.onStop = append(t.onStop, func() { _ = l.canary.stop(20 * time.Second) })
	if _, err := l.canary.start(ctx); err != nil {
		return err
	}
	if err := errors.Join(
		k.author.call(ctx, "PUT", "/api/v1/gateway-groups/canary", map[string]any{"on_stale": "deny", "stale_after_seconds": 3600}, nil),
		k.put(ctx, "canary", 1, "observe", false),
		k.author.call(ctx, "PUT", "/api/v1/gateways/"+svc.ID+"/group", map[string]any{"group": "canary", "reason": "try policies here first"}, nil),
		k.adopted(ctx, "canary", 1, "observe")); err != nil {
		return err
	}
	before, err := all[decisionRow](ctx, k.auditor, "/api/v1/decisions")
	if err != nil {
		return err
	}
	// The same request that the first gateway refuses passes here, and the
	// record says what would have happened.
	r := l.run(ctx, k, func(c *agent.Config) { c.OrderID = k.other.id })
	if !r.OK {
		return fmt.Errorf("a gateway that only watches stopped a task: %s", resultText(r))
	}
	return eventually(ctx, 30*time.Second, "the record says what enforcement would have done", func() (bool, error) {
		now, err := all[struct {
			decisionRow
			Mode     string   `json:"mode"`
			Observed []string `json:"observed"`
		}](ctx, k.auditor, "/api/v1/decisions")
		if err != nil || len(now) <= len(before) {
			return false, err
		}
		for _, d := range now {
			if d.Mode == "observe" && slices.ContainsFunc(d.Observed, func(s string) bool {
				return strings.Contains(s, "resource_mismatch") || strings.Contains(s, "only-the-delegated-order")
			}) {
				return true, nil
			}
		}
		return false, nil
	})
}

// run lets the sample agent work through the second gateway.
func (l *lifecycle) run(ctx context.Context, k *task, change func(*agent.Config)) *agent.Result {
	return k.run(ctx, func(c *agent.Config) {
		c.MCPURL, c.ModelURL = l.canary.URL+"/mcp/order-tools", l.canary.URL+"/model/house-model/v1"
		if change != nil {
			change(c)
		}
	})
}

const broadRule = `
  - id: no-model-for-support
    title: Support agents do not use models
    tier: guardrail
    effect: deny
    code: denied_by_rule
    owner: support-operations
    reason: Support agents do not use models for now.
    match:
      all:
        - {fact: action, op: eq, value: model.submit}
        - {fact: purpose, op: eq, value: order_support}
`

const narrowRule = `
  - id: no-streamed-answers
    title: Support agents do not stream answers
    tier: guardrail
    effect: deny
    code: denied_by_rule
    owner: support-operations
    reason: A streamed answer cannot be taken back once the customer has seen it.
    alternative: Ask for the whole answer at once.
    match:
      all:
        - {fact: action, op: eq, value: model.submit}
        - {fact: purpose, op: eq, value: order_support}
        - {fact: context.streaming, op: eq, value: true}
`

type simulated struct {
	Sentence string `json:"sentence"`
	Report   struct {
		Total      int64 `json:"total"`
		Changed    int64 `json:"changed"`
		Blocked    int64 `json:"newly_blocked"`
		Legitimate int64 `json:"newly_blocked_legitimate"`
		Allowed    int64 `json:"newly_allowed"`
		Unknown    int64 `json:"unknown_total"`
	} `json:"report"`
}

// predict drafts two rules, asks what each would have done to the work of
// today, and has another person refuse the one that breaks it.
func (l *lifecycle) predict(ctx context.Context, t *Trial, k *task) error {
	l.policies = map[string]int64{}
	revs, err := all[struct {
		Revision int64  `json:"revision"`
		Source   string `json:"source"`
	}](ctx, k.author, "/api/v1/policies/"+k.policy+"/revisions")
	if err != nil {
		return err
	}
	base := ""
	for _, r := range revs {
		if r.Revision == 1 {
			base = strings.TrimRight(r.Source, "\n") + "\n"
		}
	}
	if base == "" {
		return errors.New("the text of revision 1 is not shown")
	}
	reports := map[string]simulated{}
	for i, d := range []struct{ name, rule string }{{"broad", broadRule}, {"narrow", narrowRule}} {
		var rev struct {
			Revision int64  `json:"revision"`
			Digest   string `json:"digest"`
		}
		if err := k.author.call(ctx, "POST", "/api/v1/policies/"+k.policy+"/revisions", map[string]any{"source": base + d.rule, "note": d.name, "based_on": 1 + i}, &rev); err != nil {
			return err
		}
		l.policies[d.name] = rev.Revision
		at := "/api/v1/policies/" + k.policy + "/revisions/" + strconv.FormatInt(rev.Revision, 10)
		var s simulated
		if err := k.author.call(ctx, "POST", at+"/simulate", map[string]any{"days": 1}, &s); err != nil {
			return err
		}
		reports[d.name] = s
		t.measure(d.name, s)
		if err := k.author.call(ctx, "POST", at+"/propose", map[string]any{}, nil); err != nil {
			return err
		}
		approve := d.name == "narrow"
		if err := k.approver.call(ctx, "POST", at+"/decision", map[string]any{"approve": approve, "digest": rev.Digest, "note": s.Sentence}, nil); err != nil {
			return err
		}
	}
	broad, narrow := reports["broad"].Report, reports["narrow"].Report
	return errors.Join(
		want(broad.Legitimate > 0, "the simulation does not say that the broad rule stops wanted work: %+v", broad),
		want(narrow.Blocked > 0 && narrow.Blocked < broad.Blocked, "the narrow rule stops %d, the broad one %d", narrow.Blocked, broad.Blocked),
		want(narrow.Allowed == 0 && broad.Allowed == 0, "a rule that only forbids would allow something"),
		func() error {
			err := k.put(ctx, "canary", l.policies["broad"], "enforce", false)
			var e *apiError
			if errors.As(err, &e) && e.Code == "conflict" {
				return nil
			}
			return fmt.Errorf("a refused revision could be deployed: %w", err)
		}())
}

func streamed(c *agent.Config) { c.Stream = true }

// steps deploys the narrow rule to the test group, first to watch, then to
// enforce, while everybody else keeps the old revision.
func (l *lifecycle) steps(ctx context.Context, t *Trial, k *task) error {
	rev := l.policies["narrow"]
	if err := errors.Join(k.put(ctx, "canary", rev, "observe", false), k.adopted(ctx, "canary", rev, "observe")); err != nil {
		return err
	}
	if r := l.run(ctx, k, streamed); !r.OK {
		return fmt.Errorf("while watching, a streamed answer was stopped: %s", resultText(r))
	}
	begin := time.Now()
	if err := errors.Join(k.put(ctx, "canary", rev, "enforce", false), k.adopted(ctx, "canary", rev, "enforce")); err != nil {
		return err
	}
	t.measure("adopted_after_ms", time.Since(begin).Milliseconds())
	stopped, whole, elsewhere := l.run(ctx, k, streamed), l.run(ctx, k, nil), k.run(ctx, streamed)
	return errors.Join(
		want(refusalCode(stopped, "model") == "denied_by_rule", "in the test group a streamed answer ends with %q: %s", refusalCode(stopped, "model"), resultText(stopped)),
		want(whole.OK, "in the test group an ordinary answer fails: %s", resultText(whole)),
		want(elsewhere.OK, "outside the test group a streamed answer fails: %s", resultText(elsewhere)))
}

// midway changes the policy while an agent is in the middle of a task and asks
// the records which revision decided which step.
func (l *lifecycle) midway(ctx context.Context, t *Trial, k *task) error {
	rev := l.policies["narrow"]
	seen, err := all[decisionRow](ctx, k.auditor, "/api/v1/decisions")
	if err != nil {
		return err
	}
	old := map[string]bool{}
	for _, d := range seen {
		old[d.ID] = true
	}
	var change time.Duration
	r := k.run(ctx, func(c *agent.Config) {
		c.Stream = true
		c.Between = func() error {
			begin := time.Now()
			defer func() { change = time.Since(begin) }()
			return errors.Join(k.put(ctx, "default", rev, "enforce", false), k.adopted(ctx, "default", rev, "enforce"))
		}
	})
	t.measure("in_force_after_ms", change.Milliseconds())
	if refusalCode(r, "model") != "denied_by_rule" || r.Tool == nil {
		return fmt.Errorf("the second half of the task did not follow the new policy: %s", resultText(r))
	}
	governed := map[string]int64{}
	if err := eventually(ctx, 30*time.Second, "the records of the task arrive", func() (bool, error) {
		now, err := all[decisionRow](ctx, k.auditor, "/api/v1/decisions")
		if err != nil {
			return false, err
		}
		for _, d := range now {
			if old[d.ID] || governed[d.Action] != 0 {
				continue
			}
			var one struct {
				Record struct {
					Policy struct {
						Revision int64 `json:"revision"`
					} `json:"policy"`
				} `json:"record"`
			}
			if err := k.auditor.call(ctx, "GET", "/api/v1/decisions/"+d.ID, nil, &one); err != nil {
				return false, err
			}
			governed[d.Action] = one.Record.Policy.Revision
		}
		return governed["tool.call"] != 0 && governed["model.submit"] != 0, nil
	}); err != nil {
		return err
	}
	t.measure("governed_by", governed)
	if err := want(governed["tool.call"] == 1 && governed["model.submit"] == rev, "the records say %v, expected 1 for the tool and %d for the model", governed, rev); err != nil {
		return err
	}
	// And back, because the team wants its streams after all.
	if err := errors.Join(k.put(ctx, "default", 1, "enforce", true), k.adopted(ctx, "default", 1, "enforce")); err != nil {
		return err
	}
	again := k.run(ctx, streamed)
	return want(again.OK, "after the way back a streamed answer still fails: %s", resultText(again))
}

// signIn starts a new session with the password and the authenticator. A code
// that the server has seen is not accepted twice, so this may take a moment.
func (u *person) signIn(ctx context.Context) error {
	var s session
	u.csrf = ""
	if err := u.call(ctx, "POST", "/api/v1/session", map[string]any{"email": u.email, "password": password}, &s); err != nil {
		return err
	}
	u.csrf = s.CSRF
	if s.SecondFactor != "required" {
		return nil
	}
	return eventually(ctx, 70*time.Second, u.name+" confirms the second factor", func() (bool, error) {
		err := u.call(ctx, "POST", "/api/v1/session/factor", map[string]any{"code": authenticator(u.secret, time.Now())}, nil)
		return err == nil, err
	})
}

// tally counts what must survive a restore.
func (k *task) tally(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	var errs []error
	for name, path := range map[string]string{"sources": "/api/v1/sources", "objects": "/api/v1/objects", "findings": "/api/v1/findings", "cases": "/api/v1/cases", "policies": "/api/v1/policies",
		"decisions": "/api/v1/decisions", "changes": "/api/v1/changes", "owners": "/api/v1/stewardships", "rules": "/api/v1/classifier-rules", "people": "/api/v1/users"} {
		list, err := all[json.RawMessage](ctx, k.admin, path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out[name] = len(list)
	}
	return out, errors.Join(errs...)
}

// moved restores the installation from its backup into an empty directory, as
// on another host, and lets everybody continue there.
func (l *lifecycle) moved(ctx context.Context, t *Trial, k *task) error {
	before, err := k.tally(ctx)
	if err != nil {
		return err
	}
	if err := t.cli(ctx, "backup", "create", "--data", t.p.dir, "--to", l.backups, "--recovery-key", filepath.Join(l.keys, "recovery.pub")); err != nil {
		return err
	}
	taken := time.Now()
	file, err := l.newest()
	if err != nil {
		return err
	}
	// Somebody leaves the company after the backup. The restored copy cannot
	// know that and must not let anybody in by itself.
	if err := t.p.stop(45 * time.Second); err != nil {
		return err
	}
	place := t.path("other-host")
	begin := time.Now()
	if err := t.cli(ctx, append([]string{"restore", file, "--key", filepath.Join(l.keys, "recovery.key"), "--signer", filepath.Join(l.keys, "signer.pub"), "--data", place}, t.postgresArgs()...)...); err != nil {
		return err
	}
	t.measure("restore_ms", time.Since(begin).Milliseconds())
	args := slices.Clone(t.p.args)
	for i := range args {
		if args[i] == t.p.dir {
			args[i] = place
		}
	}
	next := &product{exe: t.p.exe, dir: place, args: args, URL: t.p.URL, Gateway: t.p.Gateway, logFile: t.path("other-host.log")}
	d, err := next.start(ctx)
	if err != nil {
		return fmt.Errorf("start on the other host: %w", err)
	}
	t.p = next
	t.measure("away_ms", time.Since(taken).Milliseconds())
	t.measure("ready_ms", d.Milliseconds())
	if err := k.author.signIn(ctx); err != nil {
		return err
	}
	var e *apiError
	if err := k.author.call(ctx, "GET", "/api/v1/policies", nil, nil); !errors.As(err, &e) || e.Code != "held" {
		return fmt.Errorf("somebody works in a restored copy that nobody released: %w", err)
	}
	if err := k.admin.signIn(ctx); err != nil {
		return err
	}
	var review struct {
		Held  bool `json:"held"`
		Newer bool `json:"newer_policy"`
		Ended struct {
			Grants int `json:"task_grants"`
		} `json:"ended"`
	}
	if err := k.admin.call(ctx, "GET", "/api/v1/installation/restore", nil, &review); err != nil {
		return err
	}
	t.measure("review", review)
	if err := errors.Join(want(review.Held, "the restored copy is not held"), want(review.Ended.Grants > 0, "the task grants from before are still valid"),
		k.admin.call(ctx, "POST", "/api/v1/installation/release", map[string]any{"note": "Nobody left since the backup; policies compared with the gateways.", "accept_older_policy": review.Newer}, nil)); err != nil {
		return err
	}
	for _, u := range []*person{k.author, k.approver, k.dev, k.auditor, k.steward} {
		if err := u.signIn(ctx); err != nil {
			return err
		}
	}
	after, err := k.tally(ctx)
	if err != nil {
		return err
	}
	t.measure("tally", after)
	var errs []error
	for name, n := range before {
		errs = append(errs, want(after[name] == n, "%d %s before, %d after", n, name, after[name]))
	}
	var chain struct {
		Intact bool `json:"intact"`
	}
	errs = append(errs, k.auditor.call(ctx, "GET", "/api/v1/audit/verify", nil, &chain), want(chain.Intact, "the audit trail is broken"))
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// The gateways find their server again and accept what it says, and an
	// agent works as before once a person gives it a new task.
	if err := errors.Join(k.adopted(ctx, "default", 1, "enforce"), k.issue(ctx)); err != nil {
		return err
	}
	return eventually(ctx, time.Minute, "the agent works again", func() (bool, error) {
		r := k.run(ctx, nil)
		return r.OK, want(r.OK, "%s", resultText(r))
	})
}

// download reads a file from the API without keeping it with the answers.
func (u *person) download(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.p.URL+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Jar: u.http.Jar, Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<30))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s as %s: %d %.300s", path, u.name, resp.StatusCode, b)
	}
	return b, nil
}

// evidenceKey keeps the public key that signs evidence the way an auditor
// would who received it on another path than the bundle.
func (t *Trial) evidenceKey(ctx context.Context, k *task) (string, error) {
	list, err := all[struct {
		Purpose string `json:"purpose"`
		Public  string `json:"public_key"`
	}](ctx, k.auditor, "/api/v1/audit/keys")
	if err != nil {
		return "", err
	}
	var text string
	for _, x := range list {
		if x.Purpose == "evidence-manifest" {
			text += x.Public + "\n"
		}
	}
	file := t.path("auditor", "datactl.pub")
	return file, errors.Join(want(text != "", "no key for evidence is published"), os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, []byte(text), 0o600))
}

// verified checks a signed file offline, then checks that a changed copy fails.
func (t *Trial) verified(ctx context.Context, key, name string, content []byte) (string, error) {
	file := t.path("auditor", name)
	if err := os.WriteFile(file, content, 0o600); err != nil {
		return "", err
	}
	check := func(file string, args ...string) (int, string, error) {
		c := exec.CommandContext(ctx, t.opt.Verify, append([]string{file, "--key", key}, args...)...) //nolint:gosec // the verifier under test
		c.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := c.CombinedOutput()
		var x *exec.ExitError
		if err != nil && !errors.As(err, &x) {
			return -1, "", err
		}
		return c.ProcessState.ExitCode(), string(out), nil
	}
	code, out, err := check(file)
	if err != nil {
		return "", err
	}
	if code != 0 && code != 2 {
		return out, fmt.Errorf("%s does not verify (%d): %.600s", name, code, out)
	}
	bad := bytes.Clone(content)
	bad[len(bad)/3] ^= 1
	broken := t.path("auditor", "changed-"+name)
	if err := os.WriteFile(broken, bad, 0o600); err != nil {
		return "", err
	}
	if code, text, err := check(broken); err != nil || code == 0 || code == 2 {
		return out, errors.Join(err, fmt.Errorf("a copy of %s with one changed bit passes: %.300s", name, text))
	}
	return out, nil
}

// contains reports whether a text is in any file of a ZIP archive.
func contains(content []byte, texts ...string) (missing []string, err error) {
	z, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return nil, err
	}
	missing = slices.Clone(texts)
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(r, 256<<20))
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		missing = slices.DeleteFunc(missing, func(s string) bool { return bytes.Contains(b, []byte(s)) })
	}
	return missing, nil
}

// proof has the auditor ask for a bundle of evidence and check it on a machine
// without datactl. The incident has to be in it.
func (l *lifecycle) proof(ctx context.Context, t *Trial, k *task, x *excess) error {
	key, err := t.evidenceKey(ctx, k)
	if err != nil {
		return err
	}
	type export struct {
		ID, State, Digest, Problem string
		Size                       int64 `json:"size_bytes"`
	}
	var e export
	if err := k.auditor.call(ctx, "POST", "/api/v1/evidence/exports", map[string]any{"scope": map[string]any{"kind": "range"}, "include_names": false}, &e); err != nil {
		return err
	}
	if err := eventually(ctx, 3*time.Minute, "the bundle is built", func() (bool, error) {
		err := k.auditor.call(ctx, "GET", "/api/v1/evidence/exports/"+e.ID, nil, &e)
		if e.State == "failed" {
			return true, errors.New(e.Problem)
		}
		return e.State == "ready", err
	}); err != nil {
		return err
	}
	b, err := k.auditor.download(ctx, "/api/v1/evidence/exports/"+e.ID+"/download")
	if err != nil {
		return err
	}
	t.measure("bytes", len(b))
	out, err := t.verified(ctx, key, "evidence.zip", b)
	if err != nil {
		return err
	}
	t.measure("verifier", strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
	missing, err := contains(b, x.incident, x.change)
	if err != nil {
		return err
	}
	leaked, err := contains(b, k.admin.name, k.approver.name)
	return errors.Join(err, want(len(missing) == 0, "the bundle does not tell of %v", missing), want(len(leaked) == 2, "a bundle without names has names in it"))
}

// leave takes everything along, does at the database what the report says, and
// looks for anything of datactl that is left there.
func (l *lifecycle) leave(ctx context.Context, t *Trial, k *task) error {
	var r struct {
		Sources []struct {
			Name, Kind string
			Steps      []struct {
				Title, Script string
			} `json:"steps"`
		} `json:"sources"`
		Routes  []struct{ Name string } `json:"routes"`
		InForce []struct {
			Statement string `json:"statement"`
		} `json:"changes_in_force"`
		Keep []string `json:"keep"`
	}
	if err := k.admin.call(ctx, "GET", "/api/v1/leaving", nil, &r); err != nil {
		return err
	}
	t.measure("routes", len(r.Routes))
	t.measure("changes_in_force", len(r.InForce))
	key, err := t.evidenceKey(ctx, k)
	if err != nil {
		return err
	}
	b, err := k.admin.download(ctx, "/api/v1/leaving/export")
	if err != nil {
		return err
	}
	t.measure("export_bytes", len(b))
	if _, err := t.verified(ctx, key, "export.zip", b); err != nil {
		return err
	}
	if missing, err := contains(b, k.author.email, "Shared files", "Customer database"); err != nil || len(missing) > 0 {
		return errors.Join(err, fmt.Errorf("the export does not have %v", missing))
	}
	pg := t.ep.Tenants[company].Postgres
	u, err := url.Parse(pg.ScannerDSN)
	if err != nil {
		return err
	}
	var ran int
	if err := t.dba(ctx, func(c *pgx.Conn) error {
		for _, s := range r.Sources {
			if s.Kind != "postgres" {
				continue
			}
			for _, step := range s.Steps {
				if step.Script == "" {
					continue
				}
				if _, err := c.PgConn().Exec(ctx, step.Script).ReadAll(); err != nil {
					return fmt.Errorf("the step %q fails as printed: %w", step.Title, err)
				}
				ran++
			}
		}
		var roles, schemas, rights int
		if err := c.QueryRow(ctx, "SELECT (SELECT count(*) FROM pg_roles WHERE rolname LIKE 'datactl%' OR rolname = $1), (SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'datactl%'), (SELECT count(*) FROM pg_class c, unnest(c.relacl) a WHERE a::text LIKE 'datactl%' OR a::text LIKE $1 || '=%')", u.User.Username()).Scan(&roles, &schemas, &rights); err != nil {
			return err
		}
		return want(roles+schemas+rights == 0, "%d accounts, %d schemas and %d permissions of datactl remain", roles, schemas, rights)
	}); err != nil {
		return err
	}
	t.measure("statements", ran)
	c, err := pgx.Connect(ctx, pg.ScannerDSN)
	if err == nil {
		_ = c.Close(ctx)
	}
	return errors.Join(want(ran > 0, "the report has no statements for the database"), want(err != nil, "the account of datactl can still sign in"),
		want(len(r.Routes) > 0, "the report does not name the ways through the gateway"), want(len(r.Keep) > 0, "the report does not say what to keep"))
}
