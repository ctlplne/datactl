package worker_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/remote"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/worker"
)

// Names of the site that must not leave it: of folders, files, fields, parts of
// documents and people.
var local = []string{"personalakten", "gehälter", "liste-2026", "kündigung", "gehalt_eur", "steuer_id", "krankheit", "betriebsrat"}

func fillNames(t *testing.T, dir string) {
	t.Helper()
	fill(t, dir)
	put(t, dir, map[string]string{
		"Personalakten/Gehälter/liste-2026.csv":   "name,Gehalt_EUR,Steuer_ID,email\nIlse Brandtner,5200,86095742719,ilse.brandtner@firma.example\nTom Aigner,4100,47036892816,tom.aigner@firma.example\n",
		"Personalakten/Kündigung Betriebsrat.txt": "Dear Ilse Brandtner, please transfer the amount to DE89370400440532013000. The diagnosis Zuckerkrankheit stays between us.\n",
		"Personalakten/akte.json":                 `{"mitarbeiter":{"name":"Ilse Brandtner","Krankheit":"Zuckerkrankheit","iban":"DE89370400440532013000"}}`,
	})
}

// readers says who can read each object of a source, in words.
func (w *world) readers(source string) []string {
	w.t.Helper()
	src, err := ids.Parse("src", source)
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, row := range w.lines("SELECT id::text FROM objects WHERE source_id = $1 AND removed_at IS NULL", src.String()) {
		o, err := ids.ParseUUID(row)
		if err != nil {
			w.t.Fatal(err)
		}
		var a access.ObjectAccess
		w.admin.Must("GET", "/api/v1/objects/"+ids.Format("obj", o)+"/access?limit=200", nil, &a)
		for _, r := range a.Items {
			out = append(out, fmt.Sprintf("%s | %s %s | %s", a.Path, r.Principal.Kind, r.Principal.Name, r.State))
		}
	}
	slices.Sort(out)
	return out
}

// TestNamesStayAtTheSite reads the same folder at a site that sends names and at
// one that keeps them. Nothing that names something may cross the line of the
// second one, neither in its messages nor into the database, and whoever holds
// the key of the site has to read the same inventory and the same answers in it.
func TestNamesStayAtTheSite(t *testing.T) {
	w := start(t)
	fillNames(t, w.there)
	k, _ := crypto.GenerateKey()
	veil := remote.NewVeil(k)
	quietSite := w.siteWith("Quiet", "workers", "opaque_names")
	var sent bytes.Buffer
	open, sealed := &tap{}, &tap{}
	w.worker(open, nil)
	w.worker(sealed, func(c *worker.Config) { c.Token, c.Names, c.Sent = w.token("worker", quietSite), veil, &sent })
	w.eventually("two workers", func() bool { return w.connected() == 2 })

	settings := map[string]string{"roots": w.there}
	clear, kept := w.source("files", "Clear", w.site, settings, nil), w.source("files", "Kept", quietSite, settings, nil)
	for _, id := range []string{clear, kept} {
		w.activate(id)
		if s := w.scan(id, "full"); s.Status != "succeeded" && s.Status != "partial" {
			t.Fatalf("scan: %+v", s)
		}
	}

	// Nothing on the line, in the copy for the operator or in the database.
	u, _ := ids.Parse("src", kept)
	rows := w.lines(`SELECT row_to_json(o)::text FROM objects o WHERE source_id = $1 UNION ALL SELECT row_to_json(f)::text FROM findings f WHERE source_id = $1
		UNION ALL SELECT row_to_json(p)::text FROM principals p WHERE source_id = $1 UNION ALL SELECT row_to_json(g)::text FROM grants g WHERE source_id = $1
		UNION ALL SELECT row_to_json(s)::text FROM scans s WHERE source_id = $1 UNION ALL SELECT row_to_json(a)::text FROM access_gaps a WHERE source_id = $1`, u.String())
	if len(rows) < 30 {
		t.Fatalf("%d rows say little", len(rows))
	}
	said := strings.ToLower(sealed.text())
	// The server says the folder that an administrator typed; everything else it
	// learned from the worker.
	said = strings.ReplaceAll(said, strings.ToLower(jsonText(w.there)), "")
	for _, name := range append(local, private...) {
		for where, text := range map[string]string{"line": said, "copy": strings.ToLower(sent.String()), "database": strings.ToLower(strings.Join(rows, "\n"))} {
			if strings.Contains(text, strings.ToLower(name)) || strings.Contains(text, strings.ToLower(jsonText(name))) {
				t.Errorf("%q is in the %s", name, where)
			}
		}
	}
	if !strings.Contains(strings.ToLower(open.text()), "personalakten") {
		t.Fatal("the test would not notice a name on the line")
	}

	// With the key, everything is there.
	was, is := revealed(nil, w.known(clear, w.there)), revealed(veil, w.known(kept, w.there))
	for i := range is {
		is[i] = strings.ReplaceAll(is[i], w.there, "ROOT")
	}
	if a, b := onlyIn(was, is), onlyIn(is, was); len(a)+len(b) > 0 {
		t.Errorf("only in clear (%d):\n%s\nonly behind the veil (%d):\n%s", len(a), strings.Join(a[:min(len(a), 8)], "\n"), len(b), strings.Join(b[:min(len(b), 8)], "\n"))
	}
	was, is = w.readers(clear), w.readers(kept)
	for i := range is {
		is[i] = veil.Reveal(is[i], nil)
	}
	slices.Sort(is)
	if len(was) < 10 || !slices.Equal(was, is) {
		t.Errorf("who can read what differs:\nclear  %s\nsealed %s", strings.Join(onlyIn(was, is), "\n       "), strings.Join(onlyIn(is, was), "\n       "))
	}

	// A second scan knows everything again and reads nothing twice.
	if again := counts(t, w.scan(kept, "full")); again.New != 0 || again.Changed != 0 || again.Removed != 0 || again.Listed == 0 {
		t.Errorf("a second scan: %+v", again)
	}
	if n := w.lines("SELECT count(*)::text FROM objects WHERE source_id = $1 AND removed_at IS NULL", u.String()); n[0] == "0" {
		t.Error("nothing is left")
	}

	// Text that explains a finding is sealed too.
	if got := w.lines("SELECT signals::text FROM findings WHERE source_id = $1 AND signals::text LIKE '%detail%' LIMIT 1", u.String()); len(got) == 1 && !strings.Contains(got[0], crypto.SealMark) {
		t.Errorf("an explanation in clear: %s", got[0])
	}
}

// revealed opens the names in what the inventory says and puts it in an order that
// does not depend on seals.
func revealed(v *remote.Veil, lines []string) []string {
	for i, l := range lines {
		if v != nil {
			l = v.Reveal(l, nil)
		}
		// "copies KIND one other" names two objects in the order of their seals.
		if p, ok := strings.CutPrefix(l, "copies "); ok {
			if at := strings.Index(p, " "); at > 0 {
				words := strings.Fields(p[at:])
				slices.Sort(words)
				l = "copies " + p[:at] + " " + strings.Join(words, " ")
			}
		}
		lines[i] = l
	}
	slices.Sort(lines)
	return lines
}

func jsonText(s string) string { b, _ := json.Marshal(s); return string(b[1 : len(b)-1]) }

func onlyIn(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// A worker and its site have to say the same about names, and all workers of a
// site need one key. Otherwise nothing is read, and both sides say why.
func TestSiteAndWorkerAgreeAboutNames(t *testing.T) {
	w := start(t)
	fill(t, w.there)
	quietSite := w.siteWith("Quiet", "workers", "opaque_names")
	k1, _ := crypto.GenerateKey()
	k2, _ := crypto.GenerateKey()
	refused := func(why string, site string, names *remote.Veil) {
		t.Helper()
		k, stop := w.running(&tap{}, func(c *worker.Config) { c.Token, c.Names = w.token("worker", site), names })
		defer stop()
		w.eventually("a refusal", func() bool {
			code, text := probe(t, k, "/readyz")
			return code == http.StatusServiceUnavailable && strings.Contains(text, why)
		})
	}
	// Without a key for names at a site that keeps them, and the reverse.
	refused("--names-key", quietSite, nil)
	refused("keeps names at its site", w.site, remote.NewVeil(k1))

	id := w.source("files", "Kept", quietSite, map[string]string{"roots": w.there}, nil)
	var chk sources.CheckResult
	w.admin.Must("POST", "/api/v1/sources/"+id+"/check", map[string]any{}, &chk)
	if chk.OK || chk.Error == nil || chk.Error.Code != "no_worker" {
		t.Errorf("a check without a worker that fits: %+v", chk.Error)
	}
	w.worker(&tap{}, func(c *worker.Config) { c.Token, c.Names = w.token("worker", quietSite), remote.NewVeil(k1) })
	w.eventually("the check", func() bool {
		chk = sources.CheckResult{}
		w.admin.Must("POST", "/api/v1/sources/"+id+"/check", map[string]any{}, &chk)
		return chk.OK
	})
	if s := chk.Report.Identity + chk.Report.ReadProof; !strings.Contains(s, crypto.SealMark) || strings.Contains(s, filepath.Base(w.there)) {
		t.Errorf("the check names the site: %+v", chk.Report)
	}
	refused("another key", quietSite, remote.NewVeil(k2))

	// What cannot be read without names is refused by name of the kind.
	shelf := func(site string) int {
		status, _ := w.admin.Do("POST", "/api/v1/sources", map[string]any{"kind": "shelf", "name": "Shelf at " + site, "description": "", "site_id": site, "environment": "production", "settings": map[string]string{"label": "x"}, "secrets": map[string]string{},
			"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, nil)
		return status
	}
	if open, kept := shelf(w.site), shelf(quietSite); open != http.StatusCreated || kept != http.StatusBadRequest {
		t.Errorf("a kind that needs names: %d at a site that sends them, %d at one that keeps them", open, kept)
	}
}
