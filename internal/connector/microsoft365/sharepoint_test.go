package microsoft365

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	ac "github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
)

// withSiteGroups is the tenant of world with SharePoint's own groups filled and
// an application that may read them.
func withSiteGroups(t *testing.T) (*Fake, *session) {
	t.Helper()
	f := world(t)
	f.PageSize = 2
	f.Sites[0].SiteGroups = map[string][]string{"3": {
		"i:0#.f|membership|ALICE@contoso.example",
		"c:0t.c|tenant|" + inner,
		"c:0o.c|federateddirectoryclaimprovider|" + staff + "_o",
		"i:0#.f|membership|partner_x.example#ext#@contoso.example",
		"c:0(.s|true",
		"c:0!.s|forms%3amembership",
	}}
	f.Sites[0].Admins = []string{"i:0#.f|membership|carol@contoso.example"}
	key, cert := throwawayKeyPair(t)
	f.Apps[ScanApp].CertPEM = cert
	f.Apps[ScanApp].SPRoles = []string{"Sites.FullControl.All"}
	cfg := f.Config(t, map[string]string{"credential_mode": ModeCertificate, "site_groups": "true"})
	cfg.Secrets = func(context.Context, string) (string, error) { return string(key) + string(cert), nil }
	o, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f, o.(*session)
}

func TestSiteGroupsAndAdministrators(t *testing.T) {
	f, s := withSiteGroups(t)
	r, err := s.Check(context.Background())
	if err != nil || len(r.Missing) != 0 || !strings.Contains(r.ReadProof, "site groups") || !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, "SharePoint API") }) {
		t.Fatalf("%+v %v", r, err)
	}
	v := look(t, s)
	object := func(path string) string {
		for id, x := range v.objects {
			if x.Path == path {
				return id
			}
		}
		t.Fatalf("no object %s", path)
		return ""
	}
	group := v.who["m365:sitegroup:"+siteA+":3"]
	if group == nil || group.Opaque() {
		t.Fatalf("the site group has members now: %+v", group)
	}
	// The owners of the library root are the site group, and it reaches the
	// file through what the file inherits.
	for who, want := range map[string]ac.State{
		"m365:user:" + alice: ac.Allowed, "m365:user:" + bob: ac.Allowed, "m365:user:" + gina: ac.Allowed,
	} {
		if got := v.state(v.graph, object("sites/Finance/Documents/plan.txt"), who, "admin"); got != want {
			t.Errorf("%s: %s, want %s", who, got, want)
		}
	}
	// An administrator of the site collection reads what has permissions of
	// its own too.
	pay := object("sites/Finance/Documents/HR/pay.txt")
	site := v.objects[object("sites/Finance")]
	if got := v.state(v.graph, pay, "m365:user:"+carol, "read"); got != ac.Allowed {
		t.Errorf("administrator on %s under %s: %s", pay, site.Path, got)
	}
	for id, outside := range map[string]bool{"m365:spuser:" + siteA + ":4": true} {
		if p := v.who[id]; p == nil || p.Outside() != outside {
			t.Errorf("%s: %+v", id, p)
		}
	}
	if p := v.who["m365:spclaim:"+siteA+":6"]; p == nil || !p.Opaque() {
		t.Errorf("an unknown claim has unknown members: %+v", p)
	}
	if v.who["m365:groupowners:"+staff] == nil {
		t.Error("the owners of a group are a group of their own")
	}
	for _, q := range f.Seen() {
		if strings.Contains(q.Path, "/_api/") && q.Method != http.MethodGet {
			t.Errorf("%s %s", q.Method, q.Path)
		}
	}
}

func TestSiteGroupsThatCannotBeReadAreGaps(t *testing.T) {
	f, s := withSiteGroups(t)
	f.Sites[0].Closed = true
	gaps := gapsOf(t, s)
	for _, want := range []string{"group m365:sitegroup:" + siteA + ":3", "group m365:siteadmins:" + siteA} {
		if !slices.Contains(gaps, want) {
			t.Errorf("no gap %s in %q", want, gaps)
		}
	}
	r, err := s.Check(context.Background())
	if err != nil || !slices.ContainsFunc(r.Missing, func(m string) bool {
		return strings.Contains(m, "site groups") && strings.Contains(m, "SharePoint API")
	}) {
		t.Fatalf("%q %v", r.Missing, err)
	}
	// A next page on another host would take the token with it, also on a host
	// that the network policy allows, such as Graph.
	f.Sites[0].Closed = false
	f.PageSize = 1
	f.spPagesElsewhere = f.Server.URL
	err = s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil })
	if err == nil {
		t.Fatal("followed")
	}
	for _, q := range f.Seen() {
		if strings.Contains(q.Path, "/_api/") && "http://"+q.Host != f.Files.URL {
			t.Fatalf("the SharePoint token went to %s", q.Host)
		}
	}
}

func TestSiteGroupsNeedACertificate(t *testing.T) {
	for _, mode := range []string{ModeSecret, ModeWorkload} {
		set := map[string]string{"tenant_id": Tenant, "client_id": ScanApp, "sharepoint_hostname": "contoso", "credential_mode": mode,
			"federated_token_file": "/x", "site_groups": "true"}
		if _, err := New().Endpoints(connector.Config{Settings: set}); err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Errorf("%s: %v", mode, err)
		}
	}
}
