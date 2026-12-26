package atlassian

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/netx"
)

func anonymousProbes(f *Fake) (out []string) {
	for _, r := range f.Requests {
		if r.Auth == "" {
			out = append(out, r.Method+" "+r.Path)
		}
	}
	return out
}

func TestWhatTheSiteShowsWithoutSigningInIsReadByAnyone(t *testing.T) {
	f := world(t)
	f.Spaces[0].Public = true
	f.Projects[0].Public = true
	cf := session(t, f, NewConfluence(), nil)
	v := look(t, cf, Confluence)
	for page, want := range map[string]bool{"100": true, "101": false, "102": false} {
		if got := v.reads("confluence://"+cloud+"/page/"+page, anonymous, ids.Nil); got != want {
			t.Errorf("page %s without signing in: %t", page, got)
		}
	}
	jr := session(t, f, NewJira(), nil)
	v = look(t, jr, Jira)
	for issue, want := range map[string]bool{"1": true, "2": false, "3": true} {
		if got := v.reads("jira://"+cloud+"/issue/"+issue, anonymous, ids.Nil); got != want {
			t.Errorf("issue %s without signing in: %t", issue, got)
		}
	}
	// The listed permissions said nothing of the sort.
	for _, s := range []connector.Session{cf, jr} {
		if n := strings.Join(s.(connector.Noter).Notes(), "\n"); !strings.Contains(n, "without signing in") {
			t.Errorf("notes: %q", n)
		}
	}
}

func TestAProbeThatSaysNeitherYesNorNoIsAGap(t *testing.T) {
	f := world(t)
	for _, status := range []int{200, 500, 418} {
		f.Anonymous = status
		for _, x := range []struct {
			c    connector.Connector
			want string
		}{{NewConfluence(), "confluence://" + cloud + "/space/10"}, {NewJira(), "jira://" + cloud + "/project/500"}} {
			if got := gapsOf(accessFacts(t, session(t, f, x.c, nil))); !slices.Contains(got, x.want) {
				t.Errorf("%s answering %d: gaps %v", x.c.Descriptor().Kind, status, got)
			}
		}
	}
	for _, status := range []int{401, 403, 404} {
		f.Anonymous = status
		s := session(t, f, NewConfluence(), nil)
		facts := accessFacts(t, s)
		if got := gapsOf(facts); len(got) != 0 || strings.Contains(sprint(facts), anonymous) {
			t.Errorf("answering %d is not public: %v", status, got)
		}
	}
}

func TestAProjectThatTheSchemeOpensStaysOpenAndTheDisagreementIsSaid(t *testing.T) {
	f := world(t)
	f.Projects[0].Browse = []FHolder{{Type: "anyone"}}
	s := session(t, f, NewJira(), nil)
	v := look(t, s, Jira)
	if !v.reads("jira://"+cloud+"/issue/1", anonymous, ids.Nil) {
		t.Error("the permission scheme opens it to anyone")
	}
	if n := strings.Join(s.(connector.Noter).Notes(), "\n"); !strings.Contains(n, "PAY") {
		t.Errorf("notes: %q", n)
	}
}

func TestProbingIsBoundedCarriesNothingAndSkipsArchivedSpaces(t *testing.T) {
	f := world(t)
	f.Spaces = append(f.Spaces, &FSpace{ID: "11", Key: "OLD", Archived: true})
	accessFacts(t, session(t, f, NewConfluence(), nil))
	accessFacts(t, session(t, f, NewJira(), nil))
	got := anonymousProbes(f)
	want := []string{"GET /_edge/tenant_info", "GET /wiki/api/v2/spaces/10", "GET /wiki/api/v2/pages/100",
		"GET /_edge/tenant_info", "GET /rest/api/3/project/500", "GET /rest/api/3/issue/1"}
	if !slices.Equal(got, want) {
		t.Errorf("probes: %v", got)
	}
}

func TestWithoutASiteAddressNothingIsProbedAndOneGapSaysSo(t *testing.T) {
	f := world(t)
	f.Spaces[0].Public, f.Projects[0].Public = true, true
	for _, c := range []connector.Connector{NewConfluence(), NewJira()} {
		s := session(t, f, c, map[string]string{"site_url": ""})
		_, byPath, _ := discovered(t, s, "")
		o, ok := byPath[c.Descriptor().Kind+"/anonymous access"]
		if !ok {
			t.Fatalf("%s: nothing stands for anonymous access", c.Descriptor().Kind)
		}
		facts := accessFacts(t, s)
		if got := gapsOf(facts); !slices.Equal(got, []string{o.Ref.ID}) || strings.Contains(sprint(facts), anonymous) {
			t.Errorf("%s: gaps %v", c.Descriptor().Kind, got)
		}
		for _, x := range facts {
			if x.Gap != nil && !strings.Contains(x.Gap.Reason, "site_url") {
				t.Errorf("the gap does not name the setting: %q", x.Gap.Reason)
			}
		}
		r, err := s.Check(context.Background())
		if err != nil || !strings.Contains(strings.Join(r.Warnings, "\n"), "site_url") {
			t.Errorf("%s: check does not recommend it: %v %v", c.Descriptor().Kind, r.Warnings, err)
		}
	}
	if got := anonymousProbes(f); len(got) != 0 {
		t.Errorf("probed: %v", got)
	}
}

func TestAnotherSitesAnswersProveNothing(t *testing.T) {
	f := world(t)
	f.SiteID = "99999999-0000-0000-0000-000000000000"
	f.Spaces[0].Public = true
	s := session(t, f, NewConfluence(), nil)
	r, err := s.Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(r.Missing, "\n"), "site_url") {
		t.Errorf("check accepted another site: %v %v", r.Missing, err)
	}
	discovered(t, s, "")
	facts := accessFacts(t, s)
	if got := gapsOf(facts); !slices.Contains(got, "confluence://"+cloud+"/space/10") || strings.Contains(sprint(facts), anonymous) {
		t.Errorf("gaps %v", got)
	}
	for _, p := range anonymousProbes(f) {
		if !strings.HasSuffix(p, "/_edge/tenant_info") {
			t.Errorf("asked another site: %s", p)
		}
	}
}

func TestASignInPageIsARefusalAndOtherRedirectsProveNothing(t *testing.T) {
	f := world(t)
	for location, unknown := range map[string]bool{"https://id.atlassian.com/login?continue=x": false, f.Server.URL + "/login.jsp?os_destination=x": false,
		"https://elsewhere.example/moved": true} {
		f.SignIn = location
		facts := accessFacts(t, session(t, f, NewConfluence(), nil))
		if got := len(gapsOf(facts)) > 0; got != unknown {
			t.Errorf("%s: gap %t", location, got)
		}
	}
}

func TestTheSiteAddressIsChecked(t *testing.T) {
	cfg := func(v string) connector.Config {
		return connector.Config{Settings: map[string]string{"cloud_id": cloud, "site_url": v}}
	}
	rules, err := NewConfluence().Endpoints(cfg("https://halden.atlassian.net"))
	if err != nil || !slices.ContainsFunc(rules, func(r netx.Rule) bool { return r.Host == "halden.atlassian.net" }) {
		t.Fatalf("%+v %v", rules, err)
	}
	for _, bad := range []string{"http://halden.atlassian.net", "https://evil.example", "https://halden.atlassian.net.evil.example", "https://halden.atlassian.net/wiki", "halden.atlassian.net"} {
		if _, err := NewConfluence().Endpoints(cfg(bad)); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}
