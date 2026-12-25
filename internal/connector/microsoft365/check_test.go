package microsoft365

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
)

func check(t *testing.T, f *Fake, extra map[string]string) connector.CheckReport {
	t.Helper()
	r, err := open(t, f, extra).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCheckNamesTheMissingPermissionForEachOperation(t *testing.T) {
	f := world(t)
	r := check(t, f, everything)
	if !r.Reachable || len(r.Missing)+len(r.Excess) != 0 || !strings.Contains(r.ReadProof, "download the first byte") || !strings.Contains(r.Identity, ScanApp) {
		t.Fatalf("%+v", r)
	}
	all := slices.Clone(f.Apps[ScanApp].Roles)
	// Without one permission, Check names it.
	for permission, operation := range map[string]string{
		"Sites.Read.All": "list all sites", "User.Read.All": "list users", "GroupMember.Read.All": "list groups",
		"Team.ReadBasic.All": "list teams", "Channel.ReadBasic.All": "list channels", "ChannelMember.Read.All": "list channel members",
		"ChannelMessage.Read.All": "read channel messages", "Mail.Read": "one",
	} {
		f.Apps[ScanApp].Roles = slices.DeleteFunc(slices.Clone(all), func(r string) bool { return r == permission })
		r := check(t, f, everything)
		if !slices.ContainsFunc(r.Missing, func(m string) bool { return strings.Contains(m, operation) && strings.Contains(m, permission) }) {
			t.Errorf("without %s: %q", permission, r.Missing)
		}
	}
	f.Apps[ScanApp].Roles = append(slices.Clone(all), "Sites.FullControl.All", "Files.ReadWrite.All")
	r = check(t, f, everything)
	if len(r.Excess) != 2 {
		t.Errorf("excess: %q", r.Excess)
	}
	// Permissions that the settings do not ask for are more than needed.
	f.Apps[ScanApp].Roles = all
	r = check(t, f, nil)
	if !slices.ContainsFunc(r.Excess, func(e string) bool { return strings.Contains(e, "Mail.Read") }) {
		t.Errorf("excess without mail: %q", r.Excess)
	}
}

func TestAPilotWithSitesSelected(t *testing.T) {
	f := world(t)
	f.Apps[ScanApp].Roles = []string{"Sites.Selected", "User.Read.All", "GroupMember.Read.All"}
	f.Apps[ScanApp].Selected = map[string]bool{siteA: true}
	only := map[string]string{"sites": siteA, "lists": "false"}
	r := check(t, f, only)
	if len(r.Missing) != 0 {
		t.Fatalf("%q", r.Missing)
	}
	l := discovered(t, open(t, f, only), connector.Scope{}, "")
	if _, ok := l.byPath["sites/Finance/Documents/plan.txt"]; !ok {
		t.Fatal("the granted site is not listed")
	}
	// A site without a grant is denied, not missing.
	both := map[string]string{"sites": siteA + "\n" + siteB, "lists": "false"}
	r = check(t, f, both)
	if !slices.ContainsFunc(r.Missing, func(m string) bool { return strings.Contains(m, "Sites.Selected") }) {
		t.Errorf("%q", r.Missing)
	}
	l = discovered(t, open(t, f, both), connector.Scope{}, "")
	if o := l.byPath["sites/"+siteB]; o.State != connector.StateDenied {
		t.Errorf("%+v", o)
	}
	// Without a list of sites, Sites.Selected cannot enumerate.
	r = check(t, f, nil)
	if !slices.ContainsFunc(r.Missing, func(m string) bool { return strings.Contains(m, "Sites.Read.All") }) {
		t.Errorf("%q", r.Missing)
	}
}

func throwawayKeyPair(t *testing.T) (key, cert []byte) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "stand-in"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	// Put together at run time, so that no key is in the repository.
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: kd}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestSigningInWithACertificateOrAWorkloadToken(t *testing.T) {
	f := world(t)
	key, cert := throwawayKeyPair(t)
	f.Apps[ScanApp].CertPEM = cert
	cfg := f.Config(t, map[string]string{"credential_mode": ModeCertificate})
	cfg.Secrets = func(context.Context, string) (string, error) { return string(key) + string(cert), nil }
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg.Secrets = func(context.Context, string) (string, error) { return "not a key", nil }
	s, _ = New().Open(context.Background(), cfg)
	if _, err := s.Check(context.Background()); err == nil || strings.Contains(err.Error(), "not a key") {
		t.Fatalf("%v", err)
	}
	f.Apps[ScanApp].CertPEM = nil
	token := t.TempDir() + "/token"
	if err := os.WriteFile(token, []byte("projected.service.account-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg = f.Config(t, map[string]string{"credential_mode": ModeWorkload, "federated_token_file": token})
	cfg.ReadFile = connectortest.ReadFile
	s, err = New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestEachCloudHasItsOwnHostsAndNoOthers(t *testing.T) {
	for cloud, want := range map[string][]string{
		"public":  {"graph.microsoft.com", "login.microsoftonline.com", "contoso.sharepoint.com", "contoso-my.sharepoint.com"},
		"gcchigh": {"graph.microsoft.us", "login.microsoftonline.us", "contoso.sharepoint.us", "contoso-my.sharepoint.us"},
		"dod":     {"dod-graph.microsoft.us", "login.microsoftonline.us", "contoso.sharepoint-mil.us", "contoso-my.sharepoint-mil.us"},
		"china":   {"microsoftgraph.chinacloudapi.cn", "login.chinacloudapi.cn", "contoso.sharepoint.cn", "contoso-my.sharepoint.cn"},
	} {
		rules, err := New().Endpoints(connector.Config{Settings: map[string]string{"tenant_id": Tenant, "client_id": ScanApp, "sharepoint_hostname": "contoso", "cloud": cloud, "credential_mode": ModeSecret}})
		if err != nil {
			t.Fatal(err)
		}
		var hosts []string
		for _, r := range rules {
			hosts = append(hosts, r.Host)
			if r.Port != 443 {
				t.Errorf("%s: port %d", cloud, r.Port)
			}
		}
		if !slices.Equal(hosts, want) {
			t.Errorf("%s: %v", cloud, hosts)
		}
	}
}

func TestSettingsThatAreRefused(t *testing.T) {
	good := map[string]string{"tenant_id": Tenant, "client_id": ScanApp, "sharepoint_hostname": "contoso", "credential_mode": ModeSecret}
	for name, change := range map[string]map[string]string{
		"a domain as tenant":        {"tenant_id": "contoso.onmicrosoft.com"},
		"a tenant with a path":      {"tenant_id": Tenant + "/../x"},
		"a host as SharePoint name": {"sharepoint_hostname": "evil.example"},
		"another cloud":             {"cloud": "mars"},
		"no mode":                   {"credential_mode": ""},
		"workload without a file":   {"credential_mode": ModeWorkload},
		"the same application":      {"change_user": strings.ToUpper(ScanApp)},
		"messages without teams":    {"teams_messages": "true"},
		"labels":                    {"labels": "some"},
		"a bound":                   {"max_items_per_drive": "0"},
	} {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		for k, v := range change {
			m[k] = v
		}
		if _, err := New().Endpoints(connector.Config{Settings: m}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
