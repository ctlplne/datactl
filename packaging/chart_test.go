package packaging

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const chartDir = "../deploy/helm/datactl"

func helm(t *testing.T, args ...string) (string, error) {
	t.Helper()
	path, err := exec.LookPath("helm")
	if err != nil {
		t.Fatalf("these tests need the helm program on PATH (https://helm.sh/docs/intro/install/): %v", err)
	}
	cmd := exec.Command(path, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	if err != nil {
		return errb.String(), err
	}
	return out.String(), nil
}

type obj = map[string]any

func decodeAll(t *testing.T, text string) []obj {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(text))
	var out []obj
	for {
		var o obj
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("rendered YAML is invalid: %v", err)
		}
		if o != nil {
			out = append(out, o)
		}
	}
}

func kind(o obj) string { return o["kind"].(string) }
func name(o obj) string { return o["metadata"].(obj)["name"].(string) }

func dig(o any, path ...string) any {
	for _, p := range path {
		m, ok := o.(obj)
		if !ok {
			return nil
		}
		o = m[p]
	}
	return o
}

var base = []string{"--set", "publicUrl=https://datactl.example.com", "--namespace", "datactl-test"}

func render(t *testing.T, extra ...string) []obj {
	t.Helper()
	args := append(append([]string{"template", "rel", chartDir}, base...), extra...)
	out, err := helm(t, args...)
	if err != nil {
		t.Fatalf("helm template %v: %v\n%s", extra, err, out)
	}
	return decodeAll(t, out)
}

// withWorker adds a worker to a release, and aWorkerAlone installs one at a site
// that has no server.
var (
	withWorker   = []string{"--set", "worker.enabled=true", "--set", "worker.tokenSecret=wt"}
	aWorkerAlone = append([]string{"--set", "server.enabled=false", "--set", "worker.serverUrl=https://hq.example.com", "--set", "worker.allow={db1:5432,*.example.com:443}",
		"--set", "worker.folders[0].name=share", "--set", "worker.folders[0].persistentVolumeClaim.claimName=files", "--set", "worker.secrets.secretName=creds", "--set", "worker.caSecretName=hq-ca"}, withWorker...)
)

func TestChartLints(t *testing.T) {
	for _, set := range [][]string{nil, {"--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw"}, {"--set", "database.mode=external", "--set", "database.external.existingSecret=db"}, withWorker, aWorkerAlone} {
		out, err := helm(t, append([]string{"lint", chartDir, "--strict"}, append(append([]string{}, base...), set...)...)...)
		if err != nil {
			t.Errorf("helm lint %v: %v\n%s", set, err, out)
		}
	}
}

// podSpecs returns the pod templates of every workload with the workload name.
func podSpecs(objs []obj) map[string]obj {
	out := map[string]obj{}
	for _, o := range objs {
		if k := kind(o); k == "Deployment" || k == "StatefulSet" {
			out[name(o)] = dig(o, "spec", "template", "spec").(obj)
		}
	}
	return out
}

func TestChartPodsFollowTheRestrictedProfile(t *testing.T) {
	for _, set := range [][]string{{"--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw"}, {"--set", "database.mode=external", "--set", "database.external.existingSecret=db"}, withWorker, aWorkerAlone} {
		objs := render(t, set...)
		pods := podSpecs(objs)
		if len(pods) < 1 {
			t.Fatal("no workloads")
		}
		for n, spec := range pods {
			if dig(spec, "securityContext", "runAsNonRoot") != true {
				t.Errorf("%s: pod does not set runAsNonRoot", n)
			}
			if dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
				t.Errorf("%s: seccomp profile is not RuntimeDefault", n)
			}
			for _, banned := range []string{"hostNetwork", "hostPID", "hostIPC"} {
				if spec[banned] == true {
					t.Errorf("%s sets %s", n, banned)
				}
			}
			if spec["automountServiceAccountToken"] != false {
				t.Errorf("%s mounts the service account token", n)
			}
			for _, list := range []string{"containers", "initContainers"} {
				cs, _ := spec[list].([]any)
				for _, c := range cs {
					c := c.(obj)
					sc := dig(c, "securityContext")
					if dig(sc, "allowPrivilegeEscalation") != false || dig(sc, "readOnlyRootFilesystem") != true || dig(sc, "runAsNonRoot") != true || dig(sc, "privileged") == true {
						t.Errorf("%s/%s: container security context %v", n, c["name"], sc)
					}
					drop, _ := dig(sc, "capabilities", "drop").([]any)
					if len(drop) != 1 || drop[0] != "ALL" {
						t.Errorf("%s/%s drops %v, want ALL", n, c["name"], drop)
					}
					if dig(sc, "capabilities", "add") != nil {
						t.Errorf("%s/%s adds capabilities", n, c["name"])
					}
					if _, ok := c["resources"].(obj); !ok || dig(c, "resources", "requests") == nil {
						t.Errorf("%s/%s has no resource requests", n, c["name"])
					}
				}
			}
		}
	}
}

func TestChartHasNoClusterWideRights(t *testing.T) {
	for _, o := range render(t, "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw", "--set", "ingress.enabled=true", "--set", "ingress.host=datactl.example.com") {
		switch kind(o) {
		case "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding", "PodSecurityPolicy", "CustomResourceDefinition", "Namespace", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration":
			t.Errorf("the chart creates a %s (%s); it must hold no rights of its own", kind(o), name(o))
		}
		if kind(o) == "ServiceAccount" && o["automountServiceAccountToken"] != false {
			t.Error("the service account mounts a token")
		}
	}
}

func TestChartSeparatesServerAndGateway(t *testing.T) {
	objs := render(t, "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw")
	pods := podSpecs(objs)
	if pods["rel-server"] == nil || pods["rel-gateway"] == nil || pods["rel-postgresql"] == nil {
		t.Fatalf("workloads: %v", keys(pods))
	}
	args, _ := dig(pods["rel-gateway"], "containers").([]any)
	if a := args[0].(obj)["args"].([]any); a[0] != "gateway" {
		t.Errorf("the gateway runs %v", a)
	}
	// The server turns its built-in gateway off, because the gateway is its own deployment.
	found := false
	for _, e := range dig(pods["rel-server"], "containers").([]any)[0].(obj)["env"].([]any) {
		e := e.(obj)
		if e["name"] == "DATACTL_GATEWAY_LISTEN" && e["value"] == "" {
			found = true
		}
	}
	if !found {
		t.Error("the server keeps its built-in gateway")
	}
	var policies []string
	for _, o := range objs {
		if kind(o) == "NetworkPolicy" {
			policies = append(policies, name(o))
		}
	}
	for _, want := range []string{"rel-default-deny", "rel-server", "rel-gateway", "rel-postgresql"} {
		if !contains(policies, want) {
			t.Errorf("no network policy %s (have %v)", want, policies)
		}
	}
	without := render(t)
	if podSpecs(without)["rel-gateway"] != nil {
		t.Error("the gateway is on by default")
	}
}

// A worker at another site brings no server, no database and no secret with it,
// and nothing can reach it.
func TestChartInstallsAWorkerWithoutAServer(t *testing.T) {
	objs := render(t, aWorkerAlone...)
	for _, o := range objs {
		switch k := kind(o); {
		case k == "Deployment" && name(o) == "rel-worker", k == "ServiceAccount", k == "NetworkPolicy" && name(o) == "rel-default-deny":
		default:
			t.Errorf("a worker alone brings %s %s", k, name(o))
		}
	}
	pod := podSpecs(objs)["rel-worker"]
	c := dig(pod, "containers").([]any)[0].(obj)
	if c["ports"] != nil {
		t.Errorf("the worker has ports: %v", c["ports"])
	}
	env := map[string]any{}
	for _, e := range c["env"].([]any) {
		env[e.(obj)["name"].(string)] = e.(obj)["value"]
	}
	for k, want := range map[string]string{"DATACTL_SERVER_URL": "https://hq.example.com", "DATACTL_WORKER_ALLOW": "db1:5432,*.example.com:443", "DATACTL_WORKER_ALLOW_CHANGES": "false",
		"DATACTL_WORKER_CA": "/secrets/server-ca/ca.crt", "DATACTL_WORKER_FOLDERS": "/data", "DATACTL_WORKER_HEALTH": "127.0.0.1:8471"} {
		if env[k] != want {
			t.Errorf("%s is %v, want %s", k, env[k], want)
		}
	}
	mounts := map[string]any{}
	for _, m := range c["volumeMounts"].([]any) {
		m := m.(obj)
		mounts[m["mountPath"].(string)] = m["readOnly"]
	}
	for _, at := range []string{"/data/share", "/etc/datactl/secrets", "/secrets/worker", "/secrets/server-ca"} {
		if mounts[at] != true {
			t.Errorf("%s is not mounted read-only: %v", at, mounts)
		}
	}
	// With a server in the same release the worker finds it and may reach it.
	both := render(t, withWorker...)
	found := false
	for _, e := range dig(podSpecs(both)["rel-worker"], "containers").([]any)[0].(obj)["env"].([]any) {
		found = found || e.(obj)["name"] == "DATACTL_SERVER_URL" && e.(obj)["value"] == "http://rel-server:8470"
	}
	if !found {
		t.Error("the worker does not find the server of its release")
	}
	if podSpecs(render(t))["rel-worker"] != nil {
		t.Error("the worker is on by default")
	}
}

func TestChartExternalDatabase(t *testing.T) {
	objs := render(t, "--set", "database.mode=external", "--set", "database.external.existingSecret=mydb")
	for _, o := range objs {
		if kind(o) == "StatefulSet" || (kind(o) == "Secret" && name(o) == "rel-db") {
			t.Errorf("external mode still creates %s %s", kind(o), name(o))
		}
	}
	text, _ := helm(t, append([]string{"template", "rel", chartDir}, append(base, "--set", "database.mode=external", "--set", "database.external.existingSecret=mydb")...)...)
	if !strings.Contains(text, "name: mydb") || !strings.Contains(text, "key: url") {
		t.Error("the server does not read the database address from the given Secret")
	}
}

func TestChartRefusesWhatCannotWork(t *testing.T) {
	cases := []struct {
		name  string
		args  []string
		wants string
	}{
		{"no public address", []string{"template", "rel", chartDir}, "publicUrl is required"},
		{"plain http public address", []string{"template", "rel", chartDir, "--set", "publicUrl=http://x.example.com"}, "publicUrl"},
		{"gateway without token", append(append([]string{"template", "rel", chartDir}, base...), "--set", "gateway.enabled=true"), "gateway.tokenSecret is required"},
		{"worker without token", append(append([]string{"template", "rel", chartDir}, base...), "--set", "worker.enabled=true"), "worker.tokenSecret is required"},
		{"worker that knows no server", append(append(append([]string{"template", "rel", chartDir}, base...), withWorker...), "--set", "server.enabled=false"), "worker.serverUrl is required"},
		{"gateway that knows no server", append(append([]string{"template", "rel", chartDir}, base...), "--set", "server.enabled=false", "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw"), "gateway.serverUrl is required"},
		{"a destination without a port", append(append(append([]string{"template", "rel", chartDir}, base...), withWorker...), "--set", "worker.allow={db1}"), "allow"},
		{"a folder without a volume", append(append(append([]string{"template", "rel", chartDir}, base...), withWorker...), "--set", "worker.folders[0].name=share"), "folders"},
		{"external without secret", append(append([]string{"template", "rel", chartDir}, base...), "--set", "database.mode=external"), "database.external.existingSecret is required"},
		{"unknown value", append(append([]string{"template", "rel", chartDir}, base...), "--set", "serverr.replicas=2"), "serverr"},
	}
	for _, c := range cases {
		out, err := helm(t, c.args...)
		if err == nil || !strings.Contains(out, c.wants) {
			t.Errorf("%s: want an error containing %q, got err=%v out=%q", c.name, c.wants, err, out)
		}
	}
}

func TestChartGeneratesSecretsOnce(t *testing.T) {
	objs := render(t)
	var rk, db obj
	for _, o := range objs {
		if kind(o) == "Secret" && name(o) == "rel-root-key" {
			rk = o
		}
		if kind(o) == "Secret" && name(o) == "rel-db" {
			db = o
		}
	}
	if rk == nil || db == nil {
		t.Fatal("no generated secrets")
	}
	raw, err := base64.StdEncoding.DecodeString(dig(rk, "data", "root.key").(string))
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{64}$`).Match(raw) {
		t.Errorf("the root key is not 32 bytes in hexadecimal: %q (%v)", raw, err)
	}
	for _, o := range []obj{rk, db} {
		if dig(o, "metadata", "annotations", "helm.sh/resource-policy") != "keep" {
			t.Errorf("%s is deleted with the release", name(o))
		}
	}
	// A second render must not give the same value: nothing is derived from a fixed seed.
	again := render(t)
	for _, o := range again {
		if kind(o) == "Secret" && name(o) == "rel-root-key" && dig(o, "data", "root.key") == dig(rk, "data", "root.key") {
			t.Error("two renders gave the same root key")
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func keys(m map[string]obj) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestChartBackupIsOffByDefaultAndSeparate(t *testing.T) {
	for _, o := range render(t) {
		if kind(o) == "CronJob" {
			t.Fatal("the backup job is on by default")
		}
	}
	var job obj
	for _, o := range render(t, "--set", "backup.enabled=true", "--set", "backup.databaseSecret=bk", "--set", "backup.recoveryKeyConfigMap=rk", "--set", "backup.existingClaim=pvc") {
		if kind(o) == "CronJob" {
			job = o
		}
	}
	if job == nil {
		t.Fatal("no backup CronJob")
	}
	spec := dig(job, "spec", "jobTemplate", "spec", "template", "spec").(obj)
	if dig(spec, "securityContext", "runAsNonRoot") != true {
		t.Error("the backup pod can run as root")
	}
	c := spec["containers"].([]any)[0].(obj)
	if dig(c, "securityContext", "readOnlyRootFilesystem") != true || dig(c, "securityContext", "allowPrivilegeEscalation") != false {
		t.Errorf("backup container security: %v", c["securityContext"])
	}
	// The server never gets the backup credentials.
	text, _ := helm(t, append([]string{"template", "rel", chartDir}, append(base, "--set", "backup.enabled=true", "--set", "backup.databaseSecret=bk", "--set", "backup.recoveryKeyConfigMap=rk", "--set", "backup.existingClaim=pvc")...)...)
	for _, o := range decodeAll(t, text) {
		if kind(o) == "Deployment" && strings.Contains(mustYAML(o), "name: bk") {
			t.Errorf("deployment %s mounts the backup credentials", name(o))
		}
	}
}

func mustYAML(o obj) string {
	b, _ := yaml.Marshal(o)
	return string(b)
}

// TestPostgresImageIsPinnedOnceForBoth keeps the compose file and the chart on
// the PostgreSQL image that deploy/postgres.image names (tag and digest).
func TestPostgresImageIsPinnedOnceForBoth(t *testing.T) {
	b, err := os.ReadFile("../deploy/postgres.image")
	if err != nil {
		t.Fatal(err)
	}
	ref := strings.TrimSpace(string(b))
	if !regexp.MustCompile(`^postgres:[0-9]+@sha256:[0-9a-f]{64}$`).MatchString(ref) {
		t.Fatalf("deploy/postgres.image holds %q; want tag and digest", ref)
	}
	for _, f := range []string{"../deploy/compose/compose.yaml", "../deploy/helm/datactl/values.yaml"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), ref) {
			t.Errorf("%s does not use %s", f, ref)
		}
		for _, m := range regexp.MustCompile(`postgres:[0-9]+(@sha256:[0-9a-f]+)?`).FindAllString(string(b), -1) {
			if m != ref {
				t.Errorf("%s names %s, which is not the pinned reference", f, m)
			}
		}
	}
}

// allowed answers whether the rendered network policies let a pod with the given
// labels in the given namespace reach a pod of one component on a port. It
// understands the selectors that the chart uses: pod selectors with labels and
// namespace selectors with labels.
func allowed(objs []obj, fromNS string, from map[string]string, toComponent string, port int) bool {
	to := map[string]string{"app.kubernetes.io/name": "datactl", "app.kubernetes.io/instance": "rel", "app.kubernetes.io/component": toComponent}
	covered := false
	for _, o := range objs {
		if kind(o) != "NetworkPolicy" {
			continue
		}
		spec := o["spec"].(obj)
		if !matchLabels(dig(spec, "podSelector", "matchLabels"), to) {
			continue
		}
		covered = true
		rules, _ := spec["ingress"].([]any)
		for _, r := range rules {
			r := r.(obj)
			portOK := r["ports"] == nil
			for _, p := range asList(r["ports"]) {
				if p.(obj)["port"].(int) == port {
					portOK = true
				}
			}
			if !portOK {
				continue
			}
			for _, f := range asList(r["from"]) {
				f := f.(obj)
				if ns, ok := f["namespaceSelector"]; ok {
					if !matchLabels(dig(ns, "matchLabels"), map[string]string{"kubernetes.io/metadata.name": fromNS}) {
						continue
					}
					if _, both := f["podSelector"]; !both {
						return true
					}
				} else if fromNS != "datactl-test" {
					continue // a pod selector alone means the policy's own namespace
				}
				if ps, ok := f["podSelector"]; ok && matchLabels(dig(ps, "matchLabels"), from) {
					return true
				}
			}
		}
	}
	return !covered
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func matchLabels(sel any, have map[string]string) bool {
	m, _ := sel.(obj)
	for k, v := range m {
		if have[k] != v.(string) {
			return false
		}
	}
	return true
}

// TestNetworkPoliciesOpenTheWholeMesh checks every path that the product needs,
// and some that it must not have, against the rendered policies.
func TestNetworkPoliciesOpenTheWholeMesh(t *testing.T) {
	comp := func(c string) map[string]string {
		return map[string]string{"app.kubernetes.io/name": "datactl", "app.kubernetes.io/instance": "rel", "app.kubernetes.io/component": c}
	}
	objs := render(t, "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw", "--set", "backup.enabled=true", "--set", "backup.databaseSecret=b", "--set", "backup.recoveryKeyConfigMap=r", "--set", "backup.existingClaim=c",
		"--set", "worker.enabled=true", "--set", "worker.tokenSecret=wt", "--set", "networkPolicy.serverIngressFrom[0].namespaceSelector.matchLabels.kubernetes\\.io/metadata\\.name=ingress-nginx")
	must := []struct {
		what   string
		ns     string
		from   map[string]string
		to     string
		port   int
		expect bool
	}{
		{"gateway to server", "datactl-test", comp("gateway"), "server", 8470, true},
		{"worker to server", "datactl-test", comp("worker"), "server", 8470, true},
		{"the worker must not reach the database", "datactl-test", comp("worker"), "postgresql", 5432, false},
		{"nothing reaches a worker", "datactl-test", comp("server"), "worker", 8471, false},
		{"server to its database", "datactl-test", comp("server"), "postgresql", 5432, true},
		{"backup job to the database", "datactl-test", comp("backup"), "postgresql", 5432, true},
		{"ingress controller to server", "ingress-nginx", map[string]string{"app": "controller"}, "server", 8470, true},
		{"applications to the gateway", "datactl-test", map[string]string{"app": "client"}, "gateway", 8480, true},
		{"the gateway must not reach the database", "datactl-test", comp("gateway"), "postgresql", 5432, false},
		{"the backup job must not reach the server", "datactl-test", comp("backup"), "server", 8470, false},
		{"a pod elsewhere must not reach the database", "other", map[string]string{"app": "x"}, "postgresql", 5432, false},
		{"the wrong port on the server", "datactl-test", comp("gateway"), "server", 22, false},
	}
	for _, m := range must {
		if got := allowed(objs, m.ns, m.from, m.to, m.port); got != m.expect {
			t.Errorf("%s: allowed=%v, want %v", m.what, got, m.expect)
		}
	}
	// Without the backup job the database stays closed to it.
	without := render(t, "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw")
	if allowed(without, "datactl-test", comp("backup"), "postgresql", 5432) {
		t.Error("the database is open to a backup job that is not enabled")
	}
}

func TestChartTLSAndPersistence(t *testing.T) {
	text, err := helm(t, append([]string{"template", "rel", chartDir}, append(base, "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw",
		"--set", "server.tls.secretName=srvtls", "--set", "gateway.persistence.enabled=true", "--set", "ingress.enabled=true", "--set", "ingress.host=d.example.com")...)...)
	if err != nil {
		t.Fatal(text)
	}
	for _, want := range []string{"--server=https://rel-server:8470", "--ca=/secrets/server-ca/ca.crt", "scheme: HTTPS", "DATACTL_TLS_CERT_FILE", "kind: StatefulSet\nmetadata:\n  name: rel-gateway", "backend-protocol", "fsGroup: 65532", "fsGroupChangePolicy: OnRootMismatch"} {
		if !strings.Contains(text, strings.ReplaceAll(want, "\\n", "\n")) {
			t.Errorf("rendered chart lacks %q", want)
		}
	}
	plain, _ := helm(t, append([]string{"template", "rel", chartDir}, append(base, "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw")...)...)
	if strings.Contains(plain, "--ca=") || !strings.Contains(plain, "--server=http://rel-server:8470") {
		t.Error("without TLS the gateway must talk plain HTTP and take no CA")
	}
	notes, _ := helm(t, append([]string{"install", "rel", chartDir, "--dry-run=client"}, append(base, "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw")...)...)
	if !strings.Contains(notes, "token and the policy it fetches cross the") {
		t.Error("NOTES does not warn that the gateway token crosses the cluster unencrypted")
	}
	withTLS, _ := helm(t, append([]string{"install", "rel", chartDir, "--dry-run=client"}, append(base, "--set", "gateway.enabled=true", "--set", "gateway.tokenSecret=gw", "--set", "server.tls.secretName=srvtls")...)...)
	if strings.Contains(withTLS, "cross the") {
		t.Error("NOTES warns about plain HTTP although the server has TLS")
	}
}
