package estate

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/lab/agent"
	"github.com/ctlplne/datactl/lab/dataset"
)

var exe string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "datactl-lab-estate-test")
	if err != nil {
		panic(err)
	}
	exe = filepath.Join(dir, "datactl-lab")
	cmd := exec.Command("go", "build", "-o", exe, "github.com/ctlplne/datactl/cmd/datactl-lab")
	if out, err := cmd.CombinedOutput(); err != nil {
		os.RemoveAll(dir)
		panic("build datactl-lab: " + err.Error() + "\n" + string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func readEndpoints(t *testing.T, path string) Endpoints {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ep Endpoints
	if err := json.Unmarshal(b, &ep); err != nil {
		t.Fatal(err)
	}
	return ep
}

func pids(e *Estate) map[string]int {
	m := map[string]int{}
	for _, s := range e.Status(context.Background()) {
		m[s.Name] = s.PID
	}
	return m
}

func TestEstateLifecycle(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	out, oracle, state := filepath.Join(root, "out"), filepath.Join(root, "oracle"), filepath.Join(root, "state")
	if err := dataset.Generate(out, oracle, 11); err != nil {
		t.Fatal(err)
	}
	if err := dataset.Delta(out, oracle, 11); err != nil {
		t.Fatal(err)
	}
	// A bystander that the estate must never touch.
	decoy := exec.Command("sleep", "600")
	if err := decoy.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = decoy.Process.Kill(); _ = decoy.Wait() })

	opt := Options{Out: out, State: state, BasePort: FreeBlock(t), Exe: exe}
	e, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.Down(context.Background(), false) })
	ep, err := e.Up(ctx)
	if err != nil {
		t.Fatalf("up: %v", err)
	}
	if ep.SchemaVersion != 1 || len(ep.Tenants) != 2 {
		t.Fatalf("%+v", ep)
	}
	disk := readEndpoints(t, filepath.Join(state, "endpoints.json"))
	if disk.Receiver.Approved != ep.Receiver.Approved {
		t.Fatal("endpoints.json differs from the returned endpoints")
	}
	if inside(filepath.Join(state, "endpoints.json"), out) {
		t.Fatal("credentials must not be written into the dataset output")
	}

	t.Run("databases", func(t *testing.T) {
		for tenant, te := range ep.Tenants {
			conn, err := pgx.Connect(ctx, te.Postgres.AdminDSN)
			if err != nil {
				t.Fatalf("%s: %v", tenant, err)
			}
			var n int
			if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.customers`).Scan(&n); err != nil || n != 120 {
				t.Fatalf("%s customers: %v %d", tenant, err, n)
			}
			conn.Close(ctx)
			sc, err := pgx.Connect(ctx, te.Postgres.ScannerDSN)
			if err != nil {
				t.Fatalf("scanner login on %s: %v", tenant, err)
			}
			if _, err := sc.Exec(ctx, `CREATE TABLE lab_nope (a int)`); err == nil {
				t.Fatalf("the scanner could create a table on %s", tenant)
			}
			sc.Close(ctx)
		}
	})

	t.Run("services and agent through the estate", func(t *testing.T) {
		te := ep.Tenants["tenant-a"]
		res := agent.Run(ctx, agent.Config{MCPURL: te.Tools.MCPURL, ModelURL: ep.Model.OpenAIBase, Model: "double-summarize", OrderID: 5,
			UploadURL: ep.Receiver.Approved + "/result", Stream: true})
		if res.ExitCode != 0 {
			t.Fatalf("%+v", res)
		}
		b, _ := os.ReadFile(te.Tools.AccessLog)
		if !strings.Contains(string(b), `"table":"orders"`) {
			t.Fatalf("access log %s", b)
		}
		resp, err := http.Get(ep.Receiver.Control + "/v1/captures")
		if err != nil {
			t.Fatal(err)
		}
		var l struct{ Count int }
		_ = json.NewDecoder(resp.Body).Decode(&l)
		resp.Body.Close()
		if l.Count != 1 {
			t.Fatalf("receiver captured %d", l.Count)
		}
		c, err := net.DialTimeout("tcp", ep.SMTP.Addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		c.Close()
		if !bytes.HasPrefix(buf[:n], []byte("220 ")) {
			t.Fatalf("smtp greeting %q", buf[:n])
		}
	})

	t.Run("up twice changes nothing", func(t *testing.T) {
		before := pids(e)
		e2, err := Open(opt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e2.Up(ctx); err != nil {
			t.Fatalf("second up: %v", err)
		}
		after := pids(e2)
		for name, pid := range before {
			if after[name] != pid {
				t.Fatalf("%s restarted: %d -> %d", name, pid, after[name])
			}
		}
		again := readEndpoints(t, filepath.Join(state, "endpoints.json"))
		if again.Tenants["tenant-a"].Postgres.AdminDSN != ep.Tenants["tenant-a"].Postgres.AdminDSN {
			t.Fatal("credentials changed between runs")
		}
	})

	if ep.Minio != nil {
		t.Run("object store identities and day 2", func(t *testing.T) { objectStore(t, ctx, e, ep, out) })
	} else {
		t.Logf("object store not exercised: %v", ep.Warnings)
	}

	t.Run("down stops only our processes", func(t *testing.T) {
		// A registry entry that points at the bystander must not get it killed.
		e.reg.Procs["bystander"] = Proc{Name: "bystander", Kind: "service", PID: decoy.Process.Pid, Marker: state}
		stopped, err := e.Down(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range stopped {
			if s == "bystander" {
				t.Fatal("down stopped a process whose command line does not match")
			}
		}
		if !pidAlive(decoy.Process.Pid) {
			t.Fatal("the bystander was killed")
		}
		deadline := time.Now().Add(20 * time.Second)
		for _, port := range []int{opt.BasePort + 1, opt.BasePort + 3, opt.BasePort + 20, opt.BasePort + 21} {
			for !portFree(port) {
				if time.Now().After(deadline) {
					t.Fatalf("port %d still in use after down", port)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		if _, err := e.Down(ctx, false); err != nil {
			t.Fatalf("second down: %v", err)
		}
		if _, err := os.Stat(filepath.Join(state, "pg", "tenant-a", "postmaster.pid")); err == nil {
			t.Fatal("postgres still has a pid file")
		}
	})
}

func objectStore(t *testing.T, ctx context.Context, e *Estate, ep *Endpoints, out string) {
	t.Helper()
	var mf manifest
	if err := readJSON(filepath.Join(out, "tenant-a", "manifest.json"), &mf); err != nil {
		t.Fatal(err)
	}
	var boardKey string
	for _, o := range mf.Objects {
		if strings.HasPrefix(o.Key, "board/") {
			boardKey = o.Key
			break
		}
	}
	if boardKey == "" {
		t.Fatal("no object under board/")
	}
	user := func(name string) *s3Client {
		for _, u := range ep.Minio.Users {
			if u.Tenant == "tenant-a" && u.Principal == name {
				return &s3Client{endpoint: ep.Minio.Endpoint, access: u.AccessKey, secret: u.SecretKey, hc: http.DefaultClient}
			}
		}
		t.Fatalf("no object store user %s", name)
		return nil
	}
	status := func(c *s3Client, key string) int {
		resp, err := c.do(ctx, http.MethodGet, mf.Bucket, key, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	intern := user("intern@halden-outfitters.example")
	if got := status(intern, boardKey); got != http.StatusForbidden {
		t.Fatalf("intern reads board/ with status %d before the change", got)
	}
	if got := status(user("svc-datactl-scanner"), boardKey); got != 200 {
		t.Fatalf("scanner status %d", got)
	}
	// The scanner lists the whole bucket; an ordinary user only named prefixes.
	if got := status(user("svc-datactl-scanner"), ""); got != 200 {
		t.Fatalf("the scanner lists the bucket with status %d", got)
	}
	if got := status(intern, ""); got != http.StatusForbidden {
		t.Fatalf("the intern lists the whole bucket with status %d", got)
	}
	if got := status(user("cfo@halden-outfitters.example"), boardKey); got != 200 {
		t.Fatalf("cfo status %d", got)
	}
	for i := 0; i < 2; i++ { // applying twice is safe
		if err := e.ApplyDay2(ctx); err != nil {
			t.Fatalf("apply day 2: %v", err)
		}
	}
	if got := status(intern, boardKey); got != 200 {
		t.Fatalf("all-staff cannot read board/ after the permission change: %d", got)
	}
	var ops []dayOp
	if err := readJSON(filepath.Join(out, "day2", "tenant-a", "ops.json"), &ops); err != nil {
		t.Fatal(err)
	}
	root := e.minio()
	for _, op := range ops {
		switch op.Op {
		case "rename":
			if ok, _ := root.s3.exists(ctx, mf.Bucket, op.From); ok {
				t.Fatalf("renamed source %s still exists", op.From)
			}
			if ok, _ := root.s3.exists(ctx, mf.Bucket, op.To); !ok {
				t.Fatalf("renamed target %s is missing", op.To)
			}
		case "delete":
			if ok, _ := root.s3.exists(ctx, mf.Bucket, op.Key); ok {
				t.Fatalf("deleted %s still exists", op.Key)
			}
		}
	}
	// up after day 2 must not bring the deleted object back
	e2, err := Open(e.opt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e2.Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		if op.Op == "delete" {
			if ok, _ := root.s3.exists(ctx, mf.Bucket, op.Key); ok {
				t.Fatalf("up restored the deleted object %s", op.Key)
			}
		}
	}
}
