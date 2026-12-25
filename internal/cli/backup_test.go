package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evalpg"
	"github.com/ctlplne/datactl/internal/server"
	"github.com/ctlplne/datactl/internal/testminio"
)

func postgresBin(t *testing.T) string {
	t.Helper()
	initdb, err := exec.LookPath("initdb")
	if err != nil {
		t.Fatalf("initdb on PATH is required for this test: %v", err)
	}
	return filepath.Dir(initdb)
}

// runCommand calls the command line and returns its exit code and output.
func runCommand(t *testing.T, args ...string) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	out, errOut := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	code := Main(args)
	os.Stdout, os.Stderr = out, errOut
	_ = w.Close()
	return code, <-done
}

// TestBackupJourney is what an administrator does: a recovery key in shares, a
// backup while datactl runs, a check, a drill, and a restore on another host.
func TestBackupJourney(t *testing.T) {
	bin := postgresBin(t)
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	home, keys, store := t.TempDir(), t.TempDir(), t.TempDir()
	in, err := evalpg.Start(ctx, evalpg.Options{Dir: filepath.Join(home, "postgres"), Bin: bin, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Stop()
	rootFile := filepath.Join(home, "root.key")
	root, _, err := server.RootKey(rootFile, true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := server.Defaults()
	cfg.DataDir, cfg.Database.URL, cfg.Gateway.Listen = home, in.AppDSN, ""
	app, err := server.New(ctx, cfg, root, quiet)
	if err != nil {
		t.Fatal(err)
	}
	code, err := app.Authn().OpenClaim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Authn().Claim(ctx, authn.ClaimInput{Code: code, Company: "Halden Outfitters", Name: "Mira Voss", Email: "mira@halden.example", Password: "copper kettle 9 swims"}); err != nil {
		t.Fatal(err)
	}
	app.Close()

	must := func(want string, args ...string) string {
		t.Helper()
		code, out := runCommand(t, args...)
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("datactl %s: exit %d\n%s", strings.Join(args, " "), code, out)
		}
		return out
	}
	refuse := func(why string, args ...string) {
		t.Helper()
		if code, out := runCommand(t, args...); code == 0 || !strings.Contains(out, why) {
			t.Errorf("datactl %s: exit %d, want a refusal that says %q\n%s", strings.Join(args, " "), code, why, out)
		}
	}
	keys = filepath.Join(keys, "made", "by-the-command")
	must("Any 2 of them open the backups", "backup", "new-key", "--out", keys, "--shares", "3", "--need", "2", "--root-key-file", rootFile)
	refuse("file exists", "backup", "new-key", "--out", keys)
	pub, signer := filepath.Join(keys, "recovery.pub"), filepath.Join(keys, "signer.pub")
	share := func(n string) string { return filepath.Join(keys, "recovery-share-"+n+"-of-3") }
	refuse("this is the secret recovery key", "backup", "create", "--data", home, "--to", store, "--recovery-key", func() string {
		// A mistake that would put the secret on the host that writes backups.
		other := t.TempDir()
		must("Move it off this host now", "backup", "new-key", "--out", other)
		return filepath.Join(other, "recovery.key")
	}())
	must("backup written", "backup", "create", "--data", home, "--to", store, "--recovery-key", pub)
	found, err := filepath.Glob(filepath.Join(store, "*.dbk"))
	if err != nil || len(found) != 1 {
		t.Fatalf("%v %v", found, err)
	}
	file := found[0]
	must(filepath.Base(file), "backup", "list", "--to", store)
	must("the key that you named", "backup", "check", file, "--share", share("1"), "--share", share("3"), "--signer", signer)
	refuse("2 different shares are needed; 1 were given", "backup", "check", file, "--share", share("2"))
	refuse("give the recovery key", "backup", "check", file)
	refuse("start datactl there first", "backup", "check", file, "--share", share("1"), "--share", share("3"), "--signer", signer, "--data", t.TempDir())

	out := must("The drill succeeded", "backup", "drill", file, "--share", share("2"), "--share", share("3"), "--signer", signer, "--postgres-bin", bin, "--data", home)
	for _, want := range []string{"1 platform administrators can sign in to 1 tenants", "nothing leaves it until it is released"} {
		if !strings.Contains(out, want) {
			t.Errorf("the drill does not say %q:\n%s", want, out)
		}
	}

	place := filepath.Join(t.TempDir(), "new-host")
	refuse("Give --signer", "restore", file, "--share", share("1"), "--share", share("2"), "--data", place, "--postgres-bin", bin)
	if _, err := os.Stat(filepath.Join(place, "postgres")); !os.IsNotExist(err) {
		t.Error("a refused restore left a database behind")
	}
	must("The installation is held until you release it", "restore", file, "--share", share("1"), "--share", share("2"), "--signer", signer, "--data", place, "--postgres-bin", bin)
	refuse("already holds an installation", "restore", file, "--share", share("1"), "--share", share("2"), "--signer", signer, "--data", place, "--postgres-bin", bin)
	a, _ := os.ReadFile(rootFile)
	b, err := os.ReadFile(filepath.Join(place, "root.key"))
	if err != nil || strings.TrimSpace(string(a)) != strings.TrimSpace(string(b)) {
		t.Errorf("the root key on the new host: %v", err)
	}
	if st, err := os.Stat(filepath.Join(place, "root.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the root key can be read by others: %v %v", st, err)
	}
	// It starts there like any other installation.
	second, err := evalpg.Start(ctx, evalpg.Options{Dir: filepath.Join(place, "postgres"), Bin: bin, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Stop()
	d, err := db.Open(ctx, second.AppDSN, db.Options{MaxConns: 2})
	if err != nil {
		t.Fatalf("the server cannot sign in on the new host: %v", err)
	}
	defer d.Close()
	runs := func(d *db.DB) (kinds string) {
		t.Helper()
		if err := d.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
			return tx.QueryRow(ctx, "SELECT string_agg(kind || ' ' || state, ',' ORDER BY started_at) FROM datactl.backup_list(10)").Scan(&kinds)
		}); err != nil {
			t.Fatal(err)
		}
		return kinds
	}
	if k := runs(d); k != "backup done" {
		t.Errorf("runs known to the restored copy: %q", k)
	}
	live, err := db.Open(ctx, in.AppDSN, db.Options{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if k := runs(live); k != "backup done,drill done" {
		t.Errorf("runs known to the live installation: %q", k)
	}
}

// TestAFailedRestoreCanBeRepeated: a database that does not start must not
// leave a directory behind that the next attempt takes for an installation.
func TestAFailedRestoreCanBeRepeated(t *testing.T) {
	bin, dir := t.TempDir(), t.TempDir()
	for name, script := range map[string]string{
		"initdb":   "mkdir -p \"$2\" && echo 16 > \"$2/PG_VERSION\"\n",
		"postgres": "echo '2026-12-25 14:37:09 UTC [1] FATAL:  could not create shared memory segment: No space left on device' >&2\nexit 1\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil { //nolint:gosec // a program that this test runs
			t.Fatal(err)
		}
	}
	for attempt := range 2 {
		_, _, err := restoreInto(context.Background(), restoreFlags{}, "unused.dbk", dir, bin, "", func(string) {})
		if err == nil || !strings.Contains(err.Error(), "could not create shared memory segment") {
			t.Fatalf("attempt %d: %v", attempt+1, err)
		}
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Fatalf("left behind: %v %v", left, err)
	}
}

// TestAFailedBackupIsTriedAgainSoon: a disk that comes back after a minute must
// not cost the backup of a whole day.
func TestAFailedBackupIsTriedAgainSoon(t *testing.T) {
	old := soon
	soon = 5 * time.Millisecond
	t.Cleanup(func() { soon = old })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out bytes.Buffer
	var at []time.Time
	err := repeat(ctx, 24*time.Hour, slog.New(slog.NewTextHandler(&out, nil)), func() error {
		if at = append(at, time.Now()); len(at) == 4 {
			go func() { time.Sleep(50 * time.Millisecond); cancel() }()
			return nil
		}
		return errors.New("the disk is not there")
	})
	if err != nil || len(at) != 4 {
		t.Fatalf("%d tries, %v", len(at), err)
	}
	if first, third := at[1].Sub(at[0]), at[3].Sub(at[2]); third < 15*time.Millisecond || first > 10*time.Second {
		t.Errorf("the waits were %s and %s", first, third)
	}
	if !strings.Contains(out.String(), "failed_in_a_row=3") || !strings.Contains(out.String(), "next_try_in=") {
		t.Errorf("the log does not tell what happens next:\n%s", out.String())
	}
}

// TestBackupsGoToABucketAndComeBack drives every command that takes a place
// against a real object store.
func TestBackupsGoToABucketAndComeBack(t *testing.T) {
	s3 := testminio.Start(t)
	bucket := "backups-" + testminio.Hex(t, 4)
	if _, err := s3.Client(s3.Access, s3.Secret, "").CreateBucket(context.Background(), &awss3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	creds := filepath.Join(dir, "credentials")
	if err := os.WriteFile(creds, []byte("[default]\naws_access_key_id = "+s3.Access+"\naws_secret_access_key = "+s3.Secret+"\n\n[other]\naws_access_key_id = nobody\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	home, bin := filepath.Join(dir, "home"), postgresBin(t)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	in, err := evalpg.Start(context.Background(), evalpg.Options{Dir: filepath.Join(home, "postgres"), Bin: bin, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Stop)
	if _, _, err := server.RootKey(filepath.Join(home, "root.key"), true); err != nil {
		t.Fatal(err)
	}
	must := func(want string, args ...string) string {
		t.Helper()
		code, out := runCommand(t, args...)
		if code != 0 || !strings.Contains(out, want) || strings.Contains(out, s3.Secret) {
			t.Fatalf("datactl %s: exit %d, shows a secret %v\n%s", strings.Join(args, " "), code, strings.Contains(out, s3.Secret), out)
		}
		return out
	}
	place := "s3://" + bucket + "/site-a"
	reach := []string{"--s3-endpoint", s3.Endpoint, "--s3-credentials", creds}
	keys := filepath.Join(dir, "keys")
	must("Wrote recovery.pub", "backup", "new-key", "--out", keys, "--root-key-file", filepath.Join(home, "root.key"))
	must("There is no backup in "+place, append([]string{"backup", "list", "--to", place}, reach...)...)
	must("backup written", append([]string{"backup", "create", "--data", home, "--to", place, "--recovery-key", filepath.Join(keys, "recovery.pub")}, reach...)...)
	name := ""
	for _, f := range strings.Fields(must("opens with", append([]string{"backup", "list", "--to", place}, reach...)...)) {
		if strings.HasSuffix(f, ".dbk") {
			name = f
		}
	}
	secret := append([]string{"--key", filepath.Join(keys, "recovery.key"), "--signer", filepath.Join(keys, "signer.pub")}, reach...)
	must("The backup is complete and unchanged", append([]string{"backup", "check", place + "/" + name}, secret...)...)
	other := filepath.Join(dir, "other")
	must("Restored ", append([]string{"restore", place + "/" + name, "--data", other, "--postgres-bin", bin}, secret...)...)
	if _, err := os.Stat(filepath.Join(other, "root.key")); err != nil {
		t.Errorf("the restored installation has no root key: %v", err)
	}
	for _, bad := range [][]string{{"backup", "check", place, "--key", "x"}, {"backup", "list", "--to", place, "--s3-endpoint", s3.Endpoint, "--s3-credentials", filepath.Join(dir, "nothing")}} {
		if code, out := runCommand(t, bad...); code == 0 || strings.Contains(out, s3.Secret) {
			t.Errorf("datactl %s: exit %d\n%s", strings.Join(bad, " "), code, out)
		}
	}
}
