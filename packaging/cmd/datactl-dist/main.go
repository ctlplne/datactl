// Command datactl-dist builds the datactl release into a directory: archives,
// deb and rpm packages, container image archives, a Compose bundle, a Helm
// chart, the installer, a software bill of materials, checksums, a signed
// manifest and an offline bundle.
//
// It publishes nothing. The signing key is a throwaway rehearsal key unless
// --key names another file; releases are not made with this tool yet.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/packaging"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "datactl-dist:", err)
		os.Exit(1)
	}
}

func git(root string, args ...string) string {
	out, err := exec.Command("git", append([]string{"-C", root}, args...)...).Output() //nolint:gosec // fixed questions about the checkout
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "build" && args[0] != "keygen" {
		return fmt.Errorf("usage: datactl-dist build [flags] | keygen --out FILE")
	}
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	root, _ := os.Getwd()
	rootF := fs.String("root", root, "repository root")
	out := fs.String("out", "", "build: release directory (default dist/<version>); keygen: key file")
	version := fs.String("version", os.Getenv("VERSION"), "release version, for example 1.2.3 or 1.2.3-rehearsal.1")
	keyFile := fs.String("key", "", "signing key file (default: a throwaway rehearsal key under build/rehearsal)")
	jobs := fs.Int("jobs", 4, "parallel compile jobs per go build")
	targets := fs.String("targets", "", "comma separated os/arch list (default: linux and darwin on amd64 and arm64)")
	extra := fs.String("offline-extra", "", "comma separated files that go only into the offline bundle (for example a docker save of postgres)")
	trustFlag := fs.String("trust-root", "", "label of the key: rehearsal (default without --key) or production (default with --key)")
	url := fs.String("default-url", "", "address the installer uses without --url; empty while nothing is published")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	root = *rootF
	if cmd == "keygen" {
		if *out == "" {
			return fmt.Errorf("keygen needs --out")
		}
		k, err := packaging.GenerateRehearsalKey(*out)
		if err != nil {
			return err
		}
		fmt.Println(k.Public().Text())
		return nil
	}
	commit := git(root, "rev-parse", "HEAD")
	if commit == "" {
		commit = "unknown"
	}
	if *version == "" {
		short := git(root, "rev-parse", "--short=9", "HEAD")
		if short == "" {
			short = "local"
		}
		*version = "0.0.0-rehearsal." + short
	}
	epochText := os.Getenv("SOURCE_DATE_EPOCH")
	if epochText == "" {
		epochText = git(root, "log", "-1", "--format=%ct")
	}
	epoch, err := strconv.ParseInt(epochText, 10, 64)
	if err != nil {
		return fmt.Errorf("SOURCE_DATE_EPOCH %q is not a number of seconds", epochText)
	}
	trust := packaging.TrustRootRehearsal
	key := *keyFile
	if key == "" {
		key = filepath.Join(root, "build", "rehearsal", "rehearsal-trust-root.key")
		if _, err := os.Stat(key); err != nil { //nolint:gosec // a fixed place below the checkout
			if _, err := packaging.GenerateRehearsalKey(key); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "created a throwaway rehearsal signing key at", key)
		}
	} else {
		trust = "production"
	}
	if *trustFlag != "" {
		trust = *trustFlag
	}
	sk, err := packaging.LoadKey(key)
	if err != nil {
		return err
	}
	if *out == "" {
		*out = filepath.Join(root, "dist", *version)
	}
	ts := packaging.Targets
	if *targets != "" {
		ts = nil
		for _, s := range strings.Split(*targets, ",") {
			goos, arch, ok := strings.Cut(strings.TrimSpace(s), "/")
			if !ok {
				return fmt.Errorf("target %q is not os/arch", s)
			}
			ts = append(ts, packaging.Target{OS: goos, Arch: arch})
		}
	}
	rel := packaging.Release{Version: *version, Commit: commit, Epoch: time.Unix(epoch, 0).UTC()}
	opts := packaging.Options{Root: root, Out: *out, Work: filepath.Join(root, "build", "work", *version), Cache: filepath.Join(root, "build", "cache"),
		Release: rel, Key: sk, TrustRoot: trust, Targets: ts, Compile: packaging.GoCompiler(root, rel, *jobs), DefaultURL: *url,
		Log: func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }}
	if *extra != "" {
		opts.ExtraOffline = strings.Split(*extra, ",")
	}
	res, err := packaging.Build(ctx, opts)
	if err != nil {
		return err
	}
	fmt.Printf("release %s (trust root: %s, key %s)\n", rel.Version, trust, sk.Public().ID())
	for _, a := range append(res.Artifacts, res.Offline...) {
		fmt.Printf("%12d  %s\n", a.Size, a.Name)
	}
	return nil
}
