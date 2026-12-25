package bigquery

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

var changeSettings = map[string]string{"change_user": changeEmail}

func (f *fake) changer() connector.Changer {
	f.t.Helper()
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.config(changeSettings))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = c.Close() })
	return c
}

func (f *fake) writes() (out []string) {
	for _, r := range f.seen() {
		if strings.HasPrefix(r, "PATCH") || strings.Contains(r, ":setIamPolicy") {
			out = append(out, r)
		}
	}
	return out
}

func refs(t *testing.T, f *fake) map[string]string {
	t.Helper()
	got, err := readFacts(t, f.session(changeSettings))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, g := range got.grants {
		out[g.Attributes["level"]+" "+strings.TrimPrefix(g.Principal, "bigquery://member/")] = g.ChangeRef
	}
	return out
}

func TestRemoveOneMemberOrEntryAndPutItBack(t *testing.T) {
	f := newFake(t)
	estate(f)
	ctx := context.Background()
	all := refs(t, f)
	c := f.changer()
	if who, err := c.Identity(ctx); err != nil || who != changeEmail {
		t.Fatalf("%q %v", who, err)
	}
	for _, key := range []string{"project user:dee@example.com", "table user:tam@example.com", "dataset user:ana@example.com"} {
		ref := all[key]
		if ref == "" {
			t.Fatalf("no reference for %s: %v", key, all)
		}
		before, err := c.Inspect(ctx, ref)
		if err != nil || before.Applied || before.Version == "" {
			t.Fatalf("%s: %+v %v", key, before, err)
		}
		n := len(f.writes())
		if err := c.Apply(ctx, ref, before); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		after, err := c.Inspect(ctx, ref)
		if err != nil || !after.Applied || len(f.writes()) != n+1 {
			t.Fatalf("%s: %+v %v", key, after, err)
		}
		if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("%s removed twice: %v", key, err)
		}
		if err := c.Revert(ctx, ref, before); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if back, err := c.Inspect(ctx, ref); err != nil || back.Applied {
			t.Fatalf("%s is not back: %+v %v", key, back, err)
		}
		if err := c.Revert(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("%s given back twice: %v", key, err)
		}
	}
	// Everybody else and everything else of the policy stayed.
	p := f.policies["projects/proj-one-12345"]
	if p["auditConfigs"] == nil {
		t.Error("the audit configuration of the policy was dropped")
	}
	members := 0
	for _, b := range p["bindings"].([]any) {
		members += len(b.(map[string]any)["members"].([]any))
	}
	if members != 5 {
		t.Errorf("%d members in the project policy", members)
	}
	if n := len(f.datasets["sales"]["access"].([]any)); n != 5 {
		t.Errorf("%d dataset entries", n)
	}
}

func TestAColleagueWinsAndALostAnswerIsUncertain(t *testing.T) {
	f := newFake(t)
	estate(f)
	ctx := context.Background()
	all := refs(t, f)
	c := f.changer()
	for _, key := range []string{"table user:tam@example.com", "dataset user:ana@example.com"} {
		ref := all[key]
		before, err := c.Inspect(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		// The policy changes between the read and the write of the client.
		cc := c.(*changer)
		r, _ := parseRef(ref)
		old, err := cc.read(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.policies["sales.orders"]["etag"], f.datasets["sales"]["etag"] = f.etag(), f.etag()
		f.mu.Unlock()
		if err := cc.write(ctx, r, old, false); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("%s: %v", key, err)
		}
		f.lost = 1
		err = c.Apply(ctx, ref, before)
		if !errors.Is(err, connector.ErrUncertain) && !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("%s, lost answer: %v", key, err)
		}
		if after, err := c.Inspect(ctx, ref); err != nil || !after.Applied {
			t.Fatalf("%+v %v", after, err)
		}
	}
}

func TestChangesRefuseForgedReferencesAndTheScanningAccount(t *testing.T) {
	f := newFake(t)
	estate(f)
	ctx := context.Background()
	c := f.changer()
	for _, bad := range []string{"", "{}", changeRef{Op: opBinding, Level: levelTable, Dataset: "s", Table: "../x", Role: "r", Member: "m"}.String(),
		changeRef{Op: opBinding, Level: "folder", Role: "r", Member: "m"}.String(), changeRef{Op: opEntry, Level: levelDataset, Dataset: "sales", Entry: "{ }"}.String()} {
		if _, err := c.Inspect(ctx, bad); !errors.Is(err, connector.ErrImpossible) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	cfg := f.config(changeSettings)
	cfg.Secrets = func(context.Context, string) (string, error) { return keyFile(scanEmail), nil }
	same, err := New().(connector.ChangeOpener).OpenChanger(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := same.Identity(ctx); err == nil {
		t.Error("the key of the scanning account was accepted for changes")
	}
	cfg.Secrets = func(_ context.Context, key string) (string, error) {
		if key == "change_service_account_key" {
			return keyFile("somebody@proj-one-12345.iam.gserviceaccount.com"), nil
		}
		return keyFile(scanEmail), nil
	}
	other, err := New().(connector.ChangeOpener).OpenChanger(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Identity(ctx); err == nil {
		t.Error("a key of an account that change_user does not name was accepted")
	}
	if len(f.writes()) != 0 || slices.Contains(f.seen(), "x") {
		t.Errorf("writes %q", f.writes())
	}
}
