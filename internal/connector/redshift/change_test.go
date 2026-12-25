package redshift

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

var changeSettings = map[string]string{"change_user": "datactl_change"}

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
	for _, s := range f.statements() {
		if !strings.HasPrefix(s, "SELECT ") {
			out = append(out, s)
		}
	}
	return out
}

func refs(t *testing.T, f *fake) []string {
	t.Helper()
	got := readFacts(t, f.session(nil))
	var out []string
	for _, m := range got.members {
		out = append(out, m.ChangeRef)
	}
	for _, g := range got.grants {
		out = append(out, g.ChangeRef)
	}
	return slices.DeleteFunc(out, func(s string) bool { return s == "" })
}

func TestRevokeAndGiveBackEveryKind(t *testing.T) {
	f := newFake(t)
	estate(f)
	ctx := context.Background()
	want := map[string]bool{
		`REVOKE ROLE "analyst" FROM "ana"`:                                    false,
		`REVOKE ROLE "reader" FROM ROLE "analyst"`:                            false,
		`REVOKE SELECT ON TABLE "public"."orders" FROM ROLE "reader"`:         false,
		`REVOKE SELECT ON TABLE "public"."a"";drop table x;--/%" FROM PUBLIC`: false,
		`REVOKE SELECT ON TABLE "hr"."people" FROM GROUP "finance"`:           false,
		`REVOKE USAGE ON SCHEMA "hr" FROM GROUP "finance"`:                    false,
		`REVOKE SELECT ("id") ON "public"."orders" FROM "cara"`:               false,
	}
	all := refs(t, f)
	c := f.changer()
	if who, err := c.Identity(ctx); err != nil || who != "datactl_change" {
		t.Fatalf("%q %v", who, err)
	}
	for _, ref := range all {
		before, err := c.Inspect(ctx, ref)
		if err != nil || before.Applied {
			t.Fatalf("%s: %+v %v", ref, before, err)
		}
		if _, ok := want[before.Statement]; !ok {
			continue
		}
		want[before.Statement] = true
		n := len(f.writes())
		if err := c.Apply(ctx, ref, before); err != nil {
			t.Fatalf("%s: %v", before.Statement, err)
		}
		if after, err := c.Inspect(ctx, ref); err != nil || !after.Applied || !slices.Equal(f.writes()[n:], []string{before.Statement}) {
			t.Fatalf("%s: %+v %v %q", before.Statement, after, err, f.writes()[n:])
		}
		if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("twice: %v", err)
		}
		if err := c.Revert(ctx, ref, before); err != nil {
			t.Fatalf("%s: %v", before.Statement, err)
		}
		if back, err := c.Inspect(ctx, ref); err != nil || back.Applied {
			t.Fatalf("%s is not back: %+v %v", before.Statement, back, err)
		}
		if err := c.Revert(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("given back twice: %v", err)
		}
	}
	for s, done := range want {
		if !done {
			t.Errorf("no reference gave %s", s)
		}
	}
}

func TestAUserThatCannotRevokeOrCannotSeeSaysSo(t *testing.T) {
	f := newFake(t)
	estate(f)
	ctx := context.Background()
	ref := changeRef{Op: opPrivilege, GranteeType: "role", Grantee: "reader", On: onTable, Schema: "public", Object: "orders", Privilege: "SELECT"}.String()
	// Without the right to revoke, the statement succeeds and nothing changes.
	f.users["datactl_change"] = &user{syslog: true, systemTables: true}
	c := f.changer()
	before, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrImpossible) {
		t.Errorf("%v", err)
	}
	// Without the right to see, absence proves nothing.
	f.users["datactl_change"] = &user{}
	if _, err := f.changer().Inspect(ctx, ref); err == nil || !strings.Contains(err.Error(), "SYSLOG") {
		t.Errorf("%v", err)
	}
	for _, bad := range []changeRef{
		{Op: opPrivilege, GranteeType: "role", Grantee: "r", On: onTable, Schema: "s", Object: "t", Privilege: "SELECT; DROP"},
		{Op: opPrivilege, GranteeType: "root", Grantee: "r", On: onTable, Schema: "s", Object: "t", Privilege: "SELECT"},
		{Op: opPrivilege, GranteeType: "role", Grantee: "r", On: onSchema, Schema: "s", Object: "t", Privilege: "USAGE"},
		{Op: opRole, GranteeType: "group", Grantee: "g", Role: "r"},
	} {
		if _, err := c.Inspect(ctx, bad.String()); !errors.Is(err, connector.ErrImpossible) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}
