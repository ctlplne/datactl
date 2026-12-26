package databricks

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func openChanger(t *testing.T, f *fake) connector.Changer {
	t.Helper()
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func refFor(t *testing.T, got facts, resource, principal, native string) string {
	t.Helper()
	for _, g := range got.grants {
		if g.Resource == base+resource && g.Principal == base+principal && g.Native == native && g.ChangeRef != "" {
			return g.ChangeRef
		}
	}
	t.Fatalf("no grant of %s on %s to %s", native, resource, principal)
	return ""
}

func TestOnePrivilegeIsRevokedSeenGoneAndGivenBack(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.grant("catalog/main", "analysts", "SELECT")
	ref := refFor(t, readFacts(t, f.session(nil)), "/table/main/sales/customers", "/principal/analysts", "SELECT")
	c := openChanger(t, f)
	ctx := context.Background()
	if who, err := c.Identity(ctx); err != nil || who != "service principal "+changeApp {
		t.Fatal(who, err)
	}
	was, err := c.Inspect(ctx, ref)
	if err != nil || was.Applied || was.Statement != "REVOKE SELECT ON TABLE `main`.`sales`.`customers` FROM `analysts`" || was.Undo == "" {
		t.Fatalf("%+v %v", was, err)
	}
	if !strings.Contains(was.Detail["inherited"], "SELECT on catalog main") {
		t.Errorf("the right that stays is not said: %v", was.Detail)
	}
	// Somebody else changed the grants of this principal here.
	f.grant("table/main.sales.customers", "analysts", "MODIFY")
	if err := c.Apply(ctx, ref, was); !errors.Is(err, connector.ErrConflict) {
		t.Fatal("drift:", err)
	}
	was, err = c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	if got := f.grants["table/main.sales.customers"]["analysts"]; !slices.Equal(got, []string{"MODIFY"}) {
		t.Fatalf("after: %v", got)
	}
	if got := f.grants["table/main.sales.customers"][ben]; !slices.Equal(got, []string{"SELECT"}) {
		t.Fatalf("somebody else lost: %v", got)
	}
	now, err := c.Inspect(ctx, ref)
	if err != nil || !now.Applied {
		t.Fatal(now, err)
	}
	if err := c.Apply(ctx, ref, was); !errors.Is(err, connector.ErrConflict) {
		t.Error("applied twice:", err)
	}
	if err := c.Revert(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	if got := f.grants["table/main.sales.customers"]["analysts"]; !slices.Contains(got, "SELECT") {
		t.Fatalf("not given back: %v", got)
	}
	if err := c.Revert(ctx, ref, was); !errors.Is(err, connector.ErrConflict) {
		t.Error("reverted twice:", err)
	}
}

func TestOneRecipientIsRemovedFromOneShare(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.sharedWith["outward"] = []string{"partner", "other"}
	ref := refFor(t, readFacts(t, f.session(nil)), "/table/main/sales/orders", "/recipient/partner", "SHARE SELECT")
	c := openChanger(t, f)
	ctx := context.Background()
	was, err := c.Inspect(ctx, ref)
	if err != nil || was.Applied || !strings.Contains(was.Statement, "FROM RECIPIENT `partner`") {
		t.Fatalf("%+v %v", was, err)
	}
	if err := c.Apply(ctx, ref, was); err != nil || !slices.Equal(f.sharedWith["outward"], []string{"other"}) {
		t.Fatal(err, f.sharedWith)
	}
	if err := c.Revert(ctx, ref, was); err != nil || !slices.Contains(f.sharedWith["outward"], "partner") {
		t.Fatal(err, f.sharedWith)
	}
}

func TestAChangeThatIsRefusedOrNotOfThisConnectorSaysSo(t *testing.T) {
	f := newFake(t)
	estate(f)
	c := openChanger(t, f)
	ctx := context.Background()
	for _, ref := range []string{"", "{}", `{"op":"privilege","type":"cluster","name":"x","principal":"p","privilege":"SELECT"}`,
		`{"op":"privilege","type":"table","name":"a/b","principal":"p","privilege":"SELECT"}`,
		`{"op":"privilege","type":"table","name":"..","principal":"p","privilege":"SELECT"}`,
		`{"op":"privilege","type":"table","name":"a.b.c","principal":"p","privilege":"SELECT; DROP"}`,
		`{"op":"recipient","type":"table","name":"a","principal":"p","privilege":"SELECT"}`} {
		if _, err := c.Inspect(ctx, ref); !errors.Is(err, connector.ErrImpossible) {
			t.Errorf("%s: %v", ref, err)
		}
	}
	ref := changeRef{Op: opPrivilege, Type: "table", Name: "main.sales.customers", Principal: ben, Privilege: "SELECT"}.String()
	was, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	f.denied = []string{"PATCH "}
	if err := c.Apply(ctx, ref, was); !errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrUncertain) {
		t.Error("refused:", err)
	}
	f.denied = nil
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.config(map[string]string{"change_client_id": ""})); err == nil {
		t.Error("changes without an identity of their own")
	}
}

func TestActivityNamesWhoReadWhichTableAndFile(t *testing.T) {
	f := newFake(t)
	estate(f)
	addHistory(f)
	var got []connector.Activity
	through, err := f.session(nil).ReadActivity(context.Background(), since(), func(a connector.Activity) error { got = append(got, a); return nil })
	for errors.Is(err, connector.ErrIncomplete) {
		through, err = f.session(nil).ReadActivity(context.Background(), through, func(a connector.Activity) error { got = append(got, a); return nil })
	}
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	if got[0].Principal != base+"/principal/"+ana || got[0].Resource != base+"/table/main/sales/customers" || got[0].Attributes["event_id"] != "r1" || got[1].Resource != base+"/file/main/sales/landing/2026/q4.txt" {
		t.Errorf("%+v", got)
	}
}
