package snowflake

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

var changeSettings = map[string]string{"change_user": "DATACTL_CHANGE", "change_role": "DATACTL_CHANGE"}

func (f *fake) changer() connector.Changer {
	f.t.Helper()
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.config(changeSettings))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = c.Close() })
	return c
}

func refsOf(t *testing.T, f *fake) (membership, grants map[string]string) {
	t.Helper()
	got := readFacts(t, f.session(changeSettings))
	short := func(id string) string { return strings.TrimPrefix(id, "snowflake://myorg-acct/") }
	membership, grants = map[string]string{}, map[string]string{}
	for _, m := range got.members {
		membership[short(m.Member)+" in "+short(m.Group)] = m.ChangeRef
	}
	for _, g := range got.grants {
		grants[g.Native+" "+short(g.Resource)+" "+short(g.Principal)] = g.ChangeRef
	}
	return membership, grants
}

func (f *fake) writes() []string {
	var out []string
	for _, s := range f.statements() {
		if strings.HasPrefix(s, "GRANT ") || strings.HasPrefix(s, "REVOKE ") {
			out = append(out, s)
		}
	}
	return out
}

func TestRevokeAndGiveBackEveryKind(t *testing.T) {
	f := newFake(t)
	estate(f)
	ctx := context.Background()
	memberships, grants := refsOf(t, f)
	c := f.changer()
	if who, err := c.Identity(ctx); err != nil || who != "user DATACTL_CHANGE with role DATACTL_CHANGE" {
		t.Fatalf("%q %v", who, err)
	}
	for ref, want := range map[string]string{
		grants["SELECT table/100 role/READER"]:                  `REVOKE SELECT ON TABLE "SALES"."PUBLIC"."CUSTOMERS" FROM ROLE "READER"`,
		grants["SELECT table/101 role/READER"]:                  `REVOKE SELECT ON TABLE "SALES"."PUBLIC"."a"";drop table x;--/%" FROM ROLE "READER"`,
		grants["USAGE schema/21 database_role/SALES/HR_READ"]:   `REVOKE USAGE ON SCHEMA "SALES"."hr data" FROM DATABASE ROLE "SALES"."HR_READ"`,
		memberships["user/ANA in role/ANALYST"]:                 `REVOKE ROLE "ANALYST" FROM USER "ANA"`,
		memberships["role/ANALYST in role/READER"]:              `REVOKE ROLE "READER" FROM ROLE "ANALYST"`,
		memberships["role/LOAD in database_role/SALES/HR_READ"]: `REVOKE DATABASE ROLE "SALES"."HR_READ" FROM ROLE "LOAD"`,
	} {
		if ref == "" {
			t.Fatalf("no reference for %s among %v %v", want, memberships, grants)
		}
		before, err := c.Inspect(ctx, ref)
		if err != nil || before.Applied || before.Statement != want || before.Version == "" || before.Undo == "" {
			t.Fatalf("%s: %+v %v", want, before, err)
		}
		n := len(f.writes())
		if err := c.Apply(ctx, ref, before); err != nil {
			t.Fatalf("%s: %v", want, err)
		}
		after, err := c.Inspect(ctx, ref)
		if err != nil || !after.Applied || !slices.Equal(f.writes()[n:], []string{want}) {
			t.Fatalf("%s: %+v %v %q", want, after, err, f.writes()[n:])
		}
		if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("a second removal: %v", err)
		}
		if err := c.Revert(ctx, ref, before); err != nil {
			t.Fatalf("%s: %v", want, err)
		}
		if back, err := c.Inspect(ctx, ref); err != nil || back.Applied || back.Detail["grant_option"] != before.Detail["grant_option"] {
			t.Fatalf("%s: not back: %+v %v", want, back, err)
		}
		if err := c.Revert(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("given back twice: %v", err)
		}
	}
}

func TestChangesLeaveAloneWhatOthersTouchedAndSaySoWhenTheAnswerIsLost(t *testing.T) {
	f := newFake(t)
	estate(f)
	ctx := context.Background()
	_, grants := refsOf(t, f)
	ref := grants["SELECT table/100 role/READER"]
	f.futures[`SCHEMA "SALES"."PUBLIC"`] = []rec{{"privilege": "SELECT", "grant_on": "TABLE", "grantee_name": "READER"}}
	c := f.changer()
	before, err := c.Inspect(ctx, ref)
	if err != nil || !strings.Contains(before.Text, "future grant") {
		t.Fatalf("%+v %v", before, err)
	}
	// Somebody adds the grant option after the review.
	for _, r := range f.views["GRANTS_TO_ROLES"] {
		if r["NAME"] == "CUSTOMERS" && r["GRANTEE_NAME"] == "READER" {
			r["GRANT_OPTION"] = "true"
		}
	}
	if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrConflict) || len(f.writes()) != 0 {
		t.Fatalf("%v %q", err, f.writes())
	}
	before, _ = c.Inspect(ctx, ref)
	if !strings.HasSuffix(before.Undo, "WITH GRANT OPTION") {
		t.Errorf("the way back loses the grant option: %s", before.Undo)
	}
	f.lost = 1
	f.mu.Lock()
	f.problems = nil
	f.mu.Unlock()
	err = c.Apply(ctx, ref, before)
	// The client sends the same requestId again with retry=true, so a lost
	// answer either ends well or is reported as uncertain.
	if err != nil && !errors.Is(err, connector.ErrUncertain) {
		t.Fatalf("%v", err)
	}
	if after, err := c.Inspect(ctx, ref); err != nil || !after.Applied {
		t.Fatalf("%+v %v", after, err)
	}
}

func TestChangesRefuseWhatTheyShould(t *testing.T) {
	f := newFake(t)
	estate(f)
	ctx := context.Background()
	c := f.changer()
	for _, bad := range []changeRef{
		{Op: opGrant, To: toRole, Grantee: "R", Privilege: "SELECT; DROP TABLE x", On: "TABLE", Names: []string{"a", "b", "c"}},
		{Op: opGrant, To: toRole, Grantee: "R", Privilege: "OWNERSHIP", On: "TABLE", Names: []string{"a", "b", "c"}},
		{Op: opGrant, To: toRole, Grantee: "R", Privilege: "SELECT", On: "WAREHOUSE x", Names: []string{"a"}},
		{Op: opGrant, To: toRole, Grantee: "R", Privilege: "SELECT", On: "TABLE", Names: []string{"a"}},
		{Op: opGrant, To: toUser, Grantee: "R", Privilege: "SELECT", On: "TABLE", Names: []string{"a", "b", "c"}},
		{Op: opMembership, To: toRole, Grantee: "R"},
		{Op: "drop", To: toRole, Grantee: "R"},
	} {
		if _, err := c.Inspect(ctx, bad.String()); !errors.Is(err, connector.ErrImpossible) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	// What Snowflake granted itself stays.
	f.add("GRANTS_TO_USERS", rec{"ROLE": "PUBLIC_X", "GRANTEE_NAME": "ANA"})
	ref := changeRef{Op: opMembership, To: toUser, Grantee: "ANA", Role: "PUBLIC_X"}.String()
	if _, err := c.Inspect(ctx, ref); !errors.Is(err, connector.ErrImpossible) {
		t.Errorf("a system grant: %v", err)
	}
	// A list that may be cut proves nothing.
	for range 10000 {
		f.add("GRANTS_TO_USERS", rec{"ROLE": "BUSY", "GRANTEE_NAME": "X", "GRANTED_BY": "A"})
	}
	ref = changeRef{Op: opMembership, To: toUser, Grantee: "Y", Role: "BUSY"}.String()
	if _, err := c.Inspect(ctx, ref); !errors.Is(err, connector.ErrIncomplete) {
		t.Errorf("a full SHOW answer: %v", err)
	}
	if len(f.writes()) != 0 {
		t.Errorf("writes %q", f.writes())
	}
}
