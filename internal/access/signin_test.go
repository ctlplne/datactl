package access

import (
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/ids"
)

// TestWhoCannotSignIn keeps rights and the way to use them apart. A disabled
// account still has its rights on the day somebody enables it again.
func TestWhoCannotSignIn(t *testing.T) {
	yes, no := true, false
	for _, x := range []struct {
		name  string
		on    *bool
		attrs map[string]string
		want  State
		says  string
	}{
		{"active", &yes, nil, Allowed, ""},
		{"the provider does not say", nil, nil, Allowed, ""},
		{"disabled", &no, nil, Blocked, "cannot sign in"},
		{"only the password has expired", &yes, map[string]string{"password_expired": "true"}, Possible, "another way to sign in"},
		{"disabled with an expired password", &no, map[string]string{"password_expired": "true"}, Blocked, "cannot sign in"},
	} {
		if x.attrs == nil {
			x.attrs = map[string]string{}
		}
		who := &Principal{ID: ids.New(), Kind: "user", Name: "ann", Enabled: x.on, Attributes: x.attrs}
		group := &Principal{ID: ids.New(), Kind: "group", Name: "staff", Attributes: map[string]string{}}
		o := &Object{ID: ids.New(), Kind: "file", Name: "f", Path: "f", Attributes: map[string]string{}}
		g := NewGraph(ids.New(), "generic", time.Now(), []*Principal{who, group}, []*Edge{{ID: ids.New(), Member: who.ID, Group: group.ID, Inherits: true}})
		a := NewEvaluator(g, o, "read", []*Grant{{ID: ids.New(), Object: o.ID, Principal: group.ID, Actions: []string{"read"}, Native: "read", Attributes: map[string]string{}}}).For(who)
		if a.State != x.want || len(a.Paths) != 1 {
			t.Errorf("%s: %s with %d paths, want %s", x.name, a.State, len(a.Paths), x.want)
			continue
		}
		if text := a.Paths[0].Why + strings.Join(a.Paths[0].Open, " "); !strings.Contains(text, x.says) {
			t.Errorf("%s: explained as %q", x.name, text)
		}
	}
}
