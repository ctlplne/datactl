package access

import (
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/ids"
)

// library is a drive with a folder and a file, and a channel with a message.
type library struct {
	who    map[string]*Principal
	edges  []*Edge
	drive  *Object
	file   *Object
	grants []*Grant
}

func newLibrary() *library {
	l := &library{who: map[string]*Principal{}, drive: &Object{ID: ids.New(), Kind: "drive", Name: "d", Path: "d"}}
	l.file = &Object{ID: ids.New(), Kind: "file", Name: "f", Path: "d/f", Within: []*Object{l.drive}}
	return l
}

func (l *library) principal(id, kind string, attrs map[string]string) {
	l.who[id] = &Principal{ID: ids.New(), ProviderID: id, Kind: kind, Name: id, Attributes: attrs}
}

func (l *library) member(who, group, condition string) *Edge {
	e := &Edge{ID: ids.New(), Member: l.who[who].ID, Group: l.who[group].ID, Inherits: true, Condition: condition}
	l.edges = append(l.edges, e)
	return e
}

func (l *library) grant(o *Object, who string, attrs map[string]string) {
	l.grants = append(l.grants, &Grant{ID: ids.New(), Object: o.ID, Principal: l.who[who].ID, Actions: []string{"read"}, Attributes: attrs})
}

func (l *library) state(o *Object, who string, without ...ids.UUID) State {
	var list []*Principal
	for _, p := range l.who {
		list = append(list, p)
	}
	g := NewGraph(ids.New(), "microsoft365", time.Now(), list, l.edges).Without(without...)
	return NewEvaluator(g, o, "read", l.grants).For(l.who[who]).State
}

func TestMicrosoft365AudiencesAndInheritance(t *testing.T) {
	l := newLibrary()
	l.principal("member", "user", nil)
	l.principal("guest", "user", map[string]string{"outside": "true"})
	l.principal("app", "application", nil)
	l.principal("anyone", "anonymous", nil)
	l.principal("organisation", "everyone", nil)
	l.principal("internal", "everyone", map[string]string{"excludes_outside": "true"})
	for _, g := range []string{"holders", "permission"} {
		l.principal(g, "group", nil)
	}
	l.member("internal", "holders", "")
	removable := l.member("holders", "permission", "")
	l.grant(l.file, "permission", nil)
	for who, want := range map[string]State{"member": Allowed, "guest": None, "app": None, "anyone": None, "internal": Allowed} {
		if got := l.state(l.file, who); got != want {
			t.Errorf("everyone except external users: %s is %s, want %s", who, got, want)
		}
		if got := l.state(l.file, who, removable.ID); got != None {
			t.Errorf("after the removal %s is %s", who, got)
		}
	}

	// A link for the organisation is for guests too, and needs the link.
	l.edges = nil
	l.member("organisation", "holders", "")
	l.member("holders", "permission", "needs to have the link")
	for who, want := range map[string]State{"member": Possible, "guest": Possible, "anyone": None} {
		if got := l.state(l.file, who); got != want {
			t.Errorf("organisation link: %s is %s, want %s", who, got, want)
		}
	}

	// A link for anyone does not turn every account into a reader.
	l.edges = nil
	l.member("anyone", "holders", "")
	l.member("holders", "permission", "")
	for who, want := range map[string]State{"member": None, "anyone": Allowed} {
		if got := l.state(l.file, who); got != want {
			t.Errorf("anyone link: %s is %s, want %s", who, got, want)
		}
	}

	// A grant on a drive says nothing about a file, unless it passes on.
	l.grants = nil
	l.edges = nil
	l.grant(l.drive, "member", nil)
	if l.state(l.file, "member") != None || l.state(l.drive, "member") != Allowed {
		t.Error("a grant on a drive reached into a file")
	}
	l.grant(l.drive, "guest", map[string]string{"scope": "tree"})
	if l.state(l.file, "guest") != Allowed {
		t.Error("a channel or mailbox passes its members on")
	}

	// The list of readers names the audience that a permission is for.
	l.grants, l.edges = nil, nil
	l.member("organisation", "permission", "")
	l.grant(l.file, "permission", nil)
	var list []*Principal
	for _, p := range l.who {
		list = append(list, p)
	}
	var names []string
	for _, a := range NewEvaluator(NewGraph(ids.New(), "microsoft365", time.Now(), list, l.edges), l.file, "read", l.grants).All() {
		names = append(names, a.Principal.Name)
	}
	if !slices.Equal(names, []string{"organisation"}) {
		t.Errorf("readers: %v", names)
	}
}
