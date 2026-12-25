package access

import (
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

// bucketWith evaluates bucket policies on one object, for principals by
// provider ID.
type bucketWith struct {
	who    map[string]*Principal
	bucket *Object
	file   *Object
	grants []*Grant
}

func newBucket() *bucketWith {
	b := &bucketWith{who: map[string]*Principal{}, bucket: &Object{ID: ids.New(), Kind: "bucket", Name: "b", Path: "b"}}
	b.file = &Object{ID: ids.New(), Kind: "file", Name: "report.csv", Path: "b/report.csv", Within: []*Object{b.bucket}}
	return b
}

func (b *bucketWith) principal(id, kind string, attrs map[string]string) {
	b.who[id] = &Principal{ID: ids.New(), ProviderID: id, Kind: kind, Name: id, Attributes: attrs}
}

func (b *bucketWith) policy(effect, id, action string) {
	b.grants = append(b.grants, &Grant{ID: ids.New(), Object: b.bucket.ID, Principal: b.who[id].ID, Actions: []string{action}, Deny: effect == "Deny", Native: effect + " " + id + " " + action,
		Attributes: map[string]string{"resource_scope": "objects", "key_pattern": "*"}})
}

func (b *bucketWith) evaluator(action string) *Evaluator {
	var list []*Principal
	for _, p := range b.who {
		list = append(list, p)
	}
	return NewEvaluator(NewGraph(ids.New(), "s3", time.Now(), list, nil), b.file, action, b.grants)
}

func (b *bucketWith) expect(t *testing.T, name, action string, want map[string]State) {
	t.Helper()
	e := b.evaluator(action)
	for id, w := range want {
		if got := e.For(b.who[id]).State; got != w {
			t.Errorf("%s: %s can %s: %s, want %s", name, id, action, got, w)
		}
	}
}

// TestEverybodyExceptSome is about policies with NotPrincipal. As a permission
// it opens a bucket to the world; as a denial it closes one that looks open.
func TestEverybodyExceptSome(t *testing.T) {
	base := func() *bucketWith {
		b := newBucket()
		b.principal("frontend", "user", nil)
		b.principal("clerk", "user", nil)
		b.principal("anybody", "anonymous", nil)
		b.principal("except", "anonymous", map[string]string{"excluded": "frontend|auditor"})
		return b
	}
	b := base()
	b.policy("Allow", "except", "read")
	b.expect(t, "a permission", "read", map[string]State{"clerk": Allowed, "except": Allowed, "anybody": Allowed, "frontend": None})
	list, everybody := b.evaluator("read").Actors()
	if !everybody || !slices.ContainsFunc(list, func(p *Principal) bool { return p.ProviderID == "except" && p.Broad() }) {
		t.Errorf("a bucket that is open to the world does not look like it: %t %v", everybody, list)
	}

	b = base()
	b.policy("Allow", "anybody", "read")
	b.policy("Deny", "except", "read")
	b.expect(t, "a denial", "read", map[string]State{"frontend": Allowed, "clerk": Blocked, "anybody": Blocked, "except": Blocked})

	b = base()
	b.policy("Allow", "anybody", "read")
	b.policy("Deny", "except", "delete")
	b.expect(t, "a denial of something else", "read", map[string]State{"frontend": Allowed, "clerk": Allowed, "anybody": Allowed})
	b.expect(t, "a denial of something else", "delete", map[string]State{"clerk": None, "anybody": None})

	// Everybody who signed in does not include strangers.
	b = base()
	b.principal("signed-in", "everyone", nil)
	b.policy("Allow", "signed-in", "read")
	b.expect(t, "signed in", "read", map[string]State{"clerk": Allowed, "anybody": None, "except": None})
}

// TestMembersThatNobodyKnows: a policy names an account of a partner and a role
// that workloads take on. Nobody is known to be in them, and leaving them out
// would show a bucket that nobody can read.
func TestMembersThatNobodyKnows(t *testing.T) {
	b := newBucket()
	unknown := map[string]string{"members": connector.MembersUnknown, "outside": "true"}
	b.principal("partner-account", "group", unknown)
	b.principal("export-role", "role", unknown)
	b.principal("empty-group", "group", nil)
	for id := range b.who {
		b.policy("Allow", id, "read")
	}
	e := b.evaluator("read")
	var names []string
	for _, a := range e.All() {
		names = append(names, a.Principal.Name+" "+string(a.State))
	}
	if !slices.Equal(names, []string{"export-role allowed", "partner-account allowed"}) {
		t.Errorf("readers: %v", names)
	}
	o := describeObject(e, b.file.ID, Query{Action: "read", Limit: 10})
	if len(o.Items) != 2 || o.Items[0].Principal.Members != "unknown" || !o.Items[0].Principal.Outside {
		t.Errorf("%+v", o.Items)
	}
	if !slices.ContainsFunc(o.Limits, func(s string) bool {
		return s == "The source does not say who belongs to 2 of the groups and roles in this list. Each stands for everybody in it."
	}) {
		t.Errorf("the answer does not say what it cannot see: %q", o.Limits)
	}
}
