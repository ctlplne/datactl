package microsoft365

import (
	"context"
	"encoding/json"
	"testing"
	"unicode/utf8"
)

func TestAnIDCannotNameAnotherPath(t *testing.T) {
	s := &session{set: &settings{tenant: Tenant}}
	for _, bad := range []string{"item/a/%2E%2E/c", "item/a/%2E/c", "item/a//c", "item/a/%zz/c"} {
		if _, ok := s.parseID("m365://" + Tenant + "/" + bad); ok {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// The answers of the provider are input that nobody controls.
func FuzzPermission(f *testing.F) {
	f.Add(`{"id":"1","roles":["write"],"link":{"type":"edit","scope":"users"},"grantedToIdentitiesV2":[{"user":{"id":"u"}},{"siteUser":{"loginName":"c:0(.s|true"}}]}`)
	f.Add(`{"id":"2","grantedToV2":{"siteGroup":{"id":"3"}},"expirationDateTime":"0001-01-01T00:00:00Z","inheritedFrom":{"id":"x"}}`)
	f.Add(`{"invitation":{"email":"A@B.example"},"expirationDateTime":"nonsense","roles":null}`)
	f.Fuzz(func(t *testing.T, doc string) {
		var p permission
		if json.Unmarshal([]byte(doc), &p) != nil {
			return
		}
		who, existing := p.grantees("site")
		// Somebody who holds a permission is never nobody, except where the
		// link is for specific people and none has been named.
		if !existing && len(who) == 0 && (p.Link == nil || p.Link.Scope != "users") {
			t.Fatalf("no holder for %q", doc)
		}
		_, _, _ = p.signature(), p.describe(), p.removable()
		if len(actions(p.Roles)) < 2 {
			t.Fatal("a permission gives at least reading")
		}
	})
}

func FuzzCursorReferenceAndError(f *testing.F) {
	f.Add(position{Phase: 1, Owner: "o", Next: "https://graph.microsoft.com/v1.0/x"}.String())
	f.Add(`{"v":1,"d":"d","i":"i","p":"p"}`)
	f.Add(`{"error":{"code":"accessDenied","message":"x","innerError":{"code":"y z"}}}`)
	s := &session{set: &settings{tenant: Tenant}}
	f.Fuzz(func(t *testing.T, in string) {
		_, _ = parseCursor(in)
		_, _ = parseRef(in)
		if parts, ok := s.parseID(in); ok {
			for _, p := range parts {
				if p == "" || p == ".." || p == "." {
					t.Fatalf("%q", in)
				}
			}
		}
		e := parseError(403, []byte(in))
		if msg := e.wrap("op").Error(); len(msg) > 200 || !utf8.ValidString(msg) {
			t.Fatalf("an error repeats the answer: %q", msg)
		}
		_, _, _ = tokenRoles(in)
	})
}

func FuzzDeltaPage(f *testing.F) {
	f.Add(`{"value":[{"id":"a","name":"x","folder":{},"parentReference":{"id":"b"}},{"id":"b","name":"y","folder":{},"parentReference":{"id":"a"}}]}`)
	f.Fuzz(func(t *testing.T, doc string) {
		var p page[driveItem]
		if json.Unmarshal([]byte(doc), &p) != nil || len(p.Value) > 100 {
			return
		}
		// Every parent is known, so nothing is asked of the provider.
		tr := newTree(&session{set: &settings{tenant: Tenant}}, "d", "s", "root")
		for _, it := range p.Value {
			tr.folders[it.ID] = "root/x"
			if it.Parent != nil {
				tr.folders[it.Parent.ID] = "root/x"
			}
		}
		out, err := tr.order(context.Background(), p.Value)
		if err == nil && len(out) > len(p.Value) {
			t.Fatal("more items out than in")
		}
	})
}
