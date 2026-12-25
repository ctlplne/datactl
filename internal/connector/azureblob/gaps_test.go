package azureblob

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// gaps are the objects and groups that a read says it could not look into.
func gaps(facts []connector.AccessFact) []string {
	var out []string
	for _, f := range facts {
		if f.Gap != nil {
			out = append(out, f.Gap.Object+f.Gap.Group)
		}
	}
	slices.Sort(out)
	return out
}

// One container that refuses is a gap over that container. The others are read,
// and the read is not incomplete, so that what was removed in them ends.
func TestAContainerThatRefusesIsAGap(t *testing.T) {
	f := newFake(t)
	f.put("open", fblob{name: "x.txt", etag: "1", data: []byte("x")})
	f.put("shut", fblob{name: "y.txt", etag: "2", data: []byte("y")})
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/shut") && r.URL.Query().Get("comp") == "acl" {
			xmlErr(w, 403, "AuthorizationPermissionMismatch")
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatalf("a refusal of one container is no failure of the read: %v", err)
	}
	if got := gaps(facts); !slices.Equal(got, []string{"azblob://acct1/shut"}) {
		t.Fatalf("gaps %q", got)
	}
}

// Data Lake paths whose ACL is refused or past the budget are gaps one by one.
func TestPathsWhoseACLWasNotReadAreGaps(t *testing.T) {
	f := newFake(t)
	f.hns = true
	f.put("fs", fblob{name: "a", etag: "1", data: []byte("x")}, fblob{name: "b", etag: "2", data: []byte("x")}, fblob{name: "c", etag: "3", data: []byte("x")})
	f.mu.Lock()
	f.dfs["fs/"] = map[string]string{"owner": "o", "group": "g", "perms": "rwx------", "acl": "user::rwx,group::---,other::---"}
	for _, n := range []string{"a", "b", "c"} {
		f.dfs["fs/"+n] = map[string]string{"owner": "o", "group": "g", "perms": "rw-------", "acl": "user::rw-,group::---,other::---"}
		f.dfsOrder["fs"] = append(f.dfsOrder["fs"], n)
	}
	f.dfs["fs/b"]["deny"] = "1"
	f.mu.Unlock()
	s, _ := newTestSession(t, f, map[string]string{"dfs_endpoint": f.srv.URL + "/dfs", "max_acl_reads": "2"}, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if got := gaps(facts); !slices.Equal(got, []string{"azblob://acct1/fs/b", "azblob://acct1/fs/c"}) {
		t.Fatalf("gaps %q", got)
	}
}
