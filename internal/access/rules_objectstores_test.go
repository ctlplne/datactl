package access

import (
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/ids"
)

// store builds a small graph: principals by provider ID, a container and an
// object inside it.
type store struct {
	kind      string
	p         map[string]*Principal
	container *Object
	object    *Object
	grants    []*Grant
	edges     []*Edge
}

func newStore(kind, containerPath, objectPath string, who ...string) *store {
	s := &store{kind: kind, p: map[string]*Principal{}}
	for _, w := range who {
		s.addPrincipal(w, "user", nil)
	}
	s.container = &Object{ID: ids.New(), Kind: "bucket", Name: containerPath, Path: containerPath, Attributes: map[string]string{}}
	s.object = &Object{ID: ids.New(), Kind: "file", Name: objectPath, Path: containerPath + "/" + objectPath, Within: []*Object{s.container}, Attributes: map[string]string{}}
	return s
}

func (s *store) addPrincipal(provider, kind string, attrs map[string]string) *Principal {
	p := &Principal{ID: ids.New(), ProviderID: provider, Kind: kind, Name: provider, Attributes: attrs}
	s.p[provider] = p
	return p
}

func (s *store) grant(on *Object, who string, actions []string, deny bool, cond string, attrs map[string]string) {
	s.grants = append(s.grants, &Grant{ID: ids.New(), Object: on.ID, Principal: s.p[who].ID, Actions: actions, Deny: deny, Condition: cond, Attributes: attrs})
}

func (s *store) member(member, group string) {
	s.edges = append(s.edges, &Edge{ID: ids.New(), Member: s.p[member].ID, Group: s.p[group].ID, Inherits: true})
}

func (s *store) state(who string, o *Object, action string) (State, []string) {
	var ps []*Principal
	for _, p := range s.p {
		ps = append(ps, p)
	}
	g := NewGraph(ids.New(), s.kind, time.Now(), ps, s.edges)
	a := NewEvaluator(g, o, action, s.grants).For(s.p[who])
	var open []string
	if len(a.Paths) > 0 {
		open = a.Paths[0].Open
	}
	return a.State, open
}

func TestAzureACLTraversalAndClasses(t *testing.T) {
	s := newStore("azureblob", "fs", "dir/file.txt", "azure:principal:owner", "azure:principal:named", "azure:principal:other-user")
	s.addPrincipal("azure:acl-other", "everyone", nil)
	acl := func(extra map[string]string) map[string]string {
		a := map[string]string{"source": "acl", "resource_scope": "object", "acl_owner": "owner", "acl_group": "grp"}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}
	s.grant(s.object, "azure:principal:named", []string{"read"}, false, "", acl(map[string]string{"acl_class": "named_user", "traverse": "ok"}))
	s.grant(s.object, "azure:principal:owner", []string{"read", "write"}, false, "", acl(map[string]string{"acl_class": "owner", "traverse": "ok"}))
	s.grant(s.object, "azure:acl-other", []string{"read"}, false, "", acl(map[string]string{"acl_class": "other", "traverse": "missing", "acl_named": "azure:principal:named"}))
	if st, _ := s.state("azure:principal:named", s.object, "read"); st != Allowed {
		t.Fatalf("named user with a clear way = %s", st)
	}
	// The entry for other does not apply: execute is missing on a folder above.
	if st, _ := s.state("azure:principal:other-user", s.object, "read"); st == Allowed || st == Possible {
		t.Fatalf("other with a blocked way = %s", st)
	}
	// The owner is judged by the owner entry alone, and other never applies to the owner.
	s.grants[2].Attributes["traverse"] = "ok"
	if st, _ := s.state("azure:principal:other-user", s.object, "read"); st != Allowed {
		t.Fatalf("other with a clear way = %s", st)
	}
	if st, _ := s.state("azure:principal:owner", s.object, "write"); st != Allowed {
		t.Fatalf("owner = %s", st)
	}
	// A traversal that depends on group membership stays open.
	s.grants[0].Attributes["traverse"] = "unknown"
	if st, open := s.state("azure:principal:named", s.object, "read"); st != Possible || len(open) == 0 {
		t.Fatalf("unknown traversal = %s %v", st, open)
	}
	// An ACL of the file is no right on the folder around it.
	if st, _ := s.state("azure:principal:named", s.container, "read"); st != None {
		t.Fatalf("ACL leaked upwards: %s", st)
	}
	// A group member of the owning group is not judged by the entry for other.
	s.addPrincipal("azure:principal:grp", "group", nil)
	s.addPrincipal("azure:principal:member", "user", nil)
	s.member("azure:principal:member", "azure:principal:grp")
	s.grant(s.object, "azure:principal:grp", []string{"read"}, false, "", acl(map[string]string{"acl_class": "owning_group", "traverse": "ok"}))
	if st, _ := s.state("azure:principal:member", s.object, "read"); st != Allowed {
		t.Fatalf("group member = %s", st)
	}
}

func TestAzureContainerGrantsDenialsAndConditions(t *testing.T) {
	s := newStore("azureblob", "data", "x.txt", "azure:principal:reader", "azure:principal:cond", "azure:principal:denied", "azure:principal:spared")
	s.addPrincipal("azure:everyone-except:azure:principal:spared", "everyone", map[string]string{"excluded": "azure:principal:spared"})
	s.addPrincipal("azure:anonymous", "anonymous", nil)
	role := map[string]string{"source": "role_assignment", "resource_scope": "container"}
	s.grant(s.container, "azure:principal:reader", []string{"list", "read"}, false, "", role)
	s.grant(s.container, "azure:principal:cond", []string{"read"}, false, "unknown: ABAC condition not evaluated: x", role)
	s.grant(s.container, "azure:principal:denied", []string{"read"}, false, "", role)
	s.grant(s.container, "azure:principal:spared", []string{"read"}, false, "", role)
	s.grant(s.container, "azure:everyone-except:azure:principal:spared", []string{"read"}, true, "", map[string]string{"source": "deny_assignment"})
	s.grant(s.container, "azure:anonymous", []string{"read"}, false, "unknown: whether the account forbids public access was not read", map[string]string{"source": "public_access"})
	if st, _ := s.state("azure:principal:spared", s.object, "read"); st != Allowed {
		t.Fatalf("an excluded principal is outside the denial: %s", st)
	}
	if st, _ := s.state("azure:principal:reader", s.object, "read"); st == Allowed {
		t.Fatalf("a deny assignment did not win: %s", st)
	}
	if st, open := s.state("azure:principal:cond", s.object, "read"); st == Allowed || len(open) == 0 && st == Possible {
		t.Fatalf("a condition must keep the answer open: %s %v", st, open)
	}
	if st, _ := s.state("azure:anonymous", s.object, "read"); st != Possible {
		t.Fatalf("anonymous with an open account setting = %s", st)
	}
}

func TestGCSBindingsManagedFoldersAndACLs(t *testing.T) {
	s := newStore("gcs", "gs://b", "finance/q1.txt", "gcs:user:a", "gcs:user:b", "gcs:user:c", "gcs:allUsers")
	other := &Object{ID: ids.New(), Kind: "file", Name: "other.txt", Path: "gs://b/other.txt", Within: []*Object{s.container}, Attributes: map[string]string{}}
	s.grant(s.container, "gcs:user:a", []string{"list", "read"}, false, "", map[string]string{"source": "bucket_iam", "resource_scope": "all"})
	s.grant(s.container, "gcs:user:b", []string{"read"}, false, "", map[string]string{"source": "managed_folder_iam", "resource_scope": "objects", "key_pattern": "finance/*"})
	s.grant(other, "gcs:allUsers", []string{"read"}, false, "", map[string]string{"source": "object_acl", "resource_scope": "object"})
	s.grant(s.container, "gcs:user:c", []string{"read"}, false, "unknown: IAM condition not evaluated: t", map[string]string{"source": "bucket_iam", "resource_scope": "all"})
	if st, _ := s.state("gcs:user:a", s.object, "read"); st != Allowed {
		t.Fatalf("bucket binding = %s", st)
	}
	if st, _ := s.state("gcs:user:b", s.object, "read"); st != Allowed {
		t.Fatalf("managed folder binding inside its prefix = %s", st)
	}
	if st, _ := s.state("gcs:user:b", other, "read"); st != None {
		t.Fatalf("managed folder binding outside its prefix = %s", st)
	}
	if st, _ := s.state("gcs:allUsers", other, "read"); st != Allowed {
		t.Fatalf("object ACL on its own object = %s", st)
	}
	if st, _ := s.state("gcs:allUsers", s.object, "read"); st != None {
		t.Fatalf("object ACL leaked to another object: %s", st)
	}
	if st, _ := s.state("gcs:user:c", s.object, "read"); st != Possible {
		t.Fatalf("an IAM condition must leave the answer open: %s", st)
	}
	if rulesFor("gcs").missing == "" || rulesFor("azureblob").missing == "" {
		t.Fatal("the rules must say what they cannot see")
	}
}
