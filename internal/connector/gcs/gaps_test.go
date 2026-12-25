package gcs

import (
	"slices"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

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

// A bucket whose policy is refused is a gap over that bucket; the other buckets
// are read and the read is not incomplete.
func TestABucketThatRefusesIsAGap(t *testing.T) {
	f := newFake(t)
	f.addBucket("open", nil)
	f.addBucket("shut", nil) // no policy: the stand-in answers 403
	setPolicy(f, "open")
	s, _ := newTestSession(t, f, nil, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if got := gaps(facts); !slices.Equal(got, []string{"gs://shut"}) {
		t.Fatalf("gaps %q", got)
	}
}

// Objects whose ACLs are past the bound are gaps one by one.
func TestObjectsPastTheACLBoundAreGaps(t *testing.T) {
	f := newFake(t)
	f.addBucket("legacy", map[string]any{"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": false}, "publicAccessPrevention": "inherited"}})
	setPolicy(f, "legacy")
	f.put("legacy", fobj{name: "x.txt", data: []byte("x")}, fobj{name: "y.txt", data: []byte("y")}, fobj{name: "z.txt", data: []byte("z")})
	s, _ := newTestSession(t, f, map[string]string{"max_acl_objects": "1", "page_size": "1"}, nil)
	facts, err := readAccess(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if got := gaps(facts); !slices.Equal(got, []string{"gs://legacy/y.txt", "gs://legacy/z.txt"}) {
		t.Fatalf("gaps %q", got)
	}
}
