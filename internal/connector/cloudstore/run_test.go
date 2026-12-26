package cloudstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestRunKeepsTheOrderBoundsTheParallelismAndResumes(t *testing.T) {
	var running, most atomic.Int32
	var units []Unit
	for i := 9; i >= 0; i-- {
		units = append(units, Unit{Account: "a", Region: "r", Service: fmt.Sprintf("s%02d", i), List: func(_ context.Context, add func(Store) error) error {
			now := running.Add(1)
			for {
				m := most.Load()
				if now <= m || most.CompareAndSwap(m, now) {
					break
				}
			}
			// Later lists finish first, so the order is not an accident.
			time.Sleep(time.Duration(10-i) * time.Millisecond)
			running.Add(-1)
			return add(Store{ID: fmt.Sprint(i)})
		}})
	}
	var got []string
	if err := Run(context.Background(), units, 3, "a/r/s04", func(r Result) error {
		got = append(got, r.Unit.Key())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"a/r/s05", "a/r/s06", "a/r/s07", "a/r/s08", "a/r/s09"}; !slices.Equal(got, want) {
		t.Errorf("after the cursor: %v", got)
	}
	if m := most.Load(); m > 3 || m < 2 {
		t.Errorf("%d lists ran side by side, want 2 or 3", m)
	}
}

func TestAListThatIsTooLongIsNotCutSilently(t *testing.T) {
	units := []Unit{{Account: "a", Region: "r", Service: "s", List: func(_ context.Context, add func(Store) error) error {
		for i := range MaxStores + 1 {
			if err := add(Store{ID: fmt.Sprint(i)}); err != nil {
				return err
			}
		}
		return nil
	}}}
	if err := Run(context.Background(), units, 1, "", func(r Result) error {
		if !errors.Is(r.Err, ErrTooMany) || len(r.Stores) != MaxStores {
			t.Errorf("%d stores, error %v", len(r.Stores), r.Err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAStoreThatIsUnsureStaysSoAndAnExposedOneStaysExposed(t *testing.T) {
	var s Store
	if got := s.Object("aws", "p", "x").Attributes; got[AttrPublic] != "unknown" || got[AttrEncrypted] != "unknown" || got[AttrBackup] != "unknown" {
		t.Errorf("nothing known must read as unknown: %v", got)
	}
	s.Expose("open")
	s.Doubt("unsure")
	if s.Public != Yes || len(s.PublicReasons) != 1 {
		t.Errorf("an exposed store became %s %v", s.Public, s.PublicReasons)
	}
	// A tag cannot replace a fact.
	s.Tags = map[string]string{"public": "no"}
	if a := s.Object("aws", "p", "x").Attributes; a[AttrPublic] != "yes" || a[TagPrefix+"public"] != "no" {
		t.Errorf("attributes: %v", a)
	}
}

func TestARefusalWinsOverOff(t *testing.T) {
	for _, offFirst := range []bool{true, false} {
		var g Gaps
		if offFirst {
			g.Off("a", "off")
			g.Object("a", "refused")
		} else {
			g.Object("a", "refused")
			g.Off("a", "off")
		}
		g.Off("b", "off")
		var got []string
		if err := g.Emit(func(f connector.AccessFact) error {
			got = append(got, fmt.Sprintf("%s %s %v", f.Gap.Object, f.Gap.Reason, f.Gap.Off))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, []string{"a refused false", "b off true"}) {
			t.Errorf("off first %v: %q", offFirst, got)
		}
	}
}
