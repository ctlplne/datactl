package exposure_test

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/exposure"
	"github.com/ctlplne/datactl/internal/ids"
)

// A complete activity feed with no recorded use is different from no feed.
type quietFeed struct{}

func (quietFeed) LastUsed(context.Context, db.Tx, ids.UUID, []ids.UUID) (time.Time, map[ids.UUID]map[ids.UUID]time.Time, error) {
	return time.Now().Add(-91 * 24 * time.Hour), nil, nil
}

func TestCertainFilterExcludesUnknownUsageAtEveryPage(t *testing.T) {
	w := estateWorld(t)
	_, by := w.list(w.analyst)
	// The main ranking intentionally does not put the uncertainty badge on
	// every item simply because no activity feed has been connected.
	if by["payroll.csv"].Uncertain || !factor(w.detail(by["payroll.csv"].Object), exposure.Unused).Unknown {
		t.Fatal("expected measured access with no usage evidence")
	}
	var first api.Page[exposure.Item]
	w.analyst.Must("GET", "/api/v1/exposure?certain=true&limit=1", nil, &first)
	if len(first.Items) != 0 || first.Next != "" {
		t.Error("rank with unobserved usage appeared in a result limited to known factors")
	}

	w.svc.Usage = quietFeed{}
	w.collect()
	w.rank()
	seen := make(map[string]bool)
	after := ""
	for range len(by) + 1 {
		var page api.Page[exposure.Item]
		w.analyst.Must("GET", "/api/v1/exposure?certain=true&limit=1&after="+after, nil, &page)
		if len(page.Items) > 1 {
			t.Fatal("page exceeded requested size")
		}
		for _, item := range page.Items {
			if seen[item.Object] {
				t.Fatal("a measured object appeared twice")
			}
			seen[item.Object] = true
			for _, f := range w.detail(item.Object).Factors {
				if f.Unknown {
					t.Errorf("included a rank with unknown factor %s", f.Name)
				}
			}
		}
		after = page.Next
		if after == "" {
			break
		}
	}
	if after != "" || !seen[by["payroll.csv"].Object] || !seen[by["orders.csv"].Object] || seen[by["notes.txt"].Object] || seen[by["leads.csv"].Object] {
		t.Errorf("expected complete pagination of ranks with measured content, access and usage, got %d objects", len(seen))
	}
}
