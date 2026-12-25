package qual

import "testing"

func TestDetectorBandsAndBlockingFollowFromTheCounts(t *testing.T) {
	all := func(c Count) []Count { return []Count{c, c, c, c, c, c} }
	reports := []*DocumentReport{
		{Engine: "e1", Classes: []ClassScore{{Class: "a.sure", Positives: 300}, {Class: "b.noisy", Positives: 100}, {Class: "c.few", Positives: 10}},
			Bands: map[string][]Count{"a.sure": all(Count{True: 300}), "b.noisy": all(Count{True: 90, False: 10}), "c.few": all(Count{True: 10})}},
		{Engine: "e1", Classes: []ClassScore{{Class: "a.sure", Positives: 300}}, Bands: map[string][]Count{"a.sure": all(Count{True: 300})}},
	}
	d := BuildDetectors("abc", []DetectorRun{{Corpus: "x", Seed: 1, Files: 2}}, reports)
	if p := checkDetectors("d.yaml", d); len(p) != 0 {
		t.Fatalf("a freshly built file is inconsistent: %v", p)
	}
	by := map[string]DetectorClass{}
	for _, c := range d.Classes {
		by[c.Class] = c
	}
	if s := by["a.sure"]; s.BlockFrom == nil || *s.BlockFrom != 0.5 || s.Positives != 600 {
		t.Errorf("600 right and none wrong may block: %+v", s)
	}
	if s := by["b.noisy"]; s.BlockFrom != nil || s.NoBlock == "" || s.Bands[0].Precision != 0.9 || s.Bands[0].PrecisionLow >= s.Bands[0].Precision || s.Bands[0].PrecisionHigh <= s.Bands[0].Precision {
		t.Errorf("one in ten wrong may not block: %+v", s)
	}
	if s := by["c.few"]; s.BlockFrom != nil || s.NoBlock == "" {
		t.Errorf("ten right are too few to show 0.99: %+v", s)
	}
	// A proposal that the counts do not give is refused.
	forged := 0.5
	d.Classes[1].BlockFrom, d.Classes[1].NoBlock = &forged, ""
	d.Classes[0].Bands[0].PrecisionLow = 1
	if p := checkDetectors("d.yaml", d); len(p) < 2 {
		t.Errorf("forged numbers passed the check: %v", p)
	}
}
