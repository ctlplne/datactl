package cases

import (
	"testing"
	"time"
)

// TestWorkingTime counts deadlines over nights, weekends, holidays and the
// days on which the clock changes.
func TestWorkingTime(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	office := &Calendar{Zone: "Europe/Berlin", Days: []int{1, 2, 3, 4, 5}, From: "09:00", To: "17:00", Holidays: []string{"2026-12-25"}}
	sundays := &Calendar{Zone: "Europe/Berlin", Days: []int{7}, From: "00:00", To: "23:00", Holidays: nil}
	at := func(s string) time.Time {
		x, err := time.ParseInLocation("2006-01-02 15:04", s, berlin)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, x := range []struct {
		name  string
		cal   *Calendar
		start string
		d     time.Duration
		want  string
	}{
		{"within a day", office, "2026-12-21 10:00", 4 * time.Hour, "2026-12-21 14:00"},
		{"to the last minute", office, "2026-12-21 10:00", 7 * time.Hour, "2026-12-21 17:00"},
		{"overnight", office, "2026-12-21 16:00", 2 * time.Hour, "2026-12-22 10:00"},
		{"before the day starts", office, "2026-12-21 06:00", time.Hour, "2026-12-21 10:00"},
		{"after the day ended", office, "2026-12-21 20:00", time.Hour, "2026-12-22 10:00"},
		{"over a holiday and a weekend", office, "2026-12-24 16:30", time.Hour, "2026-12-28 09:30"},
		{"many days", office, "2026-12-21 09:00", 40 * time.Hour, "2026-12-28 17:00"},
		// On 28 March 2027 clocks go from 02:00 to 03:00, on 31 October back.
		{"a short day", sundays, "2027-03-28 00:00", 10 * time.Hour, "2027-03-28 11:00"},
		{"a long day", sundays, "2027-10-31 00:00", 10 * time.Hour, "2027-10-31 09:00"},
		{"every hour counts", nil, "2027-03-27 12:00", 24 * time.Hour, "2027-03-28 13:00"},
	} {
		p := Plan{Calendar: x.cal}
		if got := p.after(at(x.start), x.d); !got.Equal(at(x.want)) {
			t.Errorf("%s: %s, want %s", x.name, got.In(berlin).Format("2006-01-02 15:04"), x.want)
		}
	}
}

func TestDefaultPlansAreValid(t *testing.T) {
	for _, s := range Severities {
		p, ok := defaults[s]
		if !ok {
			t.Fatalf("no plan for %s", s)
		}
		if err := p.check(); err != nil {
			t.Errorf("%s: %v", s, err)
		}
		if last := p.Steps[len(p.Steps)-1].Who; last[len(last)-1] != "managers" {
			t.Errorf("%s ends with %v, so a case could stay unanswered", s, last)
		}
	}
}
