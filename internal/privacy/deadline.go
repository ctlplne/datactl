package privacy

import (
	"slices"
	"time"
)

// Kinds of requests.
var Kinds = []string{"access", "correction", "export", "objection", "restriction", "deletion", "appeal"}

// Rule is the term a customer set for one kind of request. datactl ships none,
// because terms differ by law and contract.
type Rule struct {
	Kind      string `json:"kind" enum:"access,correction,export,objection,restriction,deletion,appeal"`
	Amount    int    `json:"amount" minimum:"1" maximum:"3660"`
	Unit      string `json:"unit" enum:"days,business_days"`
	Extension int    `json:"extension_amount" minimum:"0" maximum:"3660" doc:"How much one extension adds, in the same unit; 0 allows none"`
}

// snapshot is the rule and calendar that a request keeps from the day it came
// in, so that a later change of settings does not move a running deadline.
type snapshot struct {
	Amount    int      `json:"amount"`
	Unit      string   `json:"unit"`
	Extension int      `json:"extension"`
	Zone      string   `json:"zone"`
	Holidays  []string `json:"holidays"`
}

func (s snapshot) location() *time.Location {
	loc, err := time.LoadLocation(s.Zone)
	if err != nil {
		return time.UTC
	}
	return loc
}

func (s snapshot) business(day time.Time) bool {
	wd := day.Weekday()
	return wd != time.Saturday && wd != time.Sunday && !slices.Contains(s.Holidays, day.Format(time.DateOnly))
}

// endOfDay is the last second of a calendar day in the operator's zone.
func endOfDay(day time.Time) time.Time {
	return time.Date(day.Year(), day.Month(), day.Day(), 23, 59, 59, 0, day.Location())
}

// add moves a day forward by n days of the unit of the rule. Days are counted
// by the calendar, so a clock change does not move a deadline.
func (s snapshot) add(day time.Time, n int) time.Time {
	day = time.Date(day.Year(), day.Month(), day.Day(), 12, 0, 0, 0, day.Location())
	if s.Unit != "business_days" {
		return day.AddDate(0, 0, n)
	}
	for limit := 0; n > 0 && limit < 20_000; limit++ {
		day = day.AddDate(0, 0, 1)
		if s.business(day) {
			n--
		}
	}
	return day
}

// due is the deadline of a request received at a time: the end of the last day
// of the term, not counting the day of receipt.
func (s snapshot) due(received time.Time) time.Time {
	return endOfDay(s.add(received.In(s.location()), s.Amount)).UTC()
}

// extend is the deadline after one extension.
func (s snapshot) extend(due time.Time) time.Time {
	return endOfDay(s.add(due.In(s.location()), s.Extension)).UTC()
}

// resume moves a deadline by the days that a request waited for the person.
// The day it was paused on does not count twice.
func (s snapshot) resume(due, paused, now time.Time) time.Time {
	loc := s.location()
	from, to := paused.In(loc), now.In(loc)
	day := time.Date(from.Year(), from.Month(), from.Day(), 12, 0, 0, 0, loc)
	end := time.Date(to.Year(), to.Month(), to.Day(), 12, 0, 0, 0, loc)
	n := 0
	for day.Before(end) && n < 20_000 {
		day = day.AddDate(0, 0, 1)
		if s.Unit != "business_days" || s.business(day) {
			n++
		}
	}
	return endOfDay(s.add(due.In(loc), n)).UTC()
}
