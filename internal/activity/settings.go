package activity

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/ctlplne/datactl/internal/db"
)

// Settings are the thresholds and retention of an organisation. Zero is never a
// value: a field that was not set has the default.
type Settings struct {
	RetentionDays         int   `json:"retention_days" minimum:"0" maximum:"3650" doc:"Days that observed activity is kept; at least 90"`
	DecisionRetentionDays int   `json:"decision_retention_days" minimum:"0" maximum:"3650" doc:"Days that gateway decisions are kept; at least 365"`
	BaselineDays          int   `json:"baseline_days" minimum:"0" maximum:"365" doc:"Days of history that say what is normal for an identity"`
	MinHistoryDays        int   `json:"min_history_days" minimum:"0" maximum:"365" doc:"Days with activity that are needed before anything is compared with history"`
	BulkRows              int64 `json:"bulk_rows" minimum:"0" doc:"Sensitive rows read by one identity on one day that are a bulk read whatever is normal"`
	BulkBytes             int64 `json:"bulk_bytes" minimum:"0"`
	BulkFactor            int   `json:"bulk_factor" minimum:"0" maximum:"10000" doc:"Times the usual day that count as unusual"`
	BulkRowsFloor         int64 `json:"bulk_rows_floor" minimum:"0" doc:"Below this many rows nothing is unusual compared with history"`
	BulkBytesFloor        int64 `json:"bulk_bytes_floor" minimum:"0"`
	DormantDays           int   `json:"dormant_days" minimum:"0" maximum:"3650" doc:"Days without use after which using access again is worth a look"`
	DeniedPerHour         int   `json:"denied_per_hour" minimum:"0" maximum:"100000"`
	SharingPerHour        int   `json:"sharing_per_hour" minimum:"0" maximum:"100000"`
	DeletesPerHour        int   `json:"deletes_per_hour" minimum:"0" maximum:"1000000" doc:"Objects deleted or overwritten by one identity within an hour"`
	RowsDeletedPerHour    int64 `json:"rows_deleted_per_hour" minimum:"0"`
}

// Floors of the retention. Evidence that an investigation needs must not be
// configured away.
const (
	MinRetentionDays         = 90
	MinDecisionRetentionDays = 365
)

// DefaultSettings are quiet on purpose.
func DefaultSettings() Settings {
	return Settings{RetentionDays: 400, DecisionRetentionDays: 400, BaselineDays: 30, MinHistoryDays: 7,
		BulkRows: 100_000, BulkBytes: 1 << 30, BulkFactor: 10, BulkRowsFloor: 1000, BulkBytesFloor: 100 << 20,
		DormantDays: 90, DeniedPerHour: 20, SharingPerHour: 20, DeletesPerHour: 100, RowsDeletedPerHour: 100_000}
}

// filled replaces what was not set with the default.
func (s Settings) filled() Settings {
	d := DefaultSettings()
	for _, f := range []struct{ v, d *int }{{&s.RetentionDays, &d.RetentionDays}, {&s.DecisionRetentionDays, &d.DecisionRetentionDays}, {&s.BaselineDays, &d.BaselineDays},
		{&s.MinHistoryDays, &d.MinHistoryDays}, {&s.BulkFactor, &d.BulkFactor}, {&s.DormantDays, &d.DormantDays}, {&s.DeniedPerHour, &d.DeniedPerHour}, {&s.SharingPerHour, &d.SharingPerHour}, {&s.DeletesPerHour, &d.DeletesPerHour}} {
		if *f.v == 0 {
			*f.v = *f.d
		}
	}
	for _, f := range []struct{ v, d *int64 }{{&s.BulkRows, &d.BulkRows}, {&s.BulkBytes, &d.BulkBytes}, {&s.BulkRowsFloor, &d.BulkRowsFloor}, {&s.BulkBytesFloor, &d.BulkBytesFloor}, {&s.RowsDeletedPerHour, &d.RowsDeletedPerHour}} {
		if *f.v == 0 {
			*f.v = *f.d
		}
	}
	return s
}

func (s Settings) check() error {
	if s.RetentionDays < MinRetentionDays {
		return fmt.Errorf("%w: activity is kept for at least %d days", ErrInvalid, MinRetentionDays)
	}
	if s.DecisionRetentionDays < MinDecisionRetentionDays {
		return fmt.Errorf("%w: gateway decisions are kept for at least %d days", ErrInvalid, MinDecisionRetentionDays)
	}
	if s.MinHistoryDays > s.BaselineDays {
		return fmt.Errorf("%w: the history needed cannot be longer than the history kept", ErrInvalid)
	}
	if s.BaselineDays > s.RetentionDays || s.DormantDays > s.RetentionDays {
		return fmt.Errorf("%w: history and dormancy cannot be longer than the retention", ErrInvalid)
	}
	if s.BulkFactor < 2 {
		return fmt.Errorf("%w: a factor below 2 would report ordinary days", ErrInvalid)
	}
	return nil
}

func loadSettings(ctx context.Context, tx db.Tx) (Settings, error) {
	var raw []byte
	var s Settings
	switch err := tx.QueryRow(ctx, "SELECT settings FROM activity_settings").Scan(&raw); {
	case db.IsNoRows(err):
		return DefaultSettings(), nil
	case err != nil:
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	return s.filled(), nil
}
