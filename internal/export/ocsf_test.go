package export_test

import (
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/export"
)

// The required attributes of the classes, as published at schema.ocsf.io for
// version 1.10.0, without those that only a profile adds (cloud, osint). This
// is a copy by hand, not the schema itself.
var required = map[int][]string{
	2005: {"activity_id", "category_uid", "class_uid", "finding_info_list", "metadata", "severity_id", "status_id", "time", "type_uid"},
	2006: {"activity_id", "category_uid", "class_uid", "finding_info", "metadata", "severity_id", "time", "type_uid"},
	6003: {"activity_id", "actor", "api", "category_uid", "class_uid", "metadata", "severity_id", "src_endpoint", "time", "type_uid"},
}

var allowed = map[int]struct {
	category int
	activity []int
}{2005: {2, []int{0, 1, 2, 3, 99}}, 2006: {2, []int{0, 1, 2, 3, 99}}, 6003: {6, []int{0, 1, 2, 3, 4, 5, 99}}}

func TestOCSFObjectsHaveWhatTheSchemaRequires(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	events := map[string]map[string]any{
		"audit":    {"action": "source.create", "outcome": "success", "actor_id": "usr_1", "actor_type": "user"},
		"change":   {"change_id": "chg_1", "event": "approved", "state": "approved"},
		"decision": {"action": "model.request", "outcome": "block"},
		"case":     {"case_id": "cas_1", "event": "opened", "severity": "high", "state": "open"},
		"finding":  {"finding_id": "fnd_1", "class": "personal.email", "tier": "restricted", "status": "open", "count": 3},
	}
	want := map[string]int{"audit": 6003, "change": 6003, "decision": 6003, "case": 2005, "finding": 2006}
	for class, data := range events {
		o := export.OCSF(export.Event{ID: "evt_1", At: at, Class: class, Data: data})
		uid := o["class_uid"].(int)
		if uid != want[class] {
			t.Errorf("%s became class %d", class, uid)
		}
		for _, k := range required[uid] {
			if o[k] == nil {
				t.Errorf("%s misses %s", class, k)
			}
		}
		a := o["activity_id"].(int)
		found := false
		for _, x := range allowed[uid].activity {
			found = found || x == a
		}
		if !found || o["category_uid"] != allowed[uid].category || o["type_uid"] != uid*100+a {
			t.Errorf("%s: activity %d, category %v, type %v", class, a, o["category_uid"], o["type_uid"])
		}
		m := o["metadata"].(map[string]any)
		if m["version"] != "1.10.0" || m["product"].(map[string]any)["name"] != "datactl" {
			t.Errorf("%s: metadata %v", class, m)
		}
		if uid == 6003 && o["api"].(map[string]any)["operation"] == "" {
			t.Errorf("%s: no operation", class)
		}
		if uid == 2005 && o["assignee"] == nil && o["assignee_group"] == nil {
			t.Errorf("%s: an incident needs an assignee or a group", class)
		}
	}
}
