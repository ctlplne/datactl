package export

import (
	"strings"
)

// The version of the Open Cybersecurity Schema Framework that the mapping
// follows.
const ocsfVersion = "1.10.0"

// OCSF classes: findings of data become Data Security Findings, cases Incident
// Findings, and everything that somebody or something did API Activity.
const (
	ocsfIncident = 2005
	ocsfData     = 2006
	ocsfActivity = 6003
)

func word(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func compact(m map[string]any) map[string]any {
	for k, v := range m {
		if v == nil || v == "" {
			delete(m, k)
		}
	}
	return m
}

// OCSF maps an event to an OCSF object. What has no place in the schema stays
// under unmapped, with the same fields as the plain form.
func OCSF(e Event) map[string]any {
	d := e.Data
	out := map[string]any{
		"time":        e.At.UnixMilli(),
		"severity_id": 1,
		"metadata":    map[string]any{"version": ocsfVersion, "uid": e.ID, "log_name": e.Class, "product": map[string]any{"name": "datactl", "vendor_name": "ctlplne"}},
		"unmapped":    d,
	}
	class, activity := ocsfActivity, 99
	switch e.Class {
	case "finding":
		class, activity = ocsfData, 2
		switch word(d, "status") {
		case "open":
			activity = 1
		case "resolved", "dismissed":
			activity = 3
		}
		out["severity_id"] = map[string]int{"restricted": 4, "confidential": 3, "internal": 2, "public": 1}[word(d, "tier")]
		out["finding_info"] = compact(map[string]any{"uid": word(d, "finding_id"), "title": word(d, "class")})
	case "case":
		class, activity = ocsfIncident, 2
		switch word(d, "event") {
		case "opened":
			activity = 1
		case "verified", "closed":
			activity = 3
		}
		out["severity_id"] = map[string]int{"low": 2, "medium": 3, "high": 4, "critical": 5}[word(d, "severity")]
		status, ok := map[string]int{"open": 1, "taken": 2, "fixed": 2, "accepted": 3, "verified": 4, "closed": 5}[word(d, "state")]
		if !ok {
			status = 99
		}
		out["status_id"] = status
		out["finding_info_list"] = []any{compact(map[string]any{"uid": word(d, "case_id"), "title": "datactl case"})}
		if a := word(d, "assignee_id"); a != "" {
			out["assignee"] = compact(map[string]any{"uid": a, "name": word(d, "assignee_name")})
		} else {
			out["assignee_group"] = map[string]any{"name": "datactl case queue"}
		}
	default:
		operation := word(d, "action")
		switch e.Class {
		case "change":
			operation = "change." + word(d, "event")
		case "decision":
			operation = "decision." + word(d, "action")
		}
		switch {
		case strings.HasSuffix(operation, ".create"), strings.HasSuffix(operation, ".propose"), strings.HasSuffix(operation, ".proposed"):
			activity = 1
		case strings.HasSuffix(operation, ".delete"):
			activity = 4
		case strings.HasSuffix(operation, ".update"):
			activity = 3
		}
		actor := map[string]any{"app_name": "datactl"}
		if a := word(d, "actor_id"); a != "" {
			actor["user"] = compact(map[string]any{"uid": a, "name": word(d, "actor_name"), "type": word(d, "actor_type")})
		}
		out["actor"] = actor
		out["api"] = map[string]any{"operation": operation}
		out["src_endpoint"] = map[string]any{"svc_name": "datactl"}
		switch word(d, "outcome") {
		case "success", "allow", "allowed":
			out["status_id"] = 1
		case "failed", "denied", "deny", "blocked":
			out["status_id"] = 2
		}
		if e.Class == "decision" && (word(d, "outcome") == "block" || word(d, "outcome") == "blocked" || word(d, "outcome") == "deny") {
			out["severity_id"] = 3
		}
	}
	category := 6
	if class != ocsfActivity {
		category = 2
	}
	out["class_uid"], out["category_uid"], out["activity_id"], out["type_uid"] = class, category, activity, class*100+activity
	return out
}
