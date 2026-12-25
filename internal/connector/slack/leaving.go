package slack

import "github.com/ctlplne/datactl/internal/connector"

// Leaving lists how to take away what was set up for datactl. It uses the
// settings only and never connects.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	var out []connector.LeavingStep
	add := func(title, where, note string) {
		out = append(out, connector.LeavingStep{Title: title, Where: where, Note: note})
	}
	if get("change_user") != "" {
		add("Revoke the token for changes and remove its app access", "At api.slack.com/apps, in the app, or in the workspace under Manage apps",
			"Do this first: the token can remove people and links. If the account "+safeMember(get("change_user"))+" exists only for datactl, deactivate it.")
	}
	if get("activity") == "true" {
		add("Revoke the audit log token", "In the organisation's app management, as an Organisation Owner", "")
	}
	add("Delete the app that datactl used", "At api.slack.com/apps: choose the app, Basic Information, Delete App",
		"Deleting the app revokes its tokens and removes it from every workspace it was installed in. Delete it only if it exists for datactl alone.")
	return out
}

func safeMember(v string) string {
	if memberID(v) {
		return v
	}
	return "<member ID>"
}
