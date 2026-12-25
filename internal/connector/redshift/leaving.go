package redshift

import "github.com/ctlplne/datactl/internal/connector"

// Leaving lists how to take away what was set up for datactl. It uses the
// settings only and never connects.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	name := func(k, placeholder string) string {
		if v := get(k); v != "" {
			return quote(v)
		}
		return placeholder
	}
	var out []connector.LeavingStep
	drop := func(title, user, note string) {
		out = append(out, connector.LeavingStep{Title: title, Where: "In the database, as a superuser", Script: "DROP USER IF EXISTS " + user + ";", Note: note})
	}
	if get("change_user") != "" {
		drop("Remove the user that made changes", name("change_user", ""), "Do this first. Drop the role made for it as well.")
	}
	if get("grant_reader") == "true" {
		drop("Remove the user that read grants and held sys:secadmin", name("grant_reader_user", "<user that reads grants>"), "")
	}
	drop("Remove the user that scanned", name("user", "<user that scans>"), "Revoke its privileges or drop its roles first, or DROP USER refuses. A user that Redshift made for an IAM identity is named IAM:<name>.")
	if get("transport") != TransportWire {
		out = append(out, connector.LeavingStep{Title: "Remove the IAM permissions of datactl", Where: "In AWS, as an administrator of IAM",
			Script: "# remove the policy that allows redshift-data:* and redshift:GetClusterCredentials or redshift-serverless:GetCredentials\naws iam list-attached-user-policies --user-name <user>\n# and delete the access key:\naws iam delete-access-key --user-name <user> --access-key-id <key id>",
			Note:   "Delete the Secrets Manager secrets that were made for datactl."})
	}
	return out
}
