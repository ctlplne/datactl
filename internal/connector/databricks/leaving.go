package databricks

import "github.com/ctlplne/datactl/internal/connector"

// Leaving lists how to take away what was set up for datactl. It uses the
// settings only and never connects.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	get := func(k, placeholder string) string {
		if v := cfg.Setting(descriptor, k); v != "" {
			return quote(v)
		}
		return placeholder
	}
	revoke := func(who string) string {
		return "REVOKE READ METADATA, USE SHARE, USE RECIPIENT ON METASTORE FROM " + who + ";\n" +
			"REVOKE ALL PRIVILEGES ON CATALOG <catalog> FROM " + who + ";\n" +
			"REVOKE ALL PRIVILEGES ON CATALOG system FROM " + who + ";\nREVOKE ALL PRIVILEGES ON SCHEMA system.access FROM " + who + ";"
	}
	var out []connector.LeavingStep
	if cfg.Setting(descriptor, "change_client_id") != "" {
		who := get("change_client_id", "<application id of changes>")
		out = append(out, connector.LeavingStep{Title: "Remove the service principal that made changes", Where: "In Databricks, as a metastore admin and then an account admin",
			Script: "REVOKE MANAGE ON CATALOG <catalog> FROM " + who + ";\n-- then delete the service principal in the account console",
			Note:   "Do this first. Give shares that it owns to another owner: ALTER SHARE <share> OWNER TO <owner>."})
	}
	if cfg.Setting(descriptor, "auth_mode") == ModeToken {
		out = append(out, connector.LeavingStep{Title: "Delete the personal access token", Where: "In the workspace, as the person who made it: Settings, Developer, Access tokens",
			Note: "Take back only the grants that were given to that person for datactl."})
	} else {
		who := get("client_id", "<application id>")
		out = append(out, connector.LeavingStep{Title: "Take back the grants of the service principal that scanned", Where: "In Databricks SQL, as a metastore admin", Script: revoke(who)},
			connector.LeavingStep{Title: "Remove its access to the warehouse, its secret and the service principal", Where: "In the workspace and the account console",
				Note: "Remove CAN USE on the warehouse, delete the OAuth secret, then delete the service principal."})
	}
	return append(out, connector.LeavingStep{Title: "Remove the SQL warehouse if datactl alone used it", Where: "In the workspace, SQL Warehouses", Note: "Remove only what you created for datactl."})
}
