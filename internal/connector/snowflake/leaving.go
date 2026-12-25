package snowflake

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
	user, role, wh := get("user", "<user>"), get("role", "<role>"), get("warehouse", "<warehouse>")
	var out []connector.LeavingStep
	if cfg.Setting(descriptor, "change_user") != "" {
		out = append(out, connector.LeavingStep{Title: "Remove the user and the role that made changes", Where: "In Snowflake, as SECURITYADMIN",
			Script: "DROP USER IF EXISTS " + get("change_user", "<change user>") + ";\nDROP ROLE IF EXISTS " + get("change_role", "<change role>") + ";",
			Note:   "Do this first: this role could grant anything. Grants that it made again during a reversal stay."})
	}
	out = append(out, connector.LeavingStep{Title: "Remove the user and the role that scanned", Where: "In Snowflake, as SECURITYADMIN",
		Script: "DROP USER IF EXISTS " + user + ";\nDROP ROLE IF EXISTS " + role + ";",
		Note:   "Dropping the role also ends its grants, the database roles of SNOWFLAKE and the future grants to it."})
	if cfg.Setting(descriptor, "auth_mode") == ModeOAuth {
		out = append(out, connector.LeavingStep{Title: "Remove the OAuth integration if datactl alone used it", Where: "In Snowflake, as ACCOUNTADMIN",
			Script: "SHOW INTEGRATIONS;\nDROP SECURITY INTEGRATION <name of the integration>;"})
	}
	out = append(out,
		connector.LeavingStep{Title: "Remove the warehouse and its resource monitor", Where: "In Snowflake, as ACCOUNTADMIN",
			Script: "DROP WAREHOUSE IF EXISTS " + wh + ";\n-- if you made it for datactl:\nDROP RESOURCE MONITOR IF EXISTS DATACTL_MONITOR;",
			Note:   "Remove only what you created for datactl."},
		connector.LeavingStep{Title: "Remove the network policy and rule of the users", Where: "In Snowflake, as SECURITYADMIN",
			Script: "DROP NETWORK POLICY IF EXISTS DATACTL_POLICY;\nDROP NETWORK RULE IF EXISTS <database>.<schema>.DATACTL_RULE;",
			Note:   "Drop the users first, or unset NETWORK_POLICY on them."})
	return out
}
