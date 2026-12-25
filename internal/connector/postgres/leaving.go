package postgres

import (
	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to remove the accounts and the helper.
func (driver) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	quote := func(s string) string { return pgx.Identifier{s}.Sanitize() }
	databases, all := get("database"), "the database "+get("database")
	if databases == "*" {
		all = "each database of the server"
	}
	var out []connector.LeavingStep
	if u := get("change_user"); u != "" {
		out = append(out, connector.LeavingStep{
			Title: "Remove the account that makes changes, and its helper",
			Where: "In " + all + ", as a superuser",
			Script: "DROP SCHEMA IF EXISTS datactl_change CASCADE;\n" +
				"DROP OWNED BY " + quote(u) + ";\n" +
				"DROP ROLE " + quote(u) + ";",
			Note: "The helper keeps its own list of what it took away in datactl_change.removed. The same list is in this report under the changes that are still in force.",
		})
	}
	if u := get("user"); u != "" {
		note := "DROP OWNED takes away every right that the account holds in that database, default privileges included. The account owns no objects, so nothing else goes."
		if databases == "*" {
			note += " Run it in every database where the account was given rights, and DROP ROLE once at the end."
		} else {
			note += " If you gave it rights in more databases, run the first statement there too."
		}
		out = append(out, connector.LeavingStep{
			Title:  "Remove the account that reads",
			Where:  "In " + all + ", as a superuser or as the role that created the account",
			Script: "DROP OWNED BY " + quote(u) + ";\nDROP ROLE " + quote(u) + ";",
			Note:   note,
		})
	}
	return out
}
