package mongodb

import (
	"strconv"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to remove the account and its role.
func (source) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	user := cfg.Setting(descriptor, "user")
	if user == "" {
		return nil // the server let everybody in
	}
	db := strconv.Quote(cfg.Setting(descriptor, "auth_source"))
	return []connector.LeavingStep{{
		Title:  "Remove the account that reads, and its role",
		Where:  "In mongosh, as an account with the role userAdminAnyDatabase",
		Script: "db.getSiblingDB(" + db + ").dropUser(" + strconv.Quote(user) + ")\ndb.getSiblingDB(\"admin\").dropRole(\"datactlScan\")",
		Note:   "The second line removes the role from the setup page. Leave it out if you gave the account another role.",
	}}
}
