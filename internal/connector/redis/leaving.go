package redis

import (
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to remove the account.
func (s source) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	user := cfg.Setting(s.desc, "user")
	if user == "" || user == "default" {
		return nil // it used the account that everybody has
	}
	return []connector.LeavingStep{{
		Title:  "Remove the account that reads",
		Where:  "In redis-cli or valkey-cli on every node, as an account that may run ACL commands",
		Script: "ACL DELUSER " + strings.Join(strings.Fields(user), "") + "\nACL SAVE",
		Note:   "ACL SAVE is for servers that keep accounts in an ACL file. If they are in the configuration file, remove the line there and run CONFIG REWRITE instead.",
	}}
}
