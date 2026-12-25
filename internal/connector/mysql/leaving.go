package mysql

import (
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to remove the account. An account of MySQL is a name
// together with the host it may come from, which the settings do not hold, so
// it comes from the last check.
func (d source) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	user := cfg.Setting(d.Descriptor(), "user")
	if user == "" {
		return nil
	}
	step := connector.LeavingStep{
		Title: "Remove the account that reads",
		Where: "On the server, as an account with the privilege CREATE USER",
		Note:  "This takes away every privilege of the account. Roles that you made for it stay; remove them with DROP ROLE.",
	}
	name, host, ok := splitAccount(identity)
	if ok && name == user {
		step.Script = "DROP USER " + quoteText(name) + "@" + quoteText(host) + ";"
		return []connector.LeavingStep{step}
	}
	step.Script = "SELECT User, Host FROM mysql.user WHERE User = " + quoteText(user) + ";\n-- then for the host that belongs to datactl\n-- DROP USER " + quoteText(user) + "@'<host>';"
	return []connector.LeavingStep{step}
}

// splitAccount reads name@host from what a check reported, which can go on with
// remarks such as " (connected as …)".
func splitAccount(identity string) (name, host string, ok bool) {
	if i := strings.IndexAny(identity, " ,"); i >= 0 {
		identity = identity[:i]
	}
	i := strings.LastIndexByte(identity, '@')
	if i <= 0 || i == len(identity)-1 {
		return "", "", false
	}
	return identity[:i], identity[i+1:], true
}

// quoteText quotes a string literal. The backslash is an escape in the default
// SQL mode.
func quoteText(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", "''").Replace(s) + "'"
}
