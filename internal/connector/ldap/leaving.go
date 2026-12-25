package ldap

import (
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to remove the bind account.
func (c driver) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	d := c.Descriptor()
	dn := cfg.Setting(d, "bind_dn")
	if dn == "" {
		return nil // it searched without an account
	}
	step := connector.LeavingStep{Title: "Remove the bind account " + dn, Where: "In the directory, as an administrator",
		Note: "Keep the account if something else uses it, and take back only the rights that you gave it for datactl."}
	quoted := "'" + strings.ReplaceAll(dn, "'", `'\''`) + "'"
	if d.Kind == KindAD {
		step.Script = "Get-ADUser -Filter 'UserPrincipalName -eq \"" + strings.ReplaceAll(dn, "'", "''") + "\" -or DistinguishedName -eq \"" + strings.ReplaceAll(dn, "'", "''") + "\"' | Remove-ADUser"
		step.Note += " Rights on the Deleted Objects container, if you gave any, are listed by dsacls."
	} else {
		step.Script = "ldapdelete -H ldaps://<server> -D <administrator> -W " + quoted
		step.Note += " Rules in the access control of the server that name the account stay and do nothing; remove them when you next change it."
	}
	return []connector.LeavingStep{step}
}
