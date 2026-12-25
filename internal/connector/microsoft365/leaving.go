package microsoft365

import (
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to take away what was set up for datactl. It uses the
// settings only and never connects.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	get := func(k string) string {
		v := cfg.Setting(descriptor, k)
		// Only what parses as expected is put into a command.
		if v != "" && !safeArgument(v) {
			return ""
		}
		return v
	}
	or := func(v, p string) string {
		if v == "" {
			return p
		}
		return v
	}
	client, change := or(get("client_id"), "<client id>"), get("change_user")
	var out []connector.LeavingStep
	add := func(title, where, script, note string) {
		out = append(out, connector.LeavingStep{Title: title, Where: where, Script: script, Note: note})
	}
	if change != "" {
		add("Delete the application that made changes", "In Microsoft Entra ID, as an owner of the application or an Application Administrator",
			"az ad app delete --id "+change, "Do this first: it can write to every file.")
	}
	sites := strings.Fields(cfg.Setting(descriptor, "sites"))
	if len(sites) > 0 {
		var b strings.Builder
		b.WriteString("Connect-MgGraph -Scopes Sites.FullControl.All\n")
		for _, s := range sites {
			if !safeArgument(s) {
				s = "<site id>"
			}
			b.WriteString("Get-MgSitePermission -SiteId '" + s + "'\n# then, for the entry that names the application " + client + ":\nRemove-MgSitePermission -SiteId '" + s + "' -PermissionId <permission id>\n")
		}
		add("Remove the grants on the sites, if Sites.Selected was used", "As a SharePoint administrator", b.String(), "")
	}
	if cfg.Setting(descriptor, "mail") == "true" {
		add("Remove the mailbox assignments of the application in Exchange Online", "In Exchange Online PowerShell, as an Organization Management member",
			"Connect-ExchangeOnline\nGet-ManagementRoleAssignment -RoleAssigneeType ServicePrincipal | Where-Object {$_.App -eq '"+client+"'}\nRemove-ManagementRoleAssignment -Identity <assignment name>\nRemove-ServicePrincipal -Identity "+client,
			"Remove the management scope too if it exists for datactl alone.")
	}
	if get("credential_mode") == ModeWorkload {
		add("Remove the federated credential that trusts the workload", "In Microsoft Entra ID, as an owner of the application",
			"az ad app federated-credential list --id "+client+"\naz ad app federated-credential delete --id "+client+" --federated-credential-id <id>", "")
	}
	add("Delete the application that scanned, with its consent and credentials", "In Microsoft Entra ID, as an owner of the application or an Application Administrator",
		"az ad app delete --id "+client, "Deleting the application removes its service principal and with it the admin consent. Delete it only if it exists for datactl alone.")
	return out
}

func safeArgument(v string) bool {
	return len(v) <= 400 && strings.Trim(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.,:/!") == ""
}
