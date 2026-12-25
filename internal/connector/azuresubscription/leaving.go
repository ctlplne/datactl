package azuresubscription

import (
	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to take away what was set up in Azure for datactl.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil
	}
	scope := "/subscriptions/" + set.subscription
	if set.scope == ScopeManagementGroup {
		scope = "'/providers/Microsoft.Management/managementGroups/" + set.group + "'"
	}
	who := "<object ID of the identity>"
	if set.clientID != "" {
		who = set.clientID
	}
	steps := []connector.LeavingStep{
		{Title: "Remove the role assignment", Where: "In Azure, as an owner or user access administrator of the scope",
			Script: "az role assignment delete --assignee " + who + " --role 'datactl inventory reader' --scope " + scope},
		{Title: "Delete the custom role", Where: "The same",
			Script: "az role definition delete --name 'datactl inventory reader' --scope " + scope},
	}
	if set.mode != ModeManaged && set.clientID != "" {
		steps = append(steps, connector.LeavingStep{Title: "Delete the application registration that datactl signed in as", Where: "In Microsoft Entra ID",
			Script: "az ad app delete --id " + set.clientID, Note: "Skip this if the application serves something else too; then remove only its secret or certificate."})
	}
	return steps
}
