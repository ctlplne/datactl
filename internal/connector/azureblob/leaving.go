package azureblob

import (
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to take away what was set up for datactl. It uses the
// settings and the identity that the last check reported, and never connects.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	account := strings.ToLower(get("account"))
	if account == "" {
		if first, _, ok := strings.Cut(hostOf(get("endpoint")), ".blob."); ok {
			account = first
		}
	}
	if account == "" {
		account = "<storage account>"
	}
	sub, rg := orPlaceholder(get("subscription_id"), "<subscription id>"), orPlaceholder(get("resource_group"), "<resource group>")
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Storage/storageAccounts/" + account
	client := get("client_id")
	roleSweep := func(who string) connector.LeavingStep {
		return connector.LeavingStep{
			Title: "Remove the role assignments that let datactl read the account", Where: "In Azure, as an owner or User Access Administrator of the account",
			Script: "az role assignment list --assignee " + shellQuote(who) + " --all --query \"[?contains(scope, '" + account + "')].{id:id, role:roleDefinitionName, scope:scope}\" --output table\n" +
				"# delete each assignment that you created for datactl\n" +
				"az role assignment delete --assignee " + shellQuote(who) + " --role \"Storage Blob Data Reader\" --scope " + shellQuote(scope) + "\n" +
				"az role assignment delete --assignee " + shellQuote(who) + " --role \"Reader\" --scope " + shellQuote(scope),
			Note: "Delete the Reader assignment only if you gave it for the permissions option (subscription_id and resource_group).",
		}
	}
	var out []connector.LeavingStep
	switch mode := get("credential_mode"); mode {
	case ModeAccountKey:
		out = append(out, connector.LeavingStep{Title: "Replace the account key that datactl held", Where: "In Azure, as an owner of the account",
			Script: "az storage account keys renew --account-name " + shellQuote(account) + " --resource-group " + shellQuote(rg) + " --key primary\n" +
				"# and the second key, if that is the one datactl held\n" +
				"az storage account keys renew --account-name " + shellQuote(account) + " --resource-group " + shellQuote(rg) + " --key secondary",
			Note: "Everything else that uses the same key stops working until it has the new one. The key gives full control, so rotate it also if it was ever copied elsewhere."})
	case ModeSAS:
		out = append(out,
			connector.LeavingStep{Title: "Stop the SAS token that datactl held", Where: "In Azure, as an owner of the account",
				Script: "# if the SAS names a stored access policy (si=...), delete the policy:\naz storage container policy list --container-name <container> --account-name " + shellQuote(account) + " --auth-mode login\n" +
					"az storage container policy delete --container-name <container> --name <policy> --account-name " + shellQuote(account) + " --auth-mode login\n" +
					"# a user delegation SAS stops when the delegation keys are revoked:\naz storage account revoke-delegation-keys --name " + shellQuote(account) + " --resource-group " + shellQuote(rg),
				Note: "A SAS without a stored access policy can only be ended by replacing the account key it was signed with, or by waiting for its expiry."},
			connector.LeavingStep{Title: "Replace the account key if the SAS was signed with it", Where: "In Azure, as an owner of the account",
				Script: "az storage account keys renew --account-name " + shellQuote(account) + " --resource-group " + shellQuote(rg) + " --key primary",
				Note:   "Everything else that uses the same key stops working until it has the new one."})
	case ModeSPSecret, ModeSPCertficate:
		out = append(out, roleSweep(orPlaceholder(client, "<client id>")))
		cred := "secret"
		if mode == ModeSPCertficate {
			cred = "certificate"
		}
		out = append(out, connector.LeavingStep{Title: "Delete the " + cred + " of the application, or the application", Where: "In Microsoft Entra ID, as an owner of the application",
			Script: "az ad app credential list --id " + shellQuote(orPlaceholder(client, "<client id>")) + "\naz ad app credential delete --id " + shellQuote(orPlaceholder(client, "<client id>")) + " --key-id <key id>\n" +
				"# or remove the application and its service principal altogether:\naz ad app delete --id " + shellQuote(orPlaceholder(client, "<client id>")),
			Note: "Delete the application only if it exists for datactl alone."})
	case ModeWorkloadID:
		out = append(out, roleSweep(orPlaceholder(client, "<client id>")))
		out = append(out, connector.LeavingStep{Title: "Remove the federated credential that trusts the workload", Where: "In Microsoft Entra ID, as an owner of the application",
			Script: "az ad app federated-credential list --id " + shellQuote(orPlaceholder(client, "<client id>")) + "\naz ad app federated-credential delete --id " + shellQuote(orPlaceholder(client, "<client id>")) + " --federated-credential-id <id>",
			Note:   "The credential names the issuer and subject of the cluster or runner that datactl ran in."})
	case ModeManagedID:
		who := client
		if o := objectOf(identity); who == "" && o != "" {
			who = o
		}
		out = append(out, roleSweep(orPlaceholder(who, "<principal id of the managed identity>")))
		out = append(out, connector.LeavingStep{Title: "Detach the managed identity from the machine or service, or delete it", Where: "In Azure, as an owner of the resource",
			Script: "# a user-assigned identity that exists for datactl alone:\naz identity delete --ids <resource id of the identity>\n# or take it off the virtual machine:\naz vm identity remove --resource-group <group> --name <vm> --identities <resource id of the identity>",
			Note:   "A system-assigned identity disappears with the resource; remove its role assignments above."})
	}
	return out
}

func hostOf(endpoint string) string {
	_, rest, _ := strings.Cut(endpoint, "://")
	host, _, _ := strings.Cut(rest, "/")
	host, _, _ = strings.Cut(host, ":")
	return host
}

// objectOf reads the object ID that Check put in the identity text.
func objectOf(identity string) string {
	_, rest, ok := strings.Cut(identity, "(object ")
	if !ok {
		return ""
	}
	id, _, _ := strings.Cut(rest, ")")
	return id
}

func orPlaceholder(v, p string) string {
	if v == "" {
		return p
	}
	return v
}

func shellQuote(s string) string {
	if !strings.ContainsAny(s, " '\"$`\\<>|&;()*?[]{}!#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
