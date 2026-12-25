package gcpproject

import "github.com/ctlplne/datactl/internal/connector"

// Leaving lists how to take away what was set up in Google Cloud for datactl.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil
	}
	target, role := "projects", "--project="+set.id
	switch set.scope {
	case ScopeFolder:
		target, role = "resource-manager folders", "--organization=ORGANIZATION_ID"
	case ScopeOrganization:
		target, role = "organizations", "--organization="+set.id
	}
	email := cfg.Settings["service_account_email"]
	if !serviceAccount.MatchString(email) {
		email = "SERVICE_ACCOUNT_EMAIL"
	}
	full := "projects/" + set.id + "/roles/datactlInventory"
	if set.scope != ScopeProject {
		full = "organizations/ORGANIZATION_ID/roles/datactlInventory"
		if set.scope == ScopeOrganization {
			full = "organizations/" + set.id + "/roles/datactlInventory"
		}
	}
	steps := []connector.LeavingStep{
		{Title: "Remove the binding of the custom role", Where: "In Google Cloud, as an administrator of the " + set.scope,
			Script: "gcloud " + target + " remove-iam-policy-binding " + set.id + " --member=serviceAccount:" + email + " --role=" + full},
		{Title: "Delete the custom role", Where: "The same", Script: "gcloud iam roles delete datactlInventory " + role},
	}
	return append(steps, connector.LeavingStep{Title: "Delete the service account and its keys, or the workload identity provider that datactl signed in with", Where: "In the project of the service account",
		Script: "gcloud iam service-accounts delete " + email, Note: "Keep it if it serves something else."})
}
