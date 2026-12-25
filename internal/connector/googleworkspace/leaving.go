package googleworkspace

import (
	"regexp"

	"github.com/ctlplne/datactl/internal/connector"
)

var (
	saInIdentity     = regexp.MustCompile(`service account ([^\s]+@[^\s]+)`)
	clientInIdentity = regexp.MustCompile(`\(client (\d+)\)`)
)

// Leaving lists how to take away what was set up for datactl. It uses the
// settings and the identity that the last check reported and never connects.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	email, client := get("service_account_email"), "<client ID of the service account>"
	if m := saInIdentity.FindStringSubmatch(identity); m != nil {
		email = m[1]
	}
	if email == "" {
		email = "<service account e-mail>"
	}
	if m := clientInIdentity.FindStringSubmatch(identity); m != nil {
		client = m[1]
	}
	mode := get("credential_mode")
	if mode != ModeServiceAccountKey && mode != ModeFederation {
		return nil
	}
	out := []connector.LeavingStep{{
		Title: "Withdraw domain-wide delegation", Where: "In the Google Admin console, as a super administrator",
		Script: "Security > Access and data control > API controls > Domain-wide delegation > " + client + " > Delete",
		Note:   "This ends every right that datactl had to act for people. Do it first. It can take up to 24 hours to apply.",
	}}
	if mode == ModeServiceAccountKey {
		out = append(out, connector.LeavingStep{Title: "Delete the key and the service account", Where: "In Google Cloud, as an administrator of the project",
			Script: "gcloud iam service-accounts keys list --iam-account " + email + " --managed-by=user\ngcloud iam service-accounts delete " + email})
	} else {
		out = append(out, connector.LeavingStep{Title: "Remove the right to sign for the service account, and the account", Where: "In Google Cloud, as an administrator of the project",
			Script: "gcloud iam service-accounts get-iam-policy " + email + "\ngcloud iam service-accounts remove-iam-policy-binding " + email + " --member=<principal datactl ran as> --role=roles/iam.serviceAccountTokenCreator\ngcloud iam service-accounts delete " + email,
			Note:   "Delete the workload identity provider as well if it exists for datactl alone."})
	}
	if get("change_user") != "" {
		out = append(out, connector.LeavingStep{Title: "Withdraw the delegation of the account for changes and delete it", Where: "In the Admin console and in Google Cloud",
			Script: "Admin console > Domain-wide delegation > delete the client ID of the account for changes\ngcloud iam service-accounts delete <account for changes>",
			Note:   "If you made administrators for datactl (" + get("admin_email") + ", " + get("change_user") + ") only for it, remove their roles or the accounts."})
	} else {
		out = append(out, connector.LeavingStep{Title: "Remove the administrator that was made for datactl", Where: "In the Google Admin console",
			Note: "Only if " + get("admin_email") + " exists for datactl alone."})
	}
	return out
}
