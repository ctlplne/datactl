package bigquery

import (
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

var emailRE = regexp.MustCompile(`[a-z0-9][a-z0-9._-]*@[a-z0-9.-]+\.gserviceaccount\.com`)

func shellQuote(s string) string {
	if !strings.ContainsAny(s, " '\"$`\\<>|&;()*?[]{}!#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Leaving lists how to take away what was set up for datactl. It uses the
// settings and the identity that the last check reported, and never connects.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	project := shellQuote(get("project"))
	email := get("service_account_email")
	if m := emailRE.FindString(identity); m != "" {
		email = m
	}
	if email == "" {
		email = "<service account email>"
	}
	member := shellQuote("serviceAccount:" + email)
	var out []connector.LeavingStep
	if change := get("change_user"); change != "" {
		out = append(out, connector.LeavingStep{Title: "Remove the service account that made changes, with its keys and role", Where: "In Google Cloud, as an administrator of the project",
			Script: "gcloud projects remove-iam-policy-binding " + project + " --member=" + shellQuote("serviceAccount:"+change) + " --role=projects/" + project + "/roles/datactlChange\n" +
				"gcloud iam roles delete datactlChange --project " + project + "\ngcloud iam service-accounts delete " + shellQuote(change),
			Note: "Do this first: it could change who reaches the data."})
	}
	if get("credential_mode") == ModeServiceAccountKey {
		out = append(out, connector.LeavingStep{Title: "Delete the key that datactl held", Where: "In Google Cloud, as an administrator of the service account",
			Script: "gcloud iam service-accounts keys list --iam-account " + shellQuote(email) + " --managed-by=user\ngcloud iam service-accounts keys delete <key id> --iam-account " + shellQuote(email),
			Note:   "The key id is the private_key_id inside the key file."})
	}
	out = append(out, connector.LeavingStep{Title: "Remove the roles of the account that scanned", Where: "In Google Cloud, as an administrator of the project",
		Script: "gcloud projects get-iam-policy " + project + " --flatten='bindings[].members' --filter=" + shellQuote("bindings.members:serviceAccount:"+email) + " --format='table(bindings.role)'\n" +
			"gcloud projects remove-iam-policy-binding " + project + " --member=" + member + " --role=<role listed above>\n" +
			"# entries on single datasets:\nbq show --format=prettyjson " + project + ":<dataset> > dataset.json\n# remove the entries of the account from \"access\", then:\nbq update --source dataset.json " + project + ":<dataset>",
		Note: "Then delete the custom role for reading permissions, if you made one."})
	if get("credential_mode") == ModeFederation {
		out = append(out, connector.LeavingStep{Title: "Delete the provider of the workload identity pool", Where: "In Google Cloud, as an administrator of the project",
			Script: "gcloud iam workload-identity-pools providers delete <provider> --workload-identity-pool=<pool> --location=global --project " + project})
	}
	out = append(out, connector.LeavingStep{Title: "Delete the service account if it exists for datactl alone", Where: "In Google Cloud, as an administrator of the project",
		Script: "gcloud iam service-accounts delete " + shellQuote(email)})
	return out
}
