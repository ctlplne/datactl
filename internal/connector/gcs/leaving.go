package gcs

import (
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

var emailInIdentity = regexp.MustCompile(`service account ([^\s]+@[^\s]+)`)

var poolInAudience = regexp.MustCompile(`/projects/([^/]+)/locations/([^/]+)/workloadIdentityPools/([^/]+)/providers/([^/]+)`)

// Leaving lists how to take away what was set up for datactl. It uses the
// settings and the identity that the last check reported, and never connects.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	email := "<service account email>"
	if v := get("service_account_email"); v != "" {
		email = v
	}
	if m := emailInIdentity.FindStringSubmatch(identity); m != nil {
		email = m[1]
	}
	project := get("project")
	buckets := splitList(get("buckets"))
	var bind strings.Builder
	if len(buckets) > 0 {
		for _, b := range buckets {
			bind.WriteString("gcloud storage buckets get-iam-policy gs://" + b + " --format=json | grep -n " + shellQuote(email) + "\n")
			bind.WriteString("gcloud storage buckets remove-iam-policy-binding gs://" + b + " --member=" + shellQuote("serviceAccount:"+email) + " --role=<role listed above>\n")
		}
	} else {
		bind.WriteString("gcloud storage buckets list --project " + shellQuote(orPlaceholder(project, "<project>")) + " --format='value(name)'\n")
		bind.WriteString("# for each bucket that the account could read:\n")
		bind.WriteString("gcloud storage buckets remove-iam-policy-binding gs://<bucket> --member=" + shellQuote("serviceAccount:"+email) + " --role=<role>\n")
	}
	proj := orPlaceholder(project, "<project>")
	roles := connector.LeavingStep{Title: "Remove the bindings that let datactl read the buckets", Where: "In Google Cloud, as an administrator of the buckets (storage.buckets.setIamPolicy)",
		Script: bind.String() + "# managed folders have policies of their own:\ngcloud storage managed-folders list gs://<bucket>\ngcloud storage managed-folders remove-iam-policy-binding gs://<bucket>/<folder>/ --member=" + shellQuote("serviceAccount:"+email) + " --role=<role>",
		Note:   "Bindings with conditions are removed with the same flags plus --condition. Leave a binding in place when somebody else needs it."}
	projectStep := connector.LeavingStep{Title: "Remove the project level bindings, if you gave any", Where: "In Google Cloud, as an administrator of the project",
		Script: "gcloud projects get-iam-policy " + shellQuote(proj) + " --flatten='bindings[].members' --filter=" + shellQuote("bindings.members:serviceAccount:"+email) + " --format='table(bindings.role)'\n" +
			"gcloud projects remove-iam-policy-binding " + shellQuote(proj) + " --member=" + shellQuote("serviceAccount:"+email) + " --role=<role listed above>",
		Note: "Needed when project_iam, hmac_keys or bucket listing by project was used."}
	var out []connector.LeavingStep
	switch get("credential_mode") {
	case ModeServiceAccountKey:
		out = append(out, connector.LeavingStep{Title: "Delete the key that datactl held", Where: "In Google Cloud, as an administrator of the service account",
			Script: "gcloud iam service-accounts keys list --iam-account " + shellQuote(email) + " --managed-by=user\ngcloud iam service-accounts keys delete <key id> --iam-account " + shellQuote(email),
			Note:   "The key id is the private_key_id inside the key file. Delete only the key that you gave to datactl."})
		out = append(out, roles, projectStep)
		out = append(out, connector.LeavingStep{Title: "Delete the service account if it exists for datactl alone", Where: "In Google Cloud, as an administrator of the project",
			Script: "gcloud iam service-accounts delete " + shellQuote(email)})
	case ModeFederation:
		pool, prov, loc := "<pool>", "<provider>", "global"
		if m := poolInAudience.FindStringSubmatch(get("audience")); m != nil {
			loc, pool, prov = m[2], m[3], m[4]
		}
		out = append(out, roles)
		if get("service_account_email") != "" {
			out = append(out, connector.LeavingStep{Title: "Remove the right to impersonate the service account", Where: "In Google Cloud, as an administrator of the service account",
				Script: "gcloud iam service-accounts get-iam-policy " + shellQuote(email) + "\ngcloud iam service-accounts remove-iam-policy-binding " + shellQuote(email) + " --member=<principalSet or principal that datactl ran as> --role=roles/iam.workloadIdentityUser"})
		}
		out = append(out, projectStep)
		out = append(out, connector.LeavingStep{Title: "Delete the provider of the workload identity pool, or the pool", Where: "In Google Cloud, as an administrator of the project",
			Script: "gcloud iam workload-identity-pools providers delete " + shellQuote(prov) + " --workload-identity-pool=" + shellQuote(pool) + " --location=" + shellQuote(loc) + " --project " + shellQuote(proj) +
				"\n# the pool, when nothing else uses it:\ngcloud iam workload-identity-pools delete " + shellQuote(pool) + " --location=" + shellQuote(loc) + " --project " + shellQuote(proj),
			Note: "Direct access to resources through the pool is given by bindings on principalSet or principal members; they are the bindings above."})
	case ModeMetadata:
		out = append(out, roles, projectStep)
		out = append(out, connector.LeavingStep{Title: "Stop the machine from running as that service account", Where: "In Google Cloud, as an administrator of the machine",
			Script: "gcloud compute instances set-service-account <instance> --zone <zone> --service-account <another service account> --scopes <scopes>",
			Note:   "Or delete the machine. The service account may serve other machines; remove it only if it exists for datactl."})
	}
	return out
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
