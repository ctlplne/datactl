package s3

import (
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to take away the key or role. identity is the ARN that the
// store reported, where it has one.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	aws := get("endpoint") == "" && (get("flavor") == "" || get("flavor") == "aws")
	key := get("access_key_id")
	var out []connector.LeavingStep
	switch mode := get("credential_mode"); {
	case mode == ModeStatic && !aws:
		out = append(out, connector.LeavingStep{Title: "Remove the access key " + key, Where: "At the store, as its administrator",
			Script: minioOnly(get, "mc admin user remove ALIAS "+shellQuote(key)),
			Note:   "Remove the policy that you attached to it as well, if nobody else uses it."})
	case mode == ModeStatic:
		user := "<user name>"
		if _, name, ok := strings.Cut(identity, ":user/"); ok {
			user = shellQuote(name[strings.LastIndexByte(name, '/')+1:])
		}
		out = append(out, connector.LeavingStep{Title: "Delete the access key " + key + " and the user it belongs to", Where: "In the AWS account, with rights on IAM",
			Script: "aws iam delete-access-key --user-name " + user + " --access-key-id " + shellQuote(key) + "\naws iam list-user-policies --user-name " + user + "\naws iam list-attached-user-policies --user-name " + user +
				"\n# delete or detach what these show, then\naws iam delete-user --user-name " + user,
			Note: "Keep the user if it exists for something else, and remove only the policy for datactl."})
	default:
		what := "the role that datactl used"
		if arn := get("role_arn"); arn != "" {
			what = "the role " + arn
		}
		where := "In the AWS account, with rights on IAM"
		if !aws {
			where = "At the store, as its administrator"
		}
		out = append(out, connector.LeavingStep{Title: "Remove the policy for datactl from " + what, Where: where,
			Note: "Delete the role as well if it exists only for datactl. Its trust policy names the account or workload that datactl ran as."})
		if key != "" {
			out = append(out, connector.LeavingStep{Title: "Delete the access key " + key + ", which only assumed that role", Where: where})
		}
	}
	if k := get("admin_access_key_id"); k != "" {
		out = append(out, connector.LeavingStep{Title: "Remove the administrative access key " + k, Where: "At the store, as its administrator", Script: minioOnly(get, "mc admin user remove ALIAS "+shellQuote(k)),
			Note: "It let datactl read users, groups and policy attachments."})
	}
	if get("credential_mode") == ModeStatic && key == "" {
		return nil
	}
	return out
}

func minioOnly(get func(string) string, script string) string {
	if get("flavor") == "minio" {
		return script
	}
	return ""
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
