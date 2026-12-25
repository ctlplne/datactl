package awsaccount

import (
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

// Leaving lists how to take away what was set up in AWS for datactl.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	var out []connector.LeavingStep
	if get("scope") == ScopeOrganization {
		role := get("member_role_name")
		if !roleName.MatchString(role) {
			role = "<role name>"
		}
		out = append(out, connector.LeavingStep{Title: "Delete the role " + role + " in every member account", Where: "In the management account, with the tool that created the roles",
			Script: "# With CloudFormation StackSets, delete the stack instances and then the set:\naws cloudformation delete-stack-instances --stack-set-name datactl-inventory --deployment-targets OrganizationalUnitIds=<root or unit IDs> --regions us-east-1 --no-retain-stacks\n" +
				"aws cloudformation delete-stack-set --stack-set-name datactl-inventory",
			Note: "In an account where the role was made by hand, detach and delete it there as shown below."})
	}
	arn := get("role_arn")
	name := arn[strings.LastIndexByte(arn, '/')+1:]
	switch get("credential_mode") {
	case s3.ModeStatic:
		user := "<user name>"
		if _, n, ok := strings.Cut(identity, ":user/"); ok {
			user = shellQuote(n[strings.LastIndexByte(n, '/')+1:])
		}
		out = append(out, deleteUser(get("access_key_id"), user))
	default:
		if name == "" || !roleName.MatchString(name) {
			name = "<role name>"
		}
		out = append(out, connector.LeavingStep{Title: "Delete the role that datactl signed in with", Where: "In the AWS account of the role, with rights on IAM",
			Script: "aws iam list-role-policies --role-name " + name + "\naws iam list-attached-role-policies --role-name " + name +
				"\n# delete or detach what these show, then\naws iam delete-role --role-name " + name,
			Note: "If the role serves something else too, remove only the policy for datactl."})
		if key := get("access_key_id"); key != "" {
			out = append(out, deleteUser(key, "<user name>"))
		}
	}
	return out
}

func deleteUser(key, user string) connector.LeavingStep {
	return connector.LeavingStep{Title: "Delete the access key " + key + " and the user it belongs to", Where: "In the AWS account of the user, with rights on IAM",
		Script: "aws iam delete-access-key --user-name " + user + " --access-key-id " + shellQuote(key) + "\naws iam list-user-policies --user-name " + user +
			"\naws iam list-attached-user-policies --user-name " + user + "\n# delete or detach what these show, then\naws iam delete-user --user-name " + user,
		Note: "Keep the user if it exists for something else, and remove only the policy for datactl."}
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
