package awsaccount

import (
	"context"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

type service struct {
	name   string
	global bool // one list for the whole account
	list   func(context.Context, *lister) error
}

// services are the lists that are read. The order does not matter.
var services []service

func init() {
	services = []service{
		{name: "s3", global: true, list: listS3},
		{name: "rds", list: listRDS},
		{name: "redshift", list: listRedshift},
		{name: "dynamodb", list: listDynamoDB},
		{name: "opensearch", list: listOpenSearch},
		{name: "elasticache", list: listElastiCache},
		{name: "memorydb", list: listMemoryDB},
		{name: "efs", list: listEFS},
		{name: "fsx", list: listFSx},
		{name: "ebs", list: listEBS},
		{name: "sqs", list: listSQS},
		{name: "sns", list: listSNS},
		{name: "kinesis", list: listKinesis},
		{name: "msk", list: listMSK},
		{name: "secretsmanager", list: listSecrets},
		{name: "bedrock", list: listKnowledgeBases},
		{name: "sagemaker", list: listNotebooks},
		{name: "redshift-serverless", list: listRedshiftServerless},
		{name: "opensearch-serverless", list: listOpenSearchServerless},
		{name: "backup", list: listBackupVaults},
	}
}

func (l *lister) arn(service, resource string) string {
	return "arn:aws:" + service + ":" + l.region + ":" + l.a.id + ":" + resource
}

func arnAccount(arn string) string {
	if p := strings.SplitN(arn, ":", 6); len(p) == 6 {
		return p[4]
	}
	return ""
}

func yesNo(v bool) cloudstore.Answer {
	if v {
		return cloudstore.Yes
	}
	return cloudstore.No
}

// backupDays says whether the service keeps automated backups.
func backupDays(st *cloudstore.Store, days int32) {
	st.Backup = yesNo(days > 0)
	if days == 0 {
		st.BackupNote = "no automated backups are kept; AWS Backup holds no recovery point of it"
	}
}

// resourcePolicy records what a resource policy says about people outside: that
// anyone may use the store, or that other accounts may.
func resourcePolicy(st *cloudstore.Store, text string) {
	if text == "" {
		return
	}
	statements, err := s3.ParseStatements(text)
	if err != nil {
		st.Miss("resource Policy could not be parsed")
		st.Doubt("a resource policy could not be parsed")
		return
	}
	for _, x := range statements {
		if x.Effect != "Allow" {
			continue
		}
		var everyone bool
		var accounts []string
		if len(x.NotPrincipal) > 0 {
			everyone = true
		} else {
			ps, err := s3.PolicyPrincipals(x.Principal)
			if err != nil {
				st.Miss("a principal of the resource Policy is not understood")
				st.Doubt("a resource policy has a principal that is not understood")
				continue
			}
			for _, p := range ps {
				switch {
				case p.Kind == "anonymous":
					everyone = true
				case p.Attributes["account"] != "":
					accounts = append(accounts, p.Attributes["account"])
				}
			}
		}
		if everyone && x.Condition == "" {
			st.Expose("a resource policy allows anyone")
		} else if everyone && !scopedToAccount(x.ConditionAttributes) {
			st.Doubt("a resource policy allows anyone under a condition")
		}
		slices.Sort(accounts)
		for _, a := range accounts {
			st.Share(a)
		}
	}
}

// scopedToAccount reports a condition that limits "anyone" to the callers of
// named accounts or of one organisation, which the policies that AWS itself
// creates do.
func scopedToAccount(attrs map[string]string) bool {
	for k, v := range attrs {
		op, key, _ := strings.Cut(strings.TrimPrefix(k, "cond."), ".")
		switch strings.ToLower(key) {
		case "aws:sourceowner", "aws:sourceaccount", "aws:principalaccount", "aws:principalorgid", "kms:calleraccount", "elasticfilesystem:accesspointarn":
			if (op == "StringEquals" || op == "ArnEquals") && v != "" && !strings.ContainsAny(v, "*?") {
				return true
			}
		}
	}
	return false
}
