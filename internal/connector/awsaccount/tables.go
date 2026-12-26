package awsaccount

import (
	"context"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

// DynamoTable is a DynamoDB table whose access a source of its own asks for.
type DynamoTable struct {
	ARN, Region string
	// Policies are the resource policies of the table and its stream.
	Policies []string
	// Unread says that a resource policy could not be read.
	Unread bool
}

// TableAccess reports who reaches DynamoDB tables of one account, evaluated as
// an account source evaluates it: the identities with their policies and the
// trust of their roles, and the resource policies of the tables. Grants on a
// table name its ARN; statements about every resource are on the node that
// AccountNode names, which the caller has to have listed.
func TableAccess(ctx context.Context, base *s3.AWS, number string, tables []DynamoTable, emit func(connector.AccessFact) error) error {
	s := &session{set: &settings{home: "us-east-1"}, base: base, own: number, complete: true,
		accounts: []*account{{id: number, aws: base}}, denials: map[string]string{}, groups: map[string]*groupSet{}, backups: map[string]*backupSet{}}
	for _, t := range tables {
		s.found = append(s.found, found{id: t.ARN, kind: "dynamodb_table", account: number, region: t.Region, policies: t.Policies, denied: t.Unread})
	}
	s.unlisted = cloudstore.Gaps{}
	return s.ReadAccess(ctx, connector.Scope{}, emit)
}

// AccountNode is the object that stands for an account.
func AccountNode(account string) string { return accountNode(account) }
