package awsaccount

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// FuzzProviderAnswers feeds arbitrary bytes to the readers of every protocol.
// Nothing may panic, and no text of the provider may reach an error or a note.
func FuzzProviderAnswers(f *testing.F) {
	for i, seed := range []string{"", "{}", "[1,2", "<a>", `{"TableNames":["x"],"LastEvaluatedTableName":"x"}`,
		"<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance/></DBInstances><Marker>m</Marker></DescribeDBInstancesResult></DescribeDBInstancesResponse>",
		`{"Policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":5}}]}"}`, "\x00\xff\xfe"} {
		f.Add(uint8(i), 200, seed)
	}
	f.Fuzz(func(t *testing.T, which uint8, status int, body string) {
		if len(body) > 4096 {
			return
		}
		fake := newFake(t)
		ops := []string{"rds:DescribeDBInstances", "dynamodb:ListTables", "s3:ListBuckets", "sqs:ListQueues", "ec2:DescribeVolumes",
			"secretsmanager:ListSecrets", "es:ListDomainNames", "elasticfilesystem:DescribeFileSystems", "iam:GetAccountAuthorizationDetails"}
		op := ops[int(which)%len(ops)]
		if status < 200 || status > 599 || status >= 300 && status < 400 {
			status = http.StatusOK
		}
		fake.ops["sts:GetCallerIdentity"] = func(call) reply {
			return queryOK("GetCallerIdentity", text("Arn", "arn:aws:iam::"+acct+":user/u")+text("Account", acct))
		}
		fake.ops["ec2:DescribeRegions"] = func(call) reply {
			return ec2OK("DescribeRegions", x("regionInfo", x("item", text("regionName", eu))))
		}
		served := 0
		fake.ops[op] = func(call) reply {
			// A fuzzed page may name a next page. Serve it a few times only.
			if served++; served > 3 {
				return reply{status: 400, code: "ValidationException"}
			}
			return reply{status: status, body: body + ""}
		}
		s, _ := openFake(t, fake, acct, nil)
		check := func(v string) {
			if strings.Contains(v, leakMarker) || strings.Contains(v, testSecret) {
				t.Errorf("text that must not appear: %q", v)
			}
		}
		err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
			check(o.StateNote)
			return nil
		}, func(string) error { return nil })
		if err != nil {
			check(err.Error())
		}
		if err := s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil }); err != nil {
			check(err.Error())
		}
	})
}
