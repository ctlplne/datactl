package bundle

import (
	"strings"
	"testing"
)

func TestWhichMailRoutesAreSafe(t *testing.T) {
	yes, no := true, false
	secret := []string{"file:/etc/datactl/secrets/relay"}
	for name, tc := range map[string]struct {
		c    ChannelSettings
		want string // part of the problem, empty when the route is safe
		own  bool
	}{
		"private networks":              {ChannelSettings{Networks: []string{"10.0.0.0/8", "127.0.0.1", "192.168.1.0/24", "fd00::/8", "::1", "172.16.0.0/12"}}, "", false},
		"nothing":                       {ChannelSettings{}, "", false},
		"a public network":              {ChannelSettings{Networks: []string{"203.0.113.0/24"}, OwnDomains: []string{"a.example"}}, "203.0.113.0/24", true},
		"everything":                    {ChannelSettings{Networks: []string{"0.0.0.0/0"}, OwnDomains: []string{"a.example"}}, "0.0.0.0/0", true},
		"wider than a private one":      {ChannelSettings{Networks: []string{"172.0.0.0/8"}, OwnDomains: []string{"a.example"}}, "172.0.0.0/8", true},
		"carrier shared space":          {ChannelSettings{Networks: []string{"100.64.0.0/10"}, OwnDomains: []string{"a.example"}}, "100.64.0.0/10", true},
		"with a secret":                 {ChannelSettings{Networks: []string{"203.0.113.0/24"}, OwnDomains: []string{"a.example"}, SenderHeader: "X-Relay", SenderSecrets: secret}, "", true},
		"with certificates":             {ChannelSettings{Networks: []string{"203.0.113.0/24"}, OwnDomains: []string{"a.example"}, ClientNames: []string{"mail.a.example"}}, "", true},
		"public without domains":        {ChannelSettings{Networks: []string{"203.0.113.0/24"}, SenderHeader: "X-Relay", SenderSecrets: secret}, "own_domains", true},
		"public, any sender":            {ChannelSettings{Networks: []string{"203.0.113.0/24"}, SenderHeader: "X-Relay", SenderSecrets: secret, OnlyOwnSenders: &no}, "", false},
		"private, own only":             {ChannelSettings{Networks: []string{"10.0.0.0/8"}, OnlyOwnSenders: &yes}, "own_domains", true},
		"not an address":                {ChannelSettings{Networks: []string{"mail.example"}}, "mail.example", false},
		"header without a secret":       {ChannelSettings{SenderHeader: "X-Relay"}, "sender_secrets", false},
		"secret without a header":       {ChannelSettings{SenderSecrets: secret}, "sender_header", false},
		"a header that means something": {ChannelSettings{SenderHeader: "Subject", SenderSecrets: secret}, "X-", false},
		"a secret written out":          {ChannelSettings{SenderHeader: "X-Relay", SenderSecrets: []string{"hunter2hunter2hunter2"}}, "env:", false},
		"three secrets":                 {ChannelSettings{SenderHeader: "X-Relay", SenderSecrets: []string{secret[0], secret[0], secret[0]}}, "two", false},
	} {
		got := tc.c.MailProblem()
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if strings.Contains(got, "hunter2") {
			t.Errorf("%s: the problem repeats the value", name)
		}
		if tc.c.OwnSendersOnly() != tc.own {
			t.Errorf("%s: own senders only = %v", name, !tc.own)
		}
	}
}
