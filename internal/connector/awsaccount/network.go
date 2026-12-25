package awsaccount

import (
	"context"
	"net/netip"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

type portRange struct {
	all      bool
	from, to int32
}

// groupSet is what is known of the security groups of one region of one
// account: the ports that each group opens to the internet.
type groupSet struct {
	once sync.Once
	open map[string][]portRange
	err  error
}

// wideOpen reports a network that stands for the internet or a large part of
// it: a prefix of /8 or shorter, or /16 or shorter for IPv6.
func wideOpen(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	if p.Addr().Is4() {
		return p.Bits() <= 8 && !p.Addr().IsPrivate()
	}
	return p.Bits() <= 16 && !p.Addr().IsPrivate()
}

func (l *lister) groups(ctx context.Context) *groupSet {
	key := l.a.id + "/" + l.region
	l.s.mu.Lock()
	g := l.s.groups[key]
	if g == nil {
		g = &groupSet{}
		l.s.groups[key] = g
	}
	l.s.mu.Unlock()
	g.once.Do(func() {
		c := ec2.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *ec2.Options) { o.BaseEndpoint = host("ec2", l.region) })
		open := map[string][]portRange{}
		err := pages(ctx, func(token *string) (*string, error) {
			r, err := c.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{NextToken: token, MaxResults: aws.Int32(1000)})
			if err != nil {
				return nil, err
			}
			for _, sg := range r.SecurityGroups {
				id := aws.ToString(sg.GroupId)
				open[id] = []portRange{}
				for _, rule := range sg.IpPermissions {
					wide := false
					for _, x := range rule.IpRanges {
						wide = wide || wideOpen(aws.ToString(x.CidrIp))
					}
					for _, x := range rule.Ipv6Ranges {
						wide = wide || wideOpen(aws.ToString(x.CidrIpv6))
					}
					if !wide {
						continue
					}
					proto := aws.ToString(rule.IpProtocol)
					switch proto {
					case "-1":
						open[id] = append(open[id], portRange{all: true})
					case "tcp", "6":
						open[id] = append(open[id], portRange{from: aws.ToInt32(rule.FromPort), to: aws.ToInt32(rule.ToPort)})
					}
				}
			}
			return r.NextToken, nil
		})
		g.open, g.err = open, l.s.failed("ec2:DescribeSecurityGroups", err)
	})
	return g
}

// openToInternet says whether one of the groups lets anyone reach the port. A
// port of 0 means that the port is not known, and any TCP rule counts.
func (l *lister) openToInternet(ctx context.Context, ids []string, port int) cloudstore.Answer {
	if len(ids) == 0 {
		return cloudstore.Unknown
	}
	g := l.groups(ctx)
	if g.err != nil {
		return cloudstore.Unknown
	}
	answer := cloudstore.No
	for _, id := range ids {
		ranges, known := g.open[id]
		if !known {
			answer = cloudstore.Unknown
			continue
		}
		for _, r := range ranges {
			if r.all || port == 0 || r.from <= int32(port) && int32(port) <= r.to { //nolint:gosec // ports are small
				return cloudstore.Yes
			}
		}
	}
	return answer
}

// network decides whether a store in a virtual network is reachable by anyone.
// publicAddress is nil where the API does not say whether there is one.
func (l *lister) network(ctx context.Context, st *cloudstore.Store, groups []string, port int, publicAddress *bool) {
	if publicAddress != nil && !*publicAddress {
		if st.Public == "" {
			st.Public = cloudstore.No
		}
		return
	}
	switch open := l.openToInternet(ctx, groups, port); {
	case open == cloudstore.No:
		if st.Public == "" {
			st.Public = cloudstore.No
		}
	case open == cloudstore.Yes && publicAddress != nil:
		st.Expose("public address and a security group open to the internet")
	case open == cloudstore.Yes:
		st.Doubt("a security group is open to the internet; the API does not say whether there is a public address")
	case publicAddress != nil:
		st.Miss("security groups: not read: ec2:DescribeSecurityGroups")
		st.Doubt("has a public address; its security groups could not be read")
	default:
		st.Miss("security groups: not read: ec2:DescribeSecurityGroups")
		st.Doubt("its security groups could not be read")
	}
}
