package mongodb

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// A DNS seed list names the members of a deployment through SRV records and
// gives options through one TXT record. The driver would resolve it with its
// own resolver and then connect to whatever came back. Here the connector does
// the lookup itself, checks the answer, and hands the driver a plain host list,
// so that the egress policy sees exactly the targets that were checked.

// lookup functions are variables so that a test can serve records without DNS.
var (
	lookupSRV = func(ctx context.Context, name string) ([]*net.SRV, error) {
		_, recs, err := net.DefaultResolver.LookupSRV(ctx, "mongodb", "tcp", name)
		return recs, err
	}
	lookupTXT = func(ctx context.Context, name string) ([]string, error) {
		return net.DefaultResolver.LookupTXT(ctx, name)
	}
)

const seedListTimeout = 10 * time.Second

// seedList is a resolved DNS seed list.
type seedList struct {
	hosts      []hostPort
	authSource string
	replicaSet string
}

func resolveSeedList(ctx context.Context, name string) (seedList, error) {
	var sl seedList
	recs, err := lookupSRV(ctx, name)
	if err != nil || len(recs) == 0 {
		return sl, newErr(ErrSeedList, 0, nil, "the SRV records of _mongodb._tcp.%s could not be resolved; check the name and the resolver", name)
	}
	// Every target must lie inside the parent domain of the seed name, which is
	// what keeps a poisoned or hijacked answer from pointing the worker at an
	// unrelated host.
	parent := name[strings.Index(name, ".")+1:]
	for _, r := range recs {
		host := strings.ToLower(strings.TrimSuffix(r.Target, "."))
		if !strings.HasSuffix(host, "."+parent) || r.Port == 0 {
			return sl, newErr(ErrSeedList, 0, nil, "the seed list %s returned the target %s, which is outside %s; the answer is refused", name, host, parent)
		}
		sl.hosts = append(sl.hosts, hostPort{host: host, port: int(r.Port)})
	}
	sort.Slice(sl.hosts, func(i, j int) bool { return sl.hosts[i].String() < sl.hosts[j].String() })
	if len(sl.hosts) > 32 {
		sl.hosts = sl.hosts[:32]
	}
	txt, err := lookupTXT(ctx, name)
	if err == nil && len(txt) > 1 {
		return sl, newErr(ErrSeedList, 0, nil, "the seed list %s has more than one TXT record, which MongoDB does not allow", name)
	}
	if err == nil && len(txt) == 1 {
		q, perr := url.ParseQuery(txt[0])
		if perr != nil {
			return sl, newErr(ErrSeedList, 0, nil, "the TXT record of %s is not a query string", name)
		}
		for k, v := range q {
			switch k {
			case "authSource":
				sl.authSource = v[0]
			case "replicaSet":
				sl.replicaSet = v[0]
			case "loadBalanced":
			default:
				return sl, newErr(ErrSeedList, 0, nil, "the TXT record of %s sets %q, which is not allowed there", name, k)
			}
		}
	}
	return sl, nil
}

func (sl seedList) String() string {
	parts := make([]string, len(sl.hosts))
	for i, h := range sl.hosts {
		parts[i] = h.String()
	}
	return fmt.Sprintf("%d targets", len(parts))
}
