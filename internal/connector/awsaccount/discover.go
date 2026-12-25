package awsaccount

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/organizations"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

// Bounds of one listing.
const (
	maxAccounts = 1000
	maxFound    = 200_000
)

func accountNode(id string) string          { return "aws:account:" + id }
func regionNode(acct, region string) string { return "aws:" + acct + ":" + region }
func serviceNode(u cloudstore.Unit) string {
	return "aws:" + u.Account + ":" + u.Region + ":" + u.Service
}

// found is what is remembered of a store for the collection of permissions.
type found struct {
	id, kind, account, region, name string
	policies                        []string // resource policies as AWS returned them
	denied                          bool     // the resource policy could not be read
	public, openInNetwork           bool
	sharedWith                      []string
}

// lister collects the stores of one service in one region.
type lister struct {
	s      *session
	a      *account
	region string
	add    func(cloudstore.Store) error

	mu    sync.Mutex
	found []found
}

// store hands over one store with the resource policies that apply to it.
func (l *lister) store(st cloudstore.Store, policies ...string) error {
	if st.Account == "" {
		st.Account = l.a.id
	}
	if st.Region == "" {
		st.Region = l.region
	}
	if err := l.add(st); err != nil {
		return err
	}
	f := found{id: st.ID, kind: st.Type, account: st.Account, region: st.Region, name: st.Name,
		denied: slices.ContainsFunc(st.Unread, func(u string) bool { return strings.Contains(u, "Policy") }),
		public: st.Public == cloudstore.Yes, sharedWith: st.SharedWith}
	for _, p := range policies {
		if p != "" {
			f.policies = append(f.policies, p)
		}
	}
	// A file system without a policy of its own is open to every client that
	// reaches it.
	f.openInNetwork = st.Extra["anonymous_in_network"] == "yes" && len(f.policies) == 0
	l.mu.Lock()
	l.found = append(l.found, f)
	l.mu.Unlock()
	return nil
}

// accountList returns the accounts to read, sorted by number.
func (s *session) accountList(ctx context.Context) ([]*account, error) {
	if err := s.identify(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accounts != nil {
		return s.accounts, nil
	}
	if !s.set.org {
		s.accounts = []*account{{id: s.own, aws: s.base}}
		return s.accounts, nil
	}
	cfg := s.sdk(s.base, "us-east-1")
	c := organizations.NewFromConfig(cfg, func(o *organizations.Options) { o.BaseEndpoint = aws.String("https://" + orgHost) })
	var out []*account
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListAccounts(ctx, &organizations.ListAccountsInput{NextToken: token, MaxResults: aws.Int32(20)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Accounts {
			id := aws.ToString(x.Id)
			if !isAccountID(id) {
				return nil, errors.New("an account without a number")
			}
			if len(out) >= maxAccounts {
				return nil, errors.New("too many accounts")
			}
			a := &account{id: id, name: aws.ToString(x.Name), state: string(x.State), aws: s.base}
			if id != s.own {
				a.aws = s.base.Assume("arn:aws:iam::"+id+":role/"+s.set.memberRole, s.set.signIn.ExternalID, s.set.signIn.SessionName)
			}
			out = append(out, a)
		}
		return r.NextToken, nil
	})
	if err != nil {
		// A partial list of accounts would look like a complete organisation.
		s.mu.Unlock()
		err = s.failed("organizations:ListAccounts", err)
		s.mu.Lock()
		return nil, err
	}
	slices.SortFunc(out, func(a, b *account) int { return strings.Compare(a.id, b.id) })
	s.accounts = out
	return out, nil
}

// regionsOf lists the regions to read in an account.
func (s *session) regionsOf(ctx context.Context, a *account) ([]string, error) {
	a.once.Do(func() {
		if a.state != "" && a.state != "ACTIVE" {
			a.err = &opError{action: "organizations:ListAccounts", code: "the account is " + a.state, state: connector.StateDenied}
			return
		}
		cfg := s.sdk(a.aws, s.set.home)
		c := ec2.NewFromConfig(cfg, func(o *ec2.Options) { o.BaseEndpoint = host("ec2", s.set.home) })
		// Without AllRegions the answer holds the regions that are enabled for
		// the account.
		r, err := c.DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
		if err != nil {
			a.err = s.failed("ec2:DescribeRegions", err)
			a.regions = slices.Clone(s.set.regions)
			return
		}
		var enabled []string
		for _, x := range r.Regions {
			if n := aws.ToString(x.RegionName); regionPattern.MatchString(n) {
				enabled = append(enabled, n)
			}
		}
		slices.Sort(enabled)
		if len(s.set.regions) == 0 {
			a.regions = enabled
			return
		}
		a.regions = slices.Clone(s.set.regions)
		slices.Sort(a.regions)
	})
	return a.regions, a.err
}

func (s *session) parallel() int {
	if n := s.cfg.Budget.MaxConcurrency; n > 0 {
		return n
	}
	return defaultParallel
}

func matches(scope connector.Scope, p string) bool {
	ok, _ := scope.Match(p)
	return ok
}

// Discover implements connector.Session. It emits the accounts and regions,
// then for each service of each region the node of its list and the stores in
// it, and checkpoints after each list.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	accounts, err := s.accountList(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.found, s.complete, s.unlisted = nil, false, nil
	s.mu.Unlock()
	// The regions of the accounts, a few accounts at a time.
	var wg sync.WaitGroup
	slot := make(chan struct{}, s.parallel())
	for _, a := range accounts {
		if !scope.MayContain(a.id) {
			continue
		}
		slot <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slot }()
			_, _ = s.regionsOf(ctx, a)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	var units []cloudstore.Unit
	var mu sync.Mutex
	listers := map[string]*lister{}
	for _, a := range accounts {
		if !scope.MayContain(a.id) {
			continue
		}
		regions, rerr := s.regionsOf(ctx, a)
		state, note := outcome(rerr)
		if rerr != nil {
			s.mu.Lock()
			if len(s.unlisted) < 20 {
				s.unlisted = append(s.unlisted, "account "+a.id+": its regions could not be read")
			}
			s.mu.Unlock()
		}
		name := a.name
		if name == "" {
			name = a.id
		}
		if err := emit(connector.Object{Ref: connector.Ref{Account: a.id, ID: accountNode(a.id), Path: a.id, Namespace: a.id}, Kind: cloudstore.KindAccount,
			Name: name, State: state, StateNote: note, Attributes: map[string]string{cloudstore.AttrProvider: "aws", cloudstore.AttrAccount: a.id}}); err != nil {
			return err
		}
		if a.state != "" && a.state != "ACTIVE" {
			continue
		}
		for _, r := range append([]string{globalRegion}, regions...) {
			if !scope.MayContain(a.id + "/" + r) {
				continue
			}
			if err := emit(connector.Object{Ref: connector.Ref{Account: a.id, Region: r, ID: regionNode(a.id, r), Path: a.id + "/" + r, Namespace: a.id}, Parent: accountNode(a.id),
				Kind: cloudstore.KindRegion, Name: r, State: connector.StatePresent, Attributes: map[string]string{cloudstore.AttrProvider: "aws"}}); err != nil {
				return err
			}
			for _, svc := range services {
				if svc.global != (r == globalRegion) || !scope.MayContain(a.id+"/"+r+"/"+svc.name) {
					continue
				}
				u := cloudstore.Unit{Account: a.id, Region: r, Service: svc.name}
				key := u.Key()
				u.List = func(ctx context.Context, add func(cloudstore.Store) error) error {
					l := &lister{s: s, a: a, region: r, add: add}
					if svc.global {
						l.region = s.set.home
					}
					mu.Lock()
					listers[key] = l
					mu.Unlock()
					return svc.list(ctx, l)
				}
				units = append(units, u)
			}
		}
	}
	err = cloudstore.Run(ctx, units, s.parallel(), cursor, func(r cloudstore.Result) error {
		u := r.Unit
		if errors.Is(r.Err, context.Canceled) || errors.Is(r.Err, context.DeadlineExceeded) {
			return r.Err
		}
		state, note := outcome(r.Err)
		if errors.Is(r.Err, cloudstore.ErrTooMany) {
			note = r.Err.Error()
		}
		node := serviceNode(u)
		if r.Err != nil {
			s.mu.Lock()
			if len(s.unlisted) < 20 {
				s.unlisted = append(s.unlisted, u.Key()+" was not listed completely")
			}
			s.mu.Unlock()
		}
		if err := emit(connector.Object{Ref: connector.Ref{Account: u.Account, Region: u.Region, ID: node, Path: u.Key(), Namespace: u.Account},
			Parent: regionNode(u.Account, u.Region), Kind: cloudstore.KindService, Name: u.Service, State: state, StateNote: note,
			Attributes: map[string]string{cloudstore.AttrProvider: "aws"}}); err != nil {
			return err
		}
		for _, st := range r.Stores {
			p := u.Key() + "/" + st.Name
			if !matches(scope, p) {
				continue
			}
			if err := emit(st.Object("aws", node, p)); err != nil {
				return err
			}
		}
		mu.Lock()
		l := listers[u.Key()]
		delete(listers, u.Key())
		mu.Unlock()
		if l != nil {
			s.mu.Lock()
			if len(s.found)+len(l.found) <= maxFound {
				s.found = append(s.found, l.found...)
			}
			s.mu.Unlock()
		}
		return checkpoint(u.Key())
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.complete = cursor == ""
	s.mu.Unlock()
	return nil
}

// Estimate implements connector.Session. AWS does not say how many stores there
// are without listing them.
func (s *session) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}
