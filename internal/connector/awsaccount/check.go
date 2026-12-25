package awsaccount

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

// checkAccounts bounds how many accounts of an organisation Check tries.
const (
	checkAccounts = 5
	maxExcess     = 100
)

// Check tries each list once in one region, and compares the policies of the
// identity with the manifest. A call about single stores is only tried where a
// store exists, so the comparison of the policies is what names every missing
// action.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Amazon Web Services", Region: s.set.home, Properties: map[string]string{}}
	if err := s.identify(ctx); err != nil {
		rep.Identity = "unknown"
		rep.Missing = []string{"the credential was not accepted: " + err.Error()}
		return rep, fmt.Errorf("aws_account check: %w", err)
	}
	rep.Reachable, rep.Identity = true, s.arn
	reads := []string{"sts:GetCallerIdentity"}
	accounts, err := s.accountList(ctx)
	if err != nil {
		if !errors.Is(err, connector.ErrDenied) {
			return rep, err
		}
		rep.Missing = append(rep.Missing, "organizations:ListAccounts: denied; use the management account or a delegated administrator")
		rep.ReadProof = strings.Join(reads, "; ")
		return rep, nil
	}
	rep.Properties["accounts"] = fmt.Sprint(len(accounts))
	if len(accounts) > checkAccounts {
		rep.Properties["accounts_not_tried"] = fmt.Sprint(len(accounts) - checkAccounts)
		accounts = accounts[:checkAccounts]
	}
	probe := context.WithValue(ctx, probeKey{}, true)
	missing := map[string]map[string]bool{} // action to accounts
	miss := func(action, account string) {
		if missing[action] == nil {
			missing[action] = map[string]bool{}
		}
		missing[action][account] = true
	}
	for _, a := range accounts {
		if a.state != "" && a.state != "ACTIVE" {
			continue
		}
		regions, rerr := s.regionsOf(probe, a)
		if rerr != nil {
			var e *opError
			if errors.As(rerr, &e) {
				miss(e.action, a.id)
			}
			if len(regions) == 0 {
				continue
			}
		}
		region := s.set.home
		if len(s.set.regions) > 0 {
			region = s.set.regions[0]
		}
		for _, svc := range services {
			l := &lister{s: s, a: a, region: region, add: func(cloudstore.Store) error { return nil }}
			if svc.global {
				l.region = s.set.home
			}
			s.mu.Lock()
			s.denials = map[string]string{}
			s.mu.Unlock()
			err := svc.list(probe, l)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return rep, err
			}
			s.mu.Lock()
			for action := range s.denials {
				miss(action, a.id)
			}
			s.mu.Unlock()
			var e *opError
			if errors.As(err, &e) && e.state != connector.StateDenied {
				rep.Warnings = append(rep.Warnings, svc.name+" in "+region+": "+reason(err))
			}
		}
		ids, err := s.identities(ctx, a)
		if err != nil {
			miss("iam:GetAccountAuthorizationDetails", a.id)
		}
		if a.id == s.own {
			s.compare(&rep, ids, miss)
		}
	}
	reads = append(reads, "the first page of each list in one region of each account tried", "iam:GetAccountAuthorizationDetails")
	rep.ReadProof = strings.Join(reads, "; ")
	actions := make([]string, 0, len(missing))
	for a := range missing {
		actions = append(actions, a)
	}
	slices.Sort(actions)
	for _, a := range actions {
		var accts []string
		for id := range missing[a] {
			accts = append(accts, id)
		}
		slices.Sort(accts)
		line := a + ": not allowed in " + strings.Join(accts, ", ")
		if why := whyNeeded(a); why != "" {
			line += " (statement " + why + ")"
		}
		rep.Missing = append(rep.Missing, line)
	}
	rep.Properties["not_proven"] = "Actions about single stores are tried only where the region has such a store. Service control policies and permission boundaries show only in the calls that were tried."
	return rep, nil
}

// compare holds the identity policies of the caller against the manifest.
func (s *session) compare(rep *connector.CheckReport, ids []identity, miss func(action, account string)) {
	// An assumed role appears as sts:assumed-role/NAME/session.
	parts := strings.SplitN(s.arn, ":", 6)
	if len(parts) != 6 {
		rep.Properties["excess_permissions"] = "unknown: the identity is not an IAM user or role"
		return
	}
	kind, rest, _ := strings.Cut(parts[5], "/")
	name := rest[strings.LastIndexByte(rest, '/')+1:]
	if kind == "assumed-role" {
		kind = "role"
		name, _, _ = strings.Cut(rest, "/")
	}
	var me *identity
	for i := range ids {
		if ids[i].kind == kind && ids[i].name == name {
			me = &ids[i]
		}
	}
	if me == nil {
		rep.Properties["excess_permissions"] = "unknown: the policies of the identity were not returned"
		return
	}
	statements := slices.Clone(me.statements)
	for _, g := range me.groups {
		for _, id := range ids {
			if id.arn == g {
				statements = append(statements, id.statements...)
			}
		}
	}
	excess := map[string]bool{}
	granted := map[string]bool{}
	for _, st := range statements {
		if st.Effect != "Allow" {
			continue
		}
		on := " on " + strings.Join(st.Resources, ",")
		if len(st.NotActions) > 0 {
			excess["everything except "+strings.Join(st.NotActions, ",")+on] = true
		}
		for _, n := range needs {
			for _, a := range n.actions {
				named := slices.ContainsFunc(st.Actions, func(p string) bool { return globFold(p, a) })
				if len(st.NotActions) > 0 {
					named = !slices.ContainsFunc(st.NotActions, func(p string) bool { return globFold(p, a) })
				}
				if named {
					granted[a] = true
				}
			}
		}
		for _, p := range st.Actions {
			switch {
			case strings.ContainsAny(p, "*?"):
				excess[p+on+" (a wildcard, wider than the manifest)"] = true
			case !allowed(p, s.set.org) && !strings.EqualFold(p, "sts:GetCallerIdentity"):
				excess[p+on] = true
			}
		}
	}
	for _, n := range needs {
		if n.orgOnly && !s.set.org {
			continue
		}
		for _, a := range n.actions {
			if !granted[a] && me.problem == "" {
				miss(a, s.own)
			}
		}
	}
	list := make([]string, 0, len(excess))
	for e := range excess {
		list = append(list, e)
	}
	slices.Sort(list)
	if len(list) > maxExcess {
		list = append(list[:maxExcess], fmt.Sprintf("and %d more", len(list)-maxExcess))
	}
	rep.Excess = list
	rep.Properties["excess_permissions"] = "from the identity policies of " + kind + " " + name + "; denials, conditions, boundaries and service control policies are not subtracted"
}

func globFold(pattern, action string) bool {
	return s3.Glob(strings.ToLower(pattern), strings.ToLower(action))
}
