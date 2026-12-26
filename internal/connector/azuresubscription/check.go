package azuresubscription

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

const (
	checkSubscriptions = 5
	maxExcess          = 100
)

// Check reads the first page of each list, and compares the roles of the
// identity with the manifest.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Microsoft Azure", Properties: map[string]string{}}
	object, application, err := s.claims(ctx)
	if err != nil {
		rep.Identity, rep.Missing = "unknown", []string{"the credential was not accepted: " + s.signInError(err)}
		return rep, fmt.Errorf("azure_subscription check: %s: %w", s.signInError(err), connector.ErrDenied)
	}
	rep.Reachable = true
	switch {
	case application != "":
		rep.Identity = "application " + application + " (object " + object + ")"
	case object != "":
		rep.Identity = "object " + object
	default:
		rep.Identity = "unknown: the token names nobody"
	}
	subs, err := s.subscriptions(ctx)
	if err != nil {
		if !errors.Is(err, connector.ErrDenied) {
			return rep, err
		}
		rep.Missing = []string{"Microsoft.Management/managementGroups/descendants/read: denied on the management group"}
		return rep, nil
	}
	rep.Properties["subscriptions"] = fmt.Sprint(len(subs))
	if len(subs) > checkSubscriptions {
		rep.Properties["subscriptions_not_tried"] = fmt.Sprint(len(subs) - checkSubscriptions)
		subs = subs[:checkSubscriptions]
	}
	probe := context.WithValue(ctx, probeKey{}, true)
	missing, excess := map[string]map[string]bool{}, map[string]bool{}
	miss := func(action, sub string) {
		if missing[action] == nil {
			missing[action] = map[string]bool{}
		}
		missing[action][sub] = true
	}
	for _, sub := range subs {
		s.mu.Lock()
		s.denials = map[string]bool{}
		s.mu.Unlock()
		for _, svc := range services {
			err := svc.list(probe, &lister{s: s, sub: sub.id, add: func(cloudstore.Store) error { return nil }})
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return rep, err
			}
			var e *apiError
			switch {
			case errors.As(err, &e) && e.state == connector.StateOff:
				rep.Warnings = append(rep.Warnings, "the resource provider of "+svc.name+" is not registered; stores left behind there cannot be seen")
			case errors.As(err, &e) && e.state != connector.StateDenied:
				rep.Warnings = append(rep.Warnings, svc.name+": "+reason(err))
			}
		}
		a, aerr := s.authorizations(ctx, sub.id)
		s.mu.Lock()
		for action := range s.denials {
			miss(action, sub.id)
		}
		s.mu.Unlock()
		if aerr != nil || object == "" {
			continue
		}
		s.compare(a, object, sub.id, miss, excess)
	}
	rep.ReadProof = "GET of the first page of each list in each subscription tried, and of its role assignments"
	actions := make([]string, 0, len(missing))
	for a := range missing {
		actions = append(actions, a)
	}
	slices.Sort(actions)
	for _, a := range actions {
		var in []string
		for sub := range missing[a] {
			in = append(in, sub)
		}
		slices.Sort(in)
		rep.Missing = append(rep.Missing, a+": not allowed in subscription "+strings.Join(in, ", "))
	}
	for e := range excess {
		rep.Excess = append(rep.Excess, e)
	}
	slices.Sort(rep.Excess)
	if len(rep.Excess) > maxExcess {
		rep.Excess = append(rep.Excess[:maxExcess], fmt.Sprintf("and %d more", len(rep.Excess)-maxExcess))
	}
	rep.Properties["excess_permissions"] = "from the role assignments made to the identity itself; assignments to its groups and deny assignments are not counted"
	return rep, nil
}

// signInError words a failed sign-in without the text of the token service,
// which can quote what was sent.
func (s *session) signInError(err error) string {
	var t interface{ Error() string }
	if errors.As(err, &t) && strings.HasPrefix(err.Error(), "token service refused") {
		return err.Error()
	}
	return "no token could be got"
}

// compare holds the roles of the identity against the manifest.
func (s *session) compare(a authorizations, object, sub string, miss func(string, string), excess map[string]bool) {
	var mine []permission
	for _, x := range a.assignments {
		if !strings.EqualFold(x.Properties.PrincipalID, object) {
			continue
		}
		d, ok := a.definitions[lastPart(x.Properties.Role)]
		if !ok {
			return
		}
		mine = append(mine, d.permissions...)
		for _, p := range d.permissions {
			for _, action := range p.Actions {
				if strings.Contains(action, "*") {
					excess[action+" through the role "+d.name+" (a wildcard, wider than the manifest)"] = true
				} else if !inManifest(action) {
					excess[action+" through the role "+d.name] = true
				}
			}
			for _, action := range p.DataActions {
				excess["data action "+action+" through the role "+d.name] = true
			}
		}
	}
	if len(mine) == 0 {
		return // the roles may come from a group
	}
	for _, n := range needs {
		if n.optional && s.set.scope == ScopeSubscription && n.operation == "discover" {
			continue
		}
		for _, action := range n.actions {
			if strings.HasPrefix(action, "Microsoft.Management/") {
				continue // checked by listing the subscriptions
			}
			if !slices.ContainsFunc(mine, func(p permission) bool { return p.gives(operation{name: action}) }) {
				miss(action, sub)
			}
		}
	}
}
