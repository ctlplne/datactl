package azuresubscription

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

const (
	everywhere = "all" // Azure lists a service for a whole subscription
	maxSubs    = 1000
	maxFound   = 200_000
)

func accountNode(sub string) string { return "azure:subscription:" + sub }

type found struct {
	id, kind, account, group, name string
	rbacVault                      bool
	policies                       []vaultPolicy
}

type subscription struct{ id, name string }

// subscriptions returns the subscriptions to read, sorted by ID.
func (s *session) subscriptions(ctx context.Context) ([]subscription, error) {
	if s.set.scope == ScopeSubscription {
		return []subscription{{id: s.set.subscription}}, nil
	}
	var out []subscription
	err := s.list(ctx, "Microsoft.Management/managementGroups/descendants/read",
		"/providers/Microsoft.Management/managementGroups/"+url.PathEscape(s.set.group)+"/descendants", url.Values{"api-version": {"2020-05-01"}},
		func(raw json.RawMessage) error {
			var x struct {
				Name       string `json:"name"`
				Type       string `json:"type"`
				Properties struct {
					DisplayName string `json:"displayName"`
				} `json:"properties"`
			}
			if err := json.Unmarshal(raw, &x); err != nil {
				return errors.New("azure_subscription: a descendant could not be read")
			}
			if !strings.HasSuffix(strings.ToLower(x.Type), "/subscriptions") || !guid.MatchString(x.Name) {
				return nil
			}
			if len(out) >= maxSubs {
				return errors.New("azure_subscription: more than 1000 subscriptions; use a smaller management group")
			}
			out = append(out, subscription{id: strings.ToLower(x.Name), name: x.Properties.DisplayName})
			return nil
		})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b subscription) int { return strings.Compare(a.id, b.id) })
	return out, nil
}

// lister collects the stores of one service of one subscription.
type lister struct {
	s     *session
	sub   string
	add   func(cloudstore.Store) error
	found []found
}

func (l *lister) store(st cloudstore.Store, f found) error {
	st.Account = l.sub
	if err := l.add(st); err != nil {
		return err
	}
	f.id, f.kind, f.account, f.name, f.group = st.ID, st.Type, l.sub, st.Name, resourceGroup(st.ID)
	l.found = append(l.found, f)
	return nil
}

func resourceGroup(id string) string {
	parts := strings.Split(id, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "resourceGroups") {
			return strings.ToLower(parts[i+1])
		}
	}
	return ""
}

func outcome(err error) (connector.ObjectState, string) {
	var e *apiError
	switch {
	case err == nil:
		return connector.StatePresent, ""
	case errors.As(err, &e) && e.state == connector.StateDenied:
		return e.state, "access denied: " + e.action + " (" + e.code + ")"
	case errors.As(err, &e) && e.state == connector.StateOff:
		return e.state, "the resource provider is not registered for this subscription: " + e.action
	case errors.As(err, &e) && e.state == connector.StateThrottled:
		return e.state, "Azure kept refusing for load: " + e.action + "; the next scan tries again"
	case errors.As(err, &e):
		return e.state, "could not be listed: " + e.action + " (" + e.code + ")"
	}
	return connector.StateUnreadable, "could not be listed completely"
}

func (s *session) parallel() int {
	if n := s.cfg.Budget.MaxConcurrency; n > 0 {
		return n
	}
	return defaultParallel
}

// Discover implements connector.Session: the subscriptions, then for each
// service of each subscription the node of its list and the stores in it.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	s.mu.Lock()
	s.found, s.complete, s.unlisted = nil, false, cloudstore.Gaps{}
	s.mu.Unlock()
	// A credential that is refused fails the scan before anything is stored.
	if _, err := s.token.Token(ctx); err != nil {
		_, err = s.get(ctx, "sign-in", "https://"+managementHost+"/")
		return err
	}
	subs, err := s.subscriptions(ctx)
	if err != nil {
		return err
	}
	var units []cloudstore.Unit
	listers := make(chan *lister, len(subs)*len(services))
	for _, sub := range subs {
		if !scope.MayContain(sub.id) {
			continue
		}
		name := sub.name
		if name == "" {
			name = sub.id
		}
		if err := emit(connector.Object{Ref: connector.Ref{Account: sub.id, ID: accountNode(sub.id), Path: sub.id, Namespace: sub.id}, Kind: cloudstore.KindAccount,
			Name: name, State: connector.StatePresent, Attributes: map[string]string{cloudstore.AttrProvider: "azure", cloudstore.AttrAccount: sub.id}}); err != nil {
			return err
		}
		for _, svc := range services {
			u := cloudstore.Unit{Account: sub.id, Region: everywhere, Service: svc.name}
			if !scope.MayContain(u.Key()) {
				continue
			}
			u.List = func(ctx context.Context, add func(cloudstore.Store) error) error {
				l := &lister{s: s, sub: sub.id, add: add}
				err := svc.list(ctx, l)
				listers <- l
				return err
			}
			units = append(units, u)
		}
	}
	err = cloudstore.Run(ctx, units, s.parallel(), cursor, func(r cloudstore.Result) error {
		u := r.Unit
		if errors.Is(r.Err, context.Canceled) || errors.Is(r.Err, context.DeadlineExceeded) {
			return r.Err
		}
		state, note := outcome(r.Err)
		node := "azure:" + u.Account + ":" + u.Service
		if r.Err != nil {
			s.mu.Lock()
			if state == connector.StateOff {
				s.unlisted.Off(node, note)
			} else {
				s.unlisted.Object(node, note)
			}
			s.mu.Unlock()
		}
		if err := emit(connector.Object{Ref: connector.Ref{Account: u.Account, ID: node, Path: u.Key(), Namespace: u.Account}, Parent: accountNode(u.Account),
			Kind: cloudstore.KindService, Name: u.Service, State: state, StateNote: note, Attributes: map[string]string{cloudstore.AttrProvider: "azure"}}); err != nil {
			return err
		}
		for _, st := range r.Stores {
			p := u.Key() + "/" + st.Name
			if ok, _ := scope.Match(p); !ok {
				continue
			}
			if err := emit(st.Object("azure", node, p)); err != nil {
				return err
			}
		}
		return checkpoint(u.Key())
	})
	if err != nil {
		return err
	}
	close(listers)
	s.mu.Lock()
	defer s.mu.Unlock()
	for l := range listers {
		if len(s.found)+len(l.found) <= maxFound {
			s.found = append(s.found, l.found...)
		}
	}
	s.complete = cursor == ""
	return nil
}

// Estimate implements connector.Session.
func (s *session) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}
