package gcpproject

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

const (
	everywhere  = "all"
	maxProjects = 2000
	maxFolders  = 2000
	maxFound    = 200_000
)

func accountNode(project string) string { return "gcp:project:" + project }

type project struct {
	id, name string
	parents  []string // "folders/1", "organizations/2", nearest first
	gap      string   // why the parents are not all known
}

type found struct {
	id, kind, account, name string
	bindings                []binding // the policy of the store itself
	unread                  bool      // that policy could not be read
}

type binding struct {
	Role      string   `json:"role"`
	Members   []string `json:"members"`
	Condition *struct {
		Title      string `json:"title"`
		Expression string `json:"expression"`
	} `json:"condition"`
}

type iamPolicy struct {
	Bindings []binding `json:"bindings"`
}

type rmProject struct {
	Name        string `json:"name"`
	Parent      string `json:"parent"`
	ProjectID   string `json:"projectId"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"`
}

var resourceName = func(v, kind string) bool {
	rest, ok := strings.CutPrefix(v, kind+"/")
	return ok && numberPattern.MatchString(rest)
}

// ancestors walks up from a parent to the organisation.
func (s *session) ancestors(ctx context.Context, parent string) (list []string, gap string) {
	for range 12 {
		switch {
		case resourceName(parent, "organizations"):
			return append(list, parent), ""
		case resourceName(parent, "folders"):
			list = append(list, parent)
			var f struct {
				Parent string `json:"parent"`
			}
			if err := s.read(ctx, "resourcemanager.folders.get", http.MethodGet, hostResources, "/v3/"+parent, nil, nil, &f); err != nil {
				return list, "the folders above " + parent + " could not be read"
			}
			parent = f.Parent
		case parent == "":
			return list, ""
		default:
			return list, "a parent was not understood"
		}
	}
	return list, "too many folders above"
}

// projectList returns the projects to read, sorted by ID. A part of the list
// is never returned for the whole.
func (s *session) projectList(ctx context.Context) ([]project, error) {
	s.mu.Lock()
	cached := s.projects
	s.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	var out []project
	if s.set.scope == ScopeProject {
		p := project{id: s.set.id, name: s.set.id}
		var r rmProject
		if err := s.read(ctx, "resourcemanager.projects.get", http.MethodGet, hostResources, "/v3/projects/"+s.set.id, nil, nil, &r); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			p.gap = "the folders and the organisation above the project could not be read"
		} else {
			if r.DisplayName != "" {
				p.name = r.DisplayName
			}
			p.parents, p.gap = s.ancestors(ctx, r.Parent)
		}
		out = []project{p}
	} else {
		root := s.set.scope + "s/" + s.set.id
		above, gap := []string{}, ""
		if s.set.scope == ScopeFolder {
			above, gap = s.ancestors(ctx, root)
			above = above[min(1, len(above)):]
		}
		type node struct {
			name    string
			parents []string
		}
		queue := []node{{root, append([]string{root}, above...)}}
		folders := 0
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			q := url.Values{"parent": {n.name}, "pageSize": {"500"}}
			err := s.list(ctx, "resourcemanager.projects.list", hostResources, "/v3/projects", q, "projects", func(raw json.RawMessage) error {
				var r rmProject
				if json.Unmarshal(raw, &r) != nil || !projectPattern.MatchString(r.ProjectID) {
					return errors.New("gcp_project: a project could not be read")
				}
				if r.State != "" && r.State != "ACTIVE" {
					return nil
				}
				if len(out) >= maxProjects {
					return errors.New("gcp_project: too many projects; use a folder")
				}
				name := r.DisplayName
				if name == "" {
					name = r.ProjectID
				}
				out = append(out, project{id: r.ProjectID, name: name, parents: n.parents, gap: gap})
				return nil
			})
			if err != nil {
				return nil, err
			}
			err = s.list(ctx, "resourcemanager.folders.list", hostResources, "/v3/folders", q, "folders", func(raw json.RawMessage) error {
				var f struct {
					Name string `json:"name"`
				}
				if json.Unmarshal(raw, &f) != nil || !resourceName(f.Name, "folders") {
					return errors.New("gcp_project: a folder could not be read")
				}
				if folders++; folders > maxFolders {
					return errors.New("gcp_project: too many folders")
				}
				queue = append(queue, node{f.Name, append([]string{f.Name}, n.parents...)})
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
	}
	slices.SortFunc(out, func(a, b project) int { return strings.Compare(a.id, b.id) })
	s.mu.Lock()
	s.projects = out
	s.mu.Unlock()
	return out, nil
}

type lister struct {
	s       *session
	project string
	add     func(cloudstore.Store) error
	found   []found
}

func (l *lister) store(st cloudstore.Store, f found) error {
	st.Account = l.project
	// Google encrypts all customer content that it stores.
	st.Encrypted = cloudstore.Yes
	if err := l.add(st); err != nil {
		return err
	}
	f.id, f.kind, f.account, f.name = st.ID, st.Type, l.project, st.Name
	l.found = append(l.found, f)
	return nil
}

func outcome(err error) (connector.ObjectState, string) {
	var e *apiError
	switch {
	case err == nil:
		return connector.StatePresent, ""
	case errors.As(err, &e) && e.state == connector.StateDenied && e.code == "SERVICE_DISABLED":
		return e.state, "the API is not enabled in this project, so datactl cannot say that there is nothing: " + e.permission
	case errors.As(err, &e) && e.state == connector.StateDenied:
		return e.state, "access denied: " + e.permission + " (" + e.code + ")"
	case errors.As(err, &e) && e.state == connector.StateThrottled:
		return e.state, "Google kept refusing for load: " + e.permission + "; the next scan tries again"
	case errors.As(err, &e):
		return e.state, "could not be listed: " + e.permission + " (" + e.code + ")"
	}
	return connector.StateUnreadable, "could not be listed completely"
}

// errNoRegion says that Vertex AI was not read because no region is named.
var errNoRegion = &apiError{permission: "aiplatform.datasets.list", code: "no Vertex AI region is named in the settings", state: connector.StateUnreadable}

func blindOnly(err error) bool {
	var e *apiError
	return errors.As(err, &e) && (e == errNoRegion || e.code == "SERVICE_DISABLED")
}

func (s *session) parallel() int {
	if n := s.cfg.Budget.MaxConcurrency; n > 0 {
		return n
	}
	return defaultParallel
}

func (s *session) gap(what string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.unlisted) < 20 {
		s.unlisted = append(s.unlisted, what)
	}
}

// Discover implements connector.Session.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	s.mu.Lock()
	s.found, s.complete, s.unlisted = nil, false, nil
	s.mu.Unlock()
	if _, err := s.signIn(ctx); err != nil {
		return err
	}
	projects, err := s.projectList(ctx)
	if err != nil {
		return err
	}
	var units []cloudstore.Unit
	listers := make(chan *lister, len(projects)*len(services))
	for _, p := range projects {
		if !scope.MayContain(p.id) {
			continue
		}
		if err := emit(connector.Object{Ref: connector.Ref{Account: p.id, ID: accountNode(p.id), Path: p.id, Namespace: p.id}, Kind: cloudstore.KindAccount,
			Name: p.name, State: connector.StatePresent, Attributes: map[string]string{cloudstore.AttrProvider: "gcp", cloudstore.AttrAccount: p.id}}); err != nil {
			return err
		}
		for _, svc := range services {
			u := cloudstore.Unit{Account: p.id, Region: everywhere, Service: svc.name}
			if !scope.MayContain(u.Key()) {
				continue
			}
			u.List = func(ctx context.Context, add func(cloudstore.Store) error) error {
				l := &lister{s: s, project: p.id, add: add}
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
		// An API that is not enabled and regions that nobody named stay blind
		// spots, but they do not make every collection of permissions
		// incomplete: most projects have most APIs off.
		if r.Err != nil && !blindOnly(r.Err) {
			s.gap(u.Key() + " was not listed completely")
		}
		node := "gcp:" + u.Account + ":" + u.Service
		if err := emit(connector.Object{Ref: connector.Ref{Account: u.Account, ID: node, Path: u.Key(), Namespace: u.Account}, Parent: accountNode(u.Account),
			Kind: cloudstore.KindService, Name: u.Service, State: state, StateNote: note, Attributes: map[string]string{cloudstore.AttrProvider: "gcp"}}); err != nil {
			return err
		}
		for _, st := range r.Stores {
			p := u.Key() + "/" + st.Name
			if ok, _ := scope.Match(p); !ok {
				continue
			}
			if err := emit(st.Object("gcp", node, p)); err != nil {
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
