package bigquery

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

type condition struct {
	Title      string `json:"title,omitempty"`
	Expression string `json:"expression,omitempty"`
}

type binding struct {
	Role      string     `json:"role"`
	Members   []string   `json:"members,omitempty"`
	Condition *condition `json:"condition,omitempty"`
}

// policy is an IAM policy. Everything besides the bindings is kept as it came,
// so that writing it back changes only the bindings.
type policy struct {
	Bindings []binding
	rest     map[string]json.RawMessage
}

func (p *policy) UnmarshalJSON(b []byte) error {
	p.rest = map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &p.rest); err != nil {
		return err
	}
	if raw, ok := p.rest["bindings"]; ok {
		return json.Unmarshal(raw, &p.Bindings)
	}
	return nil
}

func (p policy) MarshalJSON() ([]byte, error) {
	out := map[string]any{}
	for k, v := range p.rest {
		out[k] = v
	}
	out["bindings"], out["version"] = p.Bindings, 3
	return json.Marshal(out)
}

var policyRequest = map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}}

// resourcePath escapes a resource name of Resource Manager, such as
// folders/123.
func resourcePath(name string) string {
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return "/v3/" + strings.Join(parts, "/")
}

func (s *session) resourcePolicy(ctx context.Context, name string) (policy, error) {
	var p policy
	err := s.do(ctx, call{method: http.MethodPost, base: s.set.crm, path: resourcePath(name) + ":getIamPolicy", body: policyRequest}, &p)
	return p, err
}

func (s *session) tablePolicy(ctx context.Context, d, t string) (policy, error) {
	var p policy
	err := s.do(ctx, call{method: http.MethodPost, base: s.set.api, path: s.tablePath(d, t) + ":getIamPolicy", body: policyRequest}, &p)
	return p, err
}

type rolePermissions struct {
	known   bool
	actions []string
}

// rights of a role, from the permissions that IAM says it holds.
func actionsOf(permissions []string) []string {
	var out []string
	add := func(a string, of ...string) {
		if slices.ContainsFunc(of, func(p string) bool { return slices.Contains(permissions, p) }) {
			out = append(out, a)
		}
	}
	add("read", "bigquery.tables.getData")
	add("write", "bigquery.tables.updateData")
	add("delete", "bigquery.tables.delete", "bigquery.datasets.delete")
	add("admin", "bigquery.datasets.update", "bigquery.datasets.setIamPolicy", "bigquery.tables.setIamPolicy", "resourcemanager.projects.setIamPolicy")
	add("share", "bigquery.datasets.setIamPolicy", "bigquery.tables.setIamPolicy", "resourcemanager.projects.setIamPolicy")
	add("list", "bigquery.tables.list")
	return out
}

var errRole = errors.New("bigquery: unreadable role name")

// role reads what a role allows with roles.get, for predefined and custom
// roles alike. A role that cannot be read is unknown, never harmless.
func (s *session) role(ctx context.Context, name string) (rolePermissions, error) {
	s.mu.Lock()
	r, ok := s.roles[name]
	s.mu.Unlock()
	if ok {
		return r, nil
	}
	parts := strings.Split(name, "/")
	predefined := len(parts) == 2 && parts[0] == "roles"
	custom := len(parts) == 4 && (parts[0] == "projects" || parts[0] == "organizations") && parts[2] == "roles"
	if !predefined && !custom || slices.Contains(parts, "..") || slices.Contains(parts, "") {
		return rolePermissions{}, errRole
	}
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	var out struct {
		Permissions []string `json:"includedPermissions"`
	}
	err := s.do(ctx, call{method: http.MethodGet, base: s.set.iam, path: "/v1/" + strings.Join(parts, "/"), scope: scopeRoles}, &out)
	switch {
	case errors.Is(err, connector.ErrDenied), errors.Is(err, connector.ErrNotFound):
	case err != nil:
		return rolePermissions{}, err
	default:
		r = rolePermissions{known: true, actions: actionsOf(out.Permissions)}
	}
	s.mu.Lock()
	s.roles[name] = r
	s.mu.Unlock()
	return r, nil
}

// entry is one entry of the access list of a dataset.
type entry struct {
	Role         string    `json:"role,omitempty"`
	UserByEmail  string    `json:"userByEmail,omitempty"`
	GroupByEmail string    `json:"groupByEmail,omitempty"`
	Domain       string    `json:"domain,omitempty"`
	SpecialGroup string    `json:"specialGroup,omitempty"`
	IamMember    string    `json:"iamMember,omitempty"`
	View         *tableRef `json:"view,omitempty"`
	Routine      *struct {
		ProjectID string `json:"projectId"`
		DatasetID string `json:"datasetId"`
		RoutineID string `json:"routineId"`
	} `json:"routine,omitempty"`
	Dataset *struct {
		// The reference page leaves the fields of this entry out. The guide on
		// authorised datasets writes them with underscores; the API writes the
		// names of other references in camel case. Both are read.
		Dataset *struct {
			ProjectID  string `json:"projectId"`
			DatasetID  string `json:"datasetId"`
			ProjectID2 string `json:"project_id"`
			DatasetID2 string `json:"dataset_id"`
		} `json:"dataset"`
	} `json:"dataset,omitempty"`
	Condition *condition `json:"condition,omitempty"`
}

// The roles that the basic names of a dataset entry stand for
// (access-control-basic-roles).
var datasetRoles = map[string]string{"READER": "roles/bigquery.dataViewer", "WRITER": "roles/bigquery.dataEditor", "OWNER": "roles/bigquery.dataOwner"}

func emailMember(email string) string {
	if strings.HasSuffix(email, ".gserviceaccount.com") {
		return "serviceAccount:" + email
	}
	return "user:" + email
}

// member is the IAM member that an entry names, or "" for a view, routine or
// authorised dataset.
func (e entry) member() string {
	switch {
	case e.UserByEmail != "":
		return emailMember(e.UserByEmail)
	case e.GroupByEmail != "":
		return "group:" + e.GroupByEmail
	case e.Domain != "":
		return "domain:" + e.Domain
	case e.IamMember != "":
		return e.IamMember
	case e.SpecialGroup == "allAuthenticatedUsers":
		return "allAuthenticatedUsers"
	case e.SpecialGroup != "":
		return "special:" + e.SpecialGroup
	}
	return ""
}

// canonical is the form in which two entries are compared: the same fields and
// values, in any order.
func canonical(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}
