package databricks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	opPrivilege = "privilege"
	opRecipient = "recipient"
)

var securableTypes = []string{"metastore", "catalog", "schema", "table", "volume", "function", "external_location", "storage_credential"}

// changeRef names one privilege of one principal on one object, or one
// recipient of one share.
type changeRef struct {
	Op        string `json:"op"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Principal string `json:"principal"`
	Privilege string `json:"privilege"`
}

func (r changeRef) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

func parseRef(s string) (changeRef, error) {
	var r changeRef
	bad := fmt.Errorf("%w: not a reference of this connector", connector.ErrImpossible)
	if len(s) > 4096 || json.Unmarshal([]byte(s), &r) != nil || r.Name == "" || r.Principal == "" || r.Name == "." || r.Name == ".." || strings.ContainsAny(r.Name, "/\x00") {
		return r, bad
	}
	switch {
	case r.Op == opRecipient && r.Type == "share" && r.Privilege == "SELECT":
	case r.Op == opPrivilege && slices.Contains(securableTypes, r.Type) && codeRE.MatchString(r.Privilege):
	default:
		return r, bad
	}
	return r, nil
}

func (r changeRef) path() string {
	if r.Op == opRecipient {
		return uc + "shares/" + escapePath(r.Name) + "/permissions"
	}
	return uc + "permissions/" + r.Type + "/" + escapePath(r.Name)
}

func (r changeRef) describe(verb, word string) string {
	if r.Op == opRecipient {
		return verb + " SELECT ON SHARE " + quote(r.Name) + " " + word + " RECIPIENT " + quote(r.Principal)
	}
	return verb + " " + strings.ReplaceAll(r.Privilege, "_", " ") + " ON " + strings.ToUpper(strings.ReplaceAll(r.Type, "_", " ")) + " " + qualified(strings.Split(r.Name, ".")...) + " " + word + " " + quote(r.Principal)
}

type changer struct{ s *session }

// OpenChanger opens a session with the service principal for changes. It reads
// and writes grants through the REST API, which needs no warehouse.
func (*conn) OpenChanger(ctx context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if set.changeClient == "" {
		return nil, errors.New("databricks: no service principal for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("databricks: no network policy; refusing to connect")
	}
	set.mode = ModeOAuth
	c, err := newClient(ctx, cfg, set, set.changeClient, "change_client_secret")
	if err != nil {
		return nil, fmt.Errorf("databricks: %w", err)
	}
	return &changer{&session{set: set, c: c}}, nil
}

func (c *changer) Close() error { return c.s.Close() }

// Identity signs in and returns who makes the changes.
func (c *changer) Identity(ctx context.Context) (string, error) {
	var u self
	if err := c.s.c.get(ctx, "/api/2.0/preview/scim/v2/Me", nil, &u); err != nil {
		return "", err
	}
	return "service principal " + u.Name, nil
}

// privileges reads what the principal holds directly on the object.
func (c *changer) privileges(ctx context.Context, r changeRef) ([]string, error) {
	q := paged()
	if r.Op == opPrivilege {
		q.Set("principal", r.Principal)
	}
	var out []string
	err := list(ctx, c.s.c, r.path(), q, "privilege_assignments", func(a assignment) error {
		if strings.EqualFold(a.Principal, r.Principal) {
			out = append(out, a.Privileges...)
		}
		return nil
	})
	slices.Sort(out)
	return slices.Compact(out), err
}

// Inspect says whether the privilege is still held directly on the object, and
// where else the principal holds it.
func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	t := connector.Target{Detail: map[string]string{}}
	r, err := parseRef(ref)
	if err != nil {
		return t, err
	}
	held, err := c.privileges(ctx, r)
	if err != nil {
		return t, err
	}
	t.Text = r.describe("GRANT", "TO")
	t.Statement = r.describe("REVOKE", "FROM")
	t.Version = strings.Join(held, ",")
	t.Applied = !slices.Contains(held, r.Privilege)
	if !t.Applied {
		t.Undo = r.describe("GRANT", "TO")
	}
	if r.Op != opPrivilege {
		return t, nil
	}
	l, err := c.s.effective(ctx, r.Type, r.Name, r.Principal)
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		t.Detail["inherited"] = "whether it is also held through a container is unknown"
		return t, nil
	}
	if err != nil {
		return t, err
	}
	var through []string
	for _, a := range l {
		for _, p := range a.Privileges {
			if p.From != "" && (p.Name == r.Privilege || p.Name == "ALL_PRIVILEGES") {
				through = append(through, p.Name+" on "+strings.ToLower(p.FromType)+" "+p.From)
			}
		}
	}
	slices.Sort(through)
	if len(through) > 0 {
		t.Detail["inherited"] = "also held through " + strings.Join(slices.Compact(through), ", ") + ", which this change does not remove"
		t.Text += ". " + t.Detail["inherited"]
	}
	return t, nil
}

func (c *changer) patch(ctx context.Context, r changeRef, field string) error {
	body := map[string]any{"changes": []map[string]any{{"principal": r.Principal, field: []string{r.Privilege}}}}
	err := c.s.c.call(ctx, http.MethodPatch, r.path(), nil, body, nil)
	var refused *apiError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &refused) && refused.status == http.StatusBadRequest:
		return fmt.Errorf("%w: %w", connector.ErrImpossible, err)
	case errors.As(err, &refused) && refused.status < 500 && refused.status != http.StatusTooManyRequests:
		return err
	}
	return fmt.Errorf("%w: %w", connector.ErrUncertain, err)
}

// Apply looks again and revokes only when what the principal holds on the
// object is as reviewed. The API takes no condition, so a change between these
// two requests is not noticed; the request removes one privilege only.
func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	held, err := c.privileges(ctx, r)
	if err != nil {
		return err
	}
	if !slices.Contains(held, r.Privilege) || strings.Join(held, ",") != expect.Version {
		return connector.ErrConflict
	}
	return c.patch(ctx, r, "remove")
}

// Revert grants the privilege again.
func (c *changer) Revert(ctx context.Context, ref string, _ connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	held, err := c.privileges(ctx, r)
	if err != nil {
		return err
	}
	if slices.Contains(held, r.Privilege) {
		return connector.ErrConflict
	}
	return c.patch(ctx, r, "add")
}
