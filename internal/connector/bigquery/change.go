package bigquery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	opBinding = "remove_member"
	opEntry   = "remove_dataset_entry"

	levelProject = "project"
	levelDataset = "dataset"
	levelTable   = "table"
)

type changeRef struct {
	V         int        `json:"v"`
	Op        string     `json:"op"`
	Level     string     `json:"level"`
	Dataset   string     `json:"dataset,omitempty"`
	Table     string     `json:"table,omitempty"`
	Role      string     `json:"role,omitempty"`
	Member    string     `json:"member,omitempty"`
	Condition *condition `json:"condition,omitempty"`
	Entry     string     `json:"entry,omitempty"` // canonical JSON of the dataset entry
}

func (r changeRef) String() string {
	r.V = 1
	b, _ := json.Marshal(r)
	return string(b)
}

func parseRef(s string) (changeRef, error) {
	var r changeRef
	bad := fmt.Errorf("%w: this change reference is not one of this connector", connector.ErrImpossible)
	if len(s) > 4000 || json.Unmarshal([]byte(s), &r) != nil || r.V != 1 {
		return r, bad
	}
	switch {
	case r.Op == opBinding && r.Role != "" && r.Member != "":
		if r.Level == levelProject && r.Dataset == "" && r.Table == "" || r.Level == levelTable && datasetID.MatchString(r.Dataset) && r.Table != "" && !strings.ContainsAny(r.Table, "/?#") {
			return r, nil
		}
	case r.Op == opEntry && r.Level == levelDataset && datasetID.MatchString(r.Dataset) && canonical(json.RawMessage(r.Entry)) == r.Entry && r.Entry != "":
		return r, nil
	}
	return r, bad
}

type changer struct{ s *session }

// OpenChanger opens a session with the service account for changes.
func (*conn) OpenChanger(_ context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if set.changeUser == "" {
		return nil, errors.New("bigquery: no service account for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("bigquery: no network policy; refusing to connect")
	}
	return &changer{newSession(cfg, set, true)}, nil
}

func (c *changer) Close() error { return c.s.Close() }

// Identity is the account of the key, which must be the one that was
// configured and must not be the one that scans.
func (c *changer) Identity(ctx context.Context) (string, error) {
	who := strings.TrimPrefix(c.s.auth.Who(ctx), "service account ")
	if who != c.s.set.changeUser {
		return "", errors.New("bigquery: the key for changes does not belong to the service account that change_user names")
	}
	if c.s.set.mode == ModeServiceAccountKey {
		scan := newSession(c.s.cfg, c.s.set, false)
		defer func() { _ = scan.Close() }()
		if strings.TrimPrefix(scan.auth.Who(ctx), "service account ") == who {
			return "", errors.New("bigquery: changes need a service account of their own, not the one that scans")
		}
	}
	return who, nil
}

func sameCondition(a, b *condition) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// state is what is live: the policy or dataset with its ETag, and whether the
// member or entry is in it.
type live struct {
	present bool
	policy  policy
	etag    string
	access  []json.RawMessage
}

func (c *changer) read(ctx context.Context, r changeRef) (live, error) {
	var l live
	if r.Op == opEntry {
		j, err := c.s.dataset(ctx, r.Dataset)
		if err != nil {
			return l, err
		}
		if j.Etag == "" {
			return l, errors.New("bigquery: the dataset came without an ETag")
		}
		l.etag, l.access = j.Etag, j.Access
		l.present = slices.ContainsFunc(j.Access, func(a json.RawMessage) bool { return canonical(a) == r.Entry })
		return l, nil
	}
	var err error
	if r.Level == levelTable {
		l.policy, err = c.s.tablePolicy(ctx, r.Dataset, r.Table)
	} else {
		l.policy, err = c.s.resourcePolicy(ctx, "projects/"+c.s.set.project)
	}
	if err != nil {
		return l, err
	}
	for _, b := range l.policy.Bindings {
		if b.Role == r.Role && sameCondition(b.Condition, r.Condition) && slices.Contains(b.Members, r.Member) {
			l.present = true
		}
	}
	return l, nil
}

func (r changeRef) where(project string) string {
	switch r.Level {
	case levelTable:
		return "table " + project + "." + r.Dataset + "." + r.Table
	case levelDataset:
		return "dataset " + project + "." + r.Dataset
	}
	return "project " + project
}

func (r changeRef) target(project string, l live) connector.Target {
	t := connector.Target{Applied: !l.present, Detail: map[string]string{}}
	what := r.Member + " in role " + r.Role
	if r.Op == opEntry {
		what = "the entry " + r.Entry
		t.Statement = "datasets.patch of " + r.where(project) + " with If-Match: remove " + what
		t.Undo = "datasets.patch of " + r.where(project) + " with If-Match: add " + what
	} else {
		if r.Condition != nil {
			what += " with the condition " + r.Condition.Title
		}
		t.Statement = "setIamPolicy of " + r.where(project) + " with its etag: remove " + what
		t.Undo = "setIamPolicy of " + r.where(project) + " with its etag: add " + what
	}
	t.Text = what + " on " + r.where(project)
	if l.present {
		// The ETag changes with every edit of the whole policy. The version is
		// only about this member, and the ETag guards the write.
		t.Version = "present"
	} else {
		t.Undo = ""
	}
	return t
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	r, err := parseRef(ref)
	if err != nil {
		return connector.Target{}, err
	}
	l, err := c.read(ctx, r)
	if err != nil {
		return connector.Target{}, err
	}
	return r.target(c.s.set.project, l), nil
}

// write stores the changed policy or access list, only if nothing changed
// since it was read, and reads it again.
func (c *changer) write(ctx context.Context, r changeRef, l live, add bool) error {
	var err error
	if r.Op == opEntry {
		access := slices.DeleteFunc(slices.Clone(l.access), func(a json.RawMessage) bool { return canonical(a) == r.Entry })
		if add {
			access = append(access, json.RawMessage(r.Entry))
		}
		err = c.s.do(ctx, call{method: http.MethodPatch, base: c.s.set.api, path: c.s.datasetPath(r.Dataset), query: url.Values{"accessPolicyVersion": {"3"}},
			header: http.Header{"If-Match": {l.etag}}, body: map[string]any{"access": access}}, nil)
	} else {
		p := l.policy
		var out []binding
		done := false
		for _, b := range p.Bindings {
			if b.Role == r.Role && sameCondition(b.Condition, r.Condition) {
				b.Members = slices.DeleteFunc(slices.Clone(b.Members), func(m string) bool { return m == r.Member })
				if add && !done {
					b.Members, done = append(b.Members, r.Member), true
				}
				if len(b.Members) == 0 {
					continue // the service refuses a binding without members
				}
			}
			out = append(out, b)
		}
		if add && !done {
			out = append(out, binding{Role: r.Role, Members: []string{r.Member}, Condition: r.Condition})
		}
		p.Bindings = out
		body := map[string]any{"policy": p}
		if r.Level == levelTable {
			err = c.s.do(ctx, call{method: http.MethodPost, base: c.s.set.api, path: c.s.tablePath(r.Dataset, r.Table) + ":setIamPolicy", body: body}, nil)
		} else {
			err = c.s.do(ctx, call{method: http.MethodPost, base: c.s.set.crm, path: resourcePath("projects/"+c.s.set.project) + ":setIamPolicy", body: body}, nil)
		}
	}
	var refused *apiError
	switch {
	case errors.Is(err, connector.ErrConflict):
		return connector.ErrConflict
	case errors.As(err, &refused) && refused.status == http.StatusBadRequest:
		// For example the last owner of a dataset.
		return fmt.Errorf("%w: %w", connector.ErrImpossible, err)
	case errors.As(err, &refused) && refused.status < 500:
		return err
	case err != nil:
		return fmt.Errorf("%w: %w", connector.ErrUncertain, err)
	}
	after, err := c.read(ctx, r)
	if err != nil {
		return fmt.Errorf("%w: %w", connector.ErrUncertain, err)
	}
	if after.present != add {
		return fmt.Errorf("%w: the service accepted the change and does not show it", connector.ErrUncertain)
	}
	return nil
}

func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	l, err := c.read(ctx, r)
	if err != nil {
		return err
	}
	if !l.present || r.target(c.s.set.project, l).Version != expect.Version {
		return connector.ErrConflict
	}
	return c.write(ctx, r, l, false)
}

func (c *changer) Revert(ctx context.Context, ref string, _ connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	l, err := c.read(ctx, r)
	if err != nil {
		return err
	}
	if l.present {
		return connector.ErrConflict
	}
	return c.write(ctx, r, l, true)
}
