package gcpproject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

const (
	maxGrants = 500_000
	maxRoles  = 5000
)

// The permissions that reach the data of each kind of store or change its
// protection, with what they amount to.
func permissions(groups ...string) map[string][]string {
	out := map[string][]string{}
	for i := 0; i+1 < len(groups); i += 2 {
		for _, p := range strings.Fields(groups[i+1]) {
			out[p] = strings.Fields(groups[i])
		}
	}
	return out
}

var storePermissions = map[string]map[string][]string{
	"gcs_bucket": permissions("read", "storage.objects.get", "write", "storage.objects.create storage.objects.update", "delete", "storage.objects.delete storage.buckets.delete",
		"admin", "storage.buckets.setIamPolicy storage.buckets.update storage.objects.setIamPolicy", "list", "storage.objects.list storage.buckets.get"),
	"cloudsql_instance": permissions("read write", "cloudsql.instances.connect", "read", "cloudsql.instances.export cloudsql.backupRuns.get",
		"admin", "cloudsql.instances.update cloudsql.users.create cloudsql.users.update", "delete", "cloudsql.instances.delete", "list", "cloudsql.instances.get"),
	"bigquery_dataset": permissions("read", "bigquery.tables.getData bigquery.tables.export", "write", "bigquery.tables.updateData bigquery.tables.create",
		"delete", "bigquery.tables.delete bigquery.datasets.delete", "admin", "bigquery.datasets.update bigquery.datasets.setIamPolicy", "list", "bigquery.tables.list bigquery.datasets.get"),
	"spanner_database": permissions("read", "spanner.databases.read spanner.databases.select", "write", "spanner.databases.write",
		"delete", "spanner.databases.drop", "admin", "spanner.databases.setIamPolicy spanner.databases.updateDdl", "list", "spanner.databases.get"),
	"firestore_database": permissions("read", "datastore.entities.get datastore.entities.list", "write", "datastore.entities.create datastore.entities.update",
		"delete", "datastore.entities.delete", "admin", "datastore.databases.update", "list", "datastore.databases.get"),
	"bigtable_instance": permissions("read", "bigtable.tables.readRows", "write", "bigtable.tables.mutateRows", "delete", "bigtable.tables.delete bigtable.instances.delete",
		"admin", "bigtable.instances.setIamPolicy bigtable.instances.update", "list", "bigtable.instances.get"),
	"pubsub_topic": permissions("read", "pubsub.topics.attachSubscription", "write", "pubsub.topics.publish", "delete", "pubsub.topics.delete",
		"admin", "pubsub.topics.setIamPolicy pubsub.topics.update", "list", "pubsub.topics.get"),
	"pubsub_subscription": permissions("read", "pubsub.subscriptions.consume", "delete", "pubsub.subscriptions.delete",
		"admin", "pubsub.subscriptions.setIamPolicy pubsub.subscriptions.update", "list", "pubsub.subscriptions.get"),
	"filestore_instance": permissions("admin", "file.instances.update", "delete", "file.instances.delete", "read", "file.backups.create", "list", "file.instances.get"),
	"persistent_disk": permissions("read", "compute.disks.useReadOnly compute.disks.createSnapshot", "read write", "compute.disks.use",
		"admin", "compute.disks.setIamPolicy compute.disks.update", "delete", "compute.disks.delete", "list", "compute.disks.get"),
	"memorystore_redis":         permissions("read write", "redis.instances.getAuthString", "admin", "redis.instances.update", "delete", "redis.instances.delete", "list", "redis.instances.get"),
	"memorystore_redis_cluster": permissions("read write", "redis.clusters.connect", "admin", "redis.clusters.update", "delete", "redis.clusters.delete", "list", "redis.clusters.get"),
	"memorystore_valkey":        permissions("read write", "memorystore.instances.connect", "admin", "memorystore.instances.update", "delete", "memorystore.instances.delete", "list", "memorystore.instances.get"),
	"alloydb_cluster":           permissions("read write", "alloydb.instances.connect", "read", "alloydb.clusters.export", "admin", "alloydb.clusters.update alloydb.users.create", "delete", "alloydb.clusters.delete", "list", "alloydb.clusters.get"),
	"disk_snapshot":             permissions("read", "compute.snapshots.useReadOnly", "admin", "compute.snapshots.setIamPolicy", "delete", "compute.snapshots.delete", "list", "compute.snapshots.get"),
	"vertex_dataset": permissions("read", "aiplatform.datasets.export", "write", "aiplatform.datasets.import", "admin", "aiplatform.datasets.update",
		"delete", "aiplatform.datasets.delete", "list", "aiplatform.datasets.get"),
}

func classesOf(kind string, held map[string]bool) []string {
	var out []string
	for p, classes := range storePermissions[kind] {
		if !held[p] {
			continue
		}
		for _, c := range classes {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	slices.Sort(out)
	return out
}

var roleName = regexp.MustCompile(`^(roles|projects/[a-z0-9.:-]{4,80}/roles|organizations/[0-9]{5,25}/roles)/[A-Za-z0-9_.]{1,128}$`)

type collector struct {
	s      *session
	emit   func(connector.AccessFact) error
	seen   map[string]bool
	roles  map[string]map[string]bool // nil: could not be read
	grants int
	gaps   cloudstore.Gaps
}

var errGrantLimit = errors.New("gcp_project: too many permission facts")

// role returns the permissions of a role. known is false when they could not be
// read: then what rests on the role is not known.
func (c *collector) role(ctx context.Context, name string) (held map[string]bool, known bool, err error) {
	if p, ok := c.roles[name]; ok {
		return p, p != nil, nil
	}
	if !roleName.MatchString(name) || len(c.roles) >= maxRoles {
		return nil, false, nil
	}
	var r struct {
		Permissions []string `json:"includedPermissions"`
		Deleted     bool     `json:"deleted"`
	}
	if err := c.s.read(ctx, "iam.roles.get", http.MethodGet, hostIAM, "/v1/"+name, nil, nil, &r); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, false, err
		}
		c.roles[name] = nil
		return nil, false, nil
	}
	held = map[string]bool{}
	if !r.Deleted {
		for _, p := range r.Permissions {
			held[p] = true
		}
	}
	c.roles[name] = held
	return held, true, nil
}

// member emits the principal that a policy names and returns its ID, or "" for
// one that no longer exists.
func (c *collector) member(m string) (string, error) {
	kind, name, _ := strings.Cut(m, ":")
	attrs := map[string]string{}
	var k string
	switch {
	case m == "allUsers":
		k, name = "anonymous", "Anyone, including unauthenticated callers"
	case m == "allAuthenticatedUsers":
		k, name = "everyone", "Anyone with a Google account"
	case kind == "user":
		k, attrs["email"] = "user", name
	case kind == "serviceAccount":
		k = "service"
	case kind == "deleted":
		return "", nil
	case name == "":
		k, name, attrs["members"] = "external", m, connector.MembersUnknown
	default:
		// Groups, domains, the owners and editors of a project and the sets of
		// workload identity pools.
		k, attrs["members"] = "group", connector.MembersUnknown
		name = kind + " " + name
	}
	id := "gcp:" + m
	if c.seen[id] {
		return id, nil
	}
	c.seen[id] = true
	email := attrs["email"]
	delete(attrs, "email")
	return id, c.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: id, Path: name}, Kind: k, Name: name, Email: email, Attributes: attrs}})
}

func joined(notes ...string) string {
	notes = slices.DeleteFunc(notes, func(n string) bool { return n == "" })
	slices.Sort(notes)
	return strings.Join(slices.Compact(notes), "; ")
}

func (c *collector) grant(g connector.Grant) error {
	if c.grants++; c.grants > maxGrants {
		return errGrantLimit
	}
	return c.emit(connector.AccessFact{Grant: &g})
}

func condition(b binding) string {
	if b.Condition == nil {
		return ""
	}
	return "condition: " + b.Condition.Expression
}

// onStore records the bindings of the policy of one store.
func (c *collector) onStore(ctx context.Context, f found, denied string) error {
	for _, b := range f.bindings {
		held, known, err := c.role(ctx, b.Role)
		if err != nil {
			return err
		}
		if !known {
			c.gaps.Object(f.id, "the permissions of a role of its policy could not be read")
		}
		classes := classesOf(f.kind, held)
		if len(classes) == 0 {
			continue
		}
		for _, m := range b.Members {
			id, err := c.member(m)
			if err != nil {
				return err
			}
			if id == "" {
				continue
			}
			if err := c.grant(connector.Grant{Resource: f.id, Principal: id, Actions: classes, Native: b.Role, Effect: "allow",
				Condition: joined(condition(b), denied), ChangeRef: "iam:" + f.id + "#" + b.Role, Attributes: map[string]string{"source": "resource_policy"}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// above records the bindings of a project, folder or organisation on the node
// of the project, for the kinds of store that the project has.
func (c *collector) above(ctx context.Context, project, at string, p iamPolicy, denied string) error {
	// Every kind of store, not only the kinds that were just listed: a list
	// that was refused must not take the permission away from what was seen
	// there before.
	kinds := make([]string, 0, len(storePermissions))
	for k := range storePermissions {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	for _, b := range p.Bindings {
		held, known, err := c.role(ctx, b.Role)
		if err != nil {
			return err
		}
		if !known {
			c.gaps.Object(accountNode(project), "the permissions of a role that "+at+" binds could not be read")
		}
		byClasses := map[string][]string{}
		for _, k := range kinds {
			if classes := classesOf(k, held); len(classes) > 0 {
				key := strings.Join(classes, " ")
				byClasses[key] = append(byClasses[key], k)
			}
		}
		keys := make([]string, 0, len(byClasses))
		for k := range byClasses {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, m := range b.Members {
			for _, key := range keys {
				id, err := c.member(m)
				if err != nil {
					return err
				}
				if id == "" {
					continue
				}
				if err := c.grant(connector.Grant{Resource: accountNode(project), Principal: id, Actions: strings.Fields(key), Native: b.Role + " on " + at, Effect: "allow",
					Condition: joined(condition(b), denied), ChangeRef: "iam:" + at + "#" + b.Role,
					Attributes: map[string]string{"source": "iam_policy", "set_at": at, "store_types": strings.Join(byClasses[key], " ")}}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type node struct {
	policy       iamPolicy
	denies       bool
	policyUnread string // why its IAM policy was not read
	deniesUnread bool
}

// readNode reads the IAM policy of a project, folder or organisation and
// whether a deny policy is attached to it.
func (s *session) readNode(ctx context.Context, name string) (node, error) {
	var n node
	kind, _, _ := strings.Cut(name, "/")
	body, _ := json.Marshal(map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}})
	err := s.read(ctx, "resourcemanager."+kind+".getIamPolicy", http.MethodPost, hostResources, "/v3/"+name+":getIamPolicy", nil, body, &n.policy)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return n, err
		}
		n.policyUnread = "the IAM policy of " + name + " was not read (" + reason(err) + ")"
	}
	var d struct {
		Policies []struct {
			Name string `json:"name"`
		} `json:"policies"`
	}
	attachment := url.PathEscape("cloudresourcemanager.googleapis.com/" + name)
	err = s.read(ctx, "iam.denypolicies.list", http.MethodGet, hostIAM, "/v2/policies/"+attachment+"/denypolicies", nil, nil, &d)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return n, err
		}
		n.deniesUnread = true
	}
	n.denies = len(d.Policies) > 0
	return n, nil
}

// ReadAccess implements connector.AccessReader.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	s.mu.Lock()
	complete := s.complete
	s.mu.Unlock()
	if !complete {
		if err := s.Discover(ctx, scope, "", func(connector.Object) error { return nil }, func(string) error { return nil }); err != nil {
			return err
		}
	}
	projects, err := s.projectList(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	stores := slices.Clone(s.found)
	c := &collector{s: s, emit: emit, seen: map[string]bool{}, roles: map[string]map[string]bool{}, gaps: s.unlisted.Clone()}
	s.mu.Unlock()
	slices.SortFunc(stores, func(a, b found) int { return strings.Compare(a.id, b.id) })
	nodes := map[string]node{}
	for _, p := range projects {
		if !scope.MayContain(p.id) {
			continue
		}
		if err = s.collect(ctx, c, p, stores, nodes); err != nil {
			break
		}
	}
	if errors.Is(err, errGrantLimit) {
		// The read broke off: nothing may end.
		return fmt.Errorf("%w: there are too many permission facts", connector.ErrIncomplete)
	}
	if err != nil {
		return err
	}
	return c.gaps.Emit(emit)
}

func (s *session) collect(ctx context.Context, c *collector, p project, stores []found, nodes map[string]node) error {
	if p.gap != "" {
		c.gaps.Object(accountNode(p.id), p.gap)
	}
	chain := append([]string{"projects/" + p.id}, p.parents...)
	denied := ""
	for _, name := range chain {
		n, ok := nodes[name]
		if !ok {
			var err error
			if n, err = s.readNode(ctx, name); err != nil {
				return err
			}
			nodes[name] = n
		}
		if n.policyUnread != "" {
			c.gaps.Object(accountNode(p.id), n.policyUnread)
		}
		if n.deniesUnread {
			denied = joined(denied, "the deny policies of "+name+" were not listed")
		}
		if n.denies {
			denied = joined(denied, "a deny policy of "+name+" may take this away")
		}
	}
	for _, name := range chain {
		if err := c.above(ctx, p.id, name, nodes[name].policy, denied); err != nil {
			return err
		}
	}
	for _, f := range stores {
		if f.account != p.id {
			continue
		}
		if f.unread {
			c.gaps.Object(f.id, "its own IAM policy or access list could not be read")
		}
		if err := c.onStore(ctx, f, denied); err != nil {
			return err
		}
	}
	return nil
}
