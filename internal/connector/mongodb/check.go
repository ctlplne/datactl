package mongodb

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
)

const roleName = "datactlScan"

// grantStatement is the statement that gives the role an action.
func grantStatement(db string, actions ...string) string {
	acts := make([]string, len(actions))
	for i, a := range actions {
		acts[i] = `"` + a + `"`
	}
	return fmt.Sprintf(`db.getSiblingDB("admin").grantPrivilegesToRole("%s", [{resource: {db: "%s", collection: ""}, actions: [%s]}])`, roleName, db, strings.Join(acts, ", "))
}

func clusterGrantStatement(action string) string {
	return fmt.Sprintf(`db.getSiblingDB("admin").grantPrivilegesToRole("%s", [{resource: {cluster: true}, actions: ["%s"]}])`, roleName, action)
}

func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{ReadProof: "none: the connection was not made", Properties: map[string]string{}}
	s.checking = true
	defer func() { s.checking = false }()
	info, err := s.serverInfo(ctx)
	if err != nil {
		return rep, err
	}
	rep.Reachable = true
	rep.Product = fmt.Sprintf("MongoDB %s, %s", info.version, info.topology)
	if info.setName != "" {
		rep.Product += " " + info.setName
	}
	rep.Properties["version"] = info.version
	rep.Properties["topology"] = info.topology
	rep.Properties["replica_set"] = info.setName
	rep.Properties["member"] = info.member
	rep.Properties["read_preference"] = s.st.readPref
	rep.Properties["read_concern"] = s.st.readConcern
	rep.Properties["tls_mode"] = s.st.tlsMode
	if w := s.st.tlsWarning(); w != "" {
		rep.Warnings = append(rep.Warnings, w)
	}
	if s.st.srv != "" {
		rep.Properties["seed_list"] = s.seeds.String()
	}
	if info.topology == "replica_set" && (s.st.readPref == "secondary" || s.st.readPref == "secondary-preferred" || s.st.readPref == "nearest") {
		rep.Warnings = append(rep.Warnings, "reads may be served by a secondary, which can be behind the primary; a document written a moment ago may be missing from a read")
	}
	ps, users, err := s.privileges(ctx)
	if err != nil {
		return rep, err
	}
	switch {
	case len(users) == 0 && s.st.user == "":
		rep.Identity = "no authentication"
	case len(users) == 0:
		rep.Identity = s.st.user + " (the server reported no authenticated user: access control is not enforced)"
	default:
		rep.Identity = strings.Join(users, ", ")
	}
	open := s.probeUnauthenticated(ctx)
	switch open {
	case "open":
		rep.Properties["access_control"] = "not enforced"
		rep.Excess = append(rep.Excess, "the server accepts connections without authentication: everybody who can reach "+strings.Join(s.hostList(), ", ")+" can read, change and drop every database")
	case "enforced":
		rep.Properties["access_control"] = "enforced"
	default:
		rep.Properties["access_control"] = "unknown"
	}

	// Excess rights.
	if !ps.open {
		ex := excessActions(ps.list)
		keys := make([]string, 0, len(ex))
		for k := range ex {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			acts := ex[k]
			slices.SortFunc(acts, func(a, b string) int {
				// Rights that change data come first, so that a long list is cut where it matters least.
				ra, rb := rank(a), rank(b)
				if ra != rb {
					return ra - rb
				}
				return strings.Compare(a, b)
			})
			shown := acts
			if len(shown) > 8 {
				shown = append(slices.Clone(shown[:8]), fmt.Sprintf("and %d more", len(acts)-8))
			}
			rep.Excess = append(rep.Excess, strings.Join(shown, ", ")+" on "+k)
		}
	}

	// Missing rights, each with the statement that grants it.
	targets := s.st.databases
	if s.st.all {
		targets = []string{""}
	}
	for _, db := range targets {
		label := db
		if db == "" {
			label = "any database"
		}
		for _, a := range []string{"find", "listCollections"} {
			if !ps.can(a, db, "") && (db != "" || !ps.canAnyDb(a)) {
				rep.Missing = append(rep.Missing, fmt.Sprintf("discover, sample: %s is missing on %s; run %s", a, label, grantStatement(db, a)))
			}
		}
		if !ps.can("collStats", db, "") && (db != "" || !ps.canAnyDb("collStats")) {
			rep.Missing = append(rep.Missing, fmt.Sprintf("discover (counts and sizes): collStats is missing on %s, so row counts, sizes and the change marker are unknown; run %s", label, grantStatement(db, "collStats")))
		}
	}
	if !ps.canCluster("listDatabases") {
		rep.Missing = append(rep.Missing, "discover (denied databases): listDatabases is missing, so databases the account holds no privilege on are invisible instead of reported as denied; run "+clusterGrantStatement("listDatabases"))
	}
	if !ps.canAnyDb("viewRole") {
		rep.Missing = append(rep.Missing, "permissions: viewRole is missing, so roles and their privileges cannot be read; run "+grantStatement("", "viewRole"))
	}
	if !ps.canCluster("viewUser") {
		rep.Missing = append(rep.Missing, "permissions: the cluster privilege viewUser is missing, so users cannot be listed in one command and only the users of the listed databases are seen; run "+clusterGrantStatement("viewUser"))
	}
	if !ps.canCluster("serverStatus") {
		rep.Warnings = append(rep.Warnings, "serverStatus is missing: the revision of a collection cannot include the server start time, so a restart that resets the write counters can hide a change; run "+clusterGrantStatement("serverStatus"))
	}

	// Proof of an authorised read, and the size of the job.
	est, eerr := s.Estimate(ctx, connector.Scope{})
	if eerr == nil {
		rep.Properties["estimate"] = fmt.Sprintf("about %d collections and views, %d bytes on disk", est.Objects, est.Bytes)
	}
	rep.ReadProof = s.readProof(ctx, ps)
	if strings.HasPrefix(rep.ReadProof, "none") {
		rep.Missing = append(rep.Missing, "sample: no collection could be read with a find; "+rep.ReadProof)
	}
	rep.Properties["load"] = fmt.Sprintf("up to %d connections; a complete read sends one find of %d documents at a time; a sample reads at most the planned rows; statistics=%s; maxTimeMS %s on every command",
		s.pool, batchDocs, map[bool]string{true: "counts", false: "full"}[s.st.countsOnly], s.stmt)
	return rep, nil
}

func (s *session) hostList() []string {
	if s.st.srv != "" {
		return []string{s.st.srv}
	}
	out := make([]string, len(s.st.hosts))
	for i, h := range s.st.hosts {
		out[i] = h.String()
	}
	return out
}

// canAnyDb reports whether some privilege gives the action on collections in
// every database, or at least on a pattern that spans databases.
func (ps privilegeSet) canAnyDb(action string) bool {
	if ps.open {
		return true
	}
	for _, p := range ps.list {
		if p.has(action) && (p.anything || (!p.cluster && p.db == "" && p.coll == "")) {
			return true
		}
	}
	return false
}

// readProof performs one authorised read and describes it without a value.
func (s *session) readProof(ctx context.Context, ps privilegeSet) string {
	dbs, _, err := s.databases(ctx)
	if err != nil {
		return "none: the databases could not be listed (" + string(KindOf(err)) + ")"
	}
	tried := 0
	for _, d := range dbs {
		if d.notVisible || !ps.canReadIn(d.name) {
			continue
		}
		colls, err := s.collections(ctx, d.name)
		if err != nil {
			continue
		}
		for _, c := range colls {
			if c.unsupportedReason() != "" || !ps.can("find", c.db, c.name) {
				continue
			}
			tried++
			got := false
			err := s.once(ctx, c.db, bson.D{{Key: "find", Value: c.name}, {Key: "filter", Value: bson.D{}}, {Key: "limit", Value: 1}, {Key: "projection", Value: bson.D{{Key: "_id", Value: 1}}}}, func(bson.Raw) error { got = true; return nil })
			if err == nil {
				return fmt.Sprintf("find on %s.%s with limit 1 and only _id projected; the document was discarded (the collection %s)", c.db, c.name, map[bool]string{true: "has documents", false: "is empty"}[got])
			}
			if tried >= 5 {
				return "none: five collections were tried and every find failed (" + string(KindOf(err)) + ")"
			}
		}
	}
	return "none: no collection that the account may read was found"
}

// probeUnauthenticated connects without credentials and asks for the database
// list, which a server that enforces access control refuses.
func (s *session) probeUnauthenticated(ctx context.Context) string {
	if err := guard(bson.D{{Key: "listDatabases", Value: 1}}); err != nil {
		return "unknown"
	}
	s.mu.Lock()
	if s.bare == nil {
		o, err := s.options(ctx, false)
		if err == nil {
			if c, err := newClient(o); err == nil {
				s.bare = c
			}
		}
	}
	c := s.bare
	s.mu.Unlock()
	if c == nil {
		return "unknown"
	}
	rctx, cancel := context.WithTimeout(ctx, selectionTimeout+10*time.Second)
	defer cancel()
	err := c.Database("admin").RunCommand(rctx, bson.D{{Key: "listDatabases", Value: 1}, {Key: "nameOnly", Value: true}}).Err()
	switch {
	case err == nil:
		return "open"
	case KindOf(classify(err)) == ErrPermission:
		return "enforced"
	}
	return "unknown"
}

func rank(action string) int {
	if i := slices.Index([]string{"anyAction", "insert", "update", "remove", "dropDatabase", "dropCollection", "createUser", "grantRole", "createRole"}, action); i >= 0 {
		return i
	}
	return 100
}
