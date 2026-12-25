package mongodb

import (
	"slices"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// privilege is one entry of a role: actions on a resource.
type privilege struct {
	db, coll string
	cluster  bool
	anything bool // {anyResource: true}
	actions  []string
}

// privilegeSet answers "may this identity do that" the way the server does.
type privilegeSet struct {
	list []privilege
	// open is true when the server does not enforce access control, so that
	// everything is allowed.
	open bool
}

func parsePrivileges(v bson.RawValue) []privilege {
	arr, ok := v.ArrayOK()
	if !ok {
		return nil
	}
	vals, err := arr.Values()
	if err != nil {
		return nil
	}
	var out []privilege
	for _, e := range vals {
		d, ok := e.DocumentOK()
		if !ok {
			continue
		}
		var p privilege
		if res, err := d.LookupErr("resource"); err == nil {
			rd, ok := res.DocumentOK()
			if !ok {
				continue
			}
			if x, err := rd.LookupErr("anyResource"); err == nil && x.Boolean() {
				p.anything = true
			} else if x, err := rd.LookupErr("cluster"); err == nil && x.Boolean() {
				p.cluster = true
			} else {
				p.db, p.coll = str(rd, "db"), str(rd, "collection")
				if _, err := rd.LookupErr("system_buckets"); err == nil {
					continue
				}
			}
		}
		if acts, err := d.LookupErr("actions"); err == nil {
			if av, err := acts.Array().Values(); err == nil {
				for _, a := range av {
					if s, ok := a.StringValueOK(); ok {
						p.actions = append(p.actions, s)
					}
				}
			}
		}
		out = append(out, p)
	}
	return out
}

// covers reports whether the privilege's resource includes the collection. A
// pattern that leaves the collection empty never includes system collections.
func (p privilege) covers(db, coll string) bool {
	if p.anything {
		return true
	}
	if p.cluster {
		return false
	}
	if p.db != "" && p.db != db {
		return false
	}
	if p.coll == "" {
		return coll == "" || !strings.HasPrefix(coll, "system.")
	}
	return p.coll == coll
}

func (p privilege) has(action string) bool {
	return slices.Contains(p.actions, action) || slices.Contains(p.actions, "anyAction")
}

// can reports whether the action is allowed on a collection. An empty
// collection asks about the database as a whole.
func (ps privilegeSet) can(action, db, coll string) bool {
	if ps.open {
		return true
	}
	for _, p := range ps.list {
		if p.has(action) && p.covers(db, coll) {
			return true
		}
	}
	return false
}

// canCluster reports a cluster action.
func (ps privilegeSet) canCluster(action string) bool {
	if ps.open {
		return true
	}
	for _, p := range ps.list {
		if (p.cluster || p.anything) && p.has(action) {
			return true
		}
	}
	return false
}

// canReadIn reports whether the identity may find documents in at least one
// collection of the database, which is what makes a database readable for it.
func (ps privilegeSet) canReadIn(db string) bool {
	if ps.open {
		return true
	}
	for _, p := range ps.list {
		if p.has("find") && (p.anything || (!p.cluster && (p.db == "" || p.db == db))) {
			return true
		}
	}
	return false
}

// Action classes. The normalised actions of the access facts are read, write,
// delete, admin and list; everything else a role can hold changes nothing
// about who can read data.
var (
	readActions   = []string{"find"}
	writeActions  = []string{"insert", "update"}
	deleteActions = []string{"remove"}
	listActions   = []string{"listCollections"}
	// harmless actions neither read documents nor change anything.
	harmlessActions = []string{"collStats", "dbStats", "dbHash", "listIndexes", "listSearchIndexes", "planCacheRead", "killCursors", "changeStream",
		"viewUser", "viewRole", "listDatabases", "serverStatus", "connPoolStats", "getCmdLineOpts", "hostInfo", "listSessions", "top", "validate",
		"bypassDocumentValidation", "listShards", "getShardMap", "getShardVersion", "inprog", "netstat", "replSetGetStatus", "replSetGetConfig",
		"checkFreeMonitoringStatus", "getLog", "getParameter", "serverStatus", "shardingState", "storageDetails", "useUUID", "setAuthenticationRestriction"}
)

// normalise maps server actions to the normalised ones of the access facts.
func normalise(actions []string) []string {
	var out []string
	add := func(a string) {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	for _, a := range actions {
		switch {
		case a == "anyAction":
			for _, x := range []string{"read", "write", "delete", "admin", "list"} {
				add(x)
			}
		case slices.Contains(readActions, a):
			add("read")
		case slices.Contains(writeActions, a):
			add("write")
		case slices.Contains(deleteActions, a):
			add("delete")
		case slices.Contains(listActions, a):
			add("list")
		case slices.Contains(harmlessActions, a):
		default:
			add("admin")
		}
	}
	return out
}

// excessActions returns the actions of the account beyond reading: what could
// change data, structure or accounts.
func excessActions(ps []privilege) map[string][]string {
	out := map[string][]string{}
	for _, p := range ps {
		for _, a := range p.actions {
			if a == "anyAction" || slices.Contains(writeActions, a) || slices.Contains(deleteActions, a) ||
				(!slices.Contains(readActions, a) && !slices.Contains(listActions, a) && !slices.Contains(harmlessActions, a)) {
				key := resourceText(p)
				if !slices.Contains(out[key], a) {
					out[key] = append(out[key], a)
				}
			}
		}
	}
	return out
}

func resourceText(p privilege) string {
	switch {
	case p.anything:
		return "any resource"
	case p.cluster:
		return "the cluster"
	case p.db == "" && p.coll == "":
		return "every database"
	case p.coll == "":
		return "database " + p.db
	case p.db == "":
		return "collection " + p.coll + " in every database"
	}
	return p.db + "." + p.coll
}
