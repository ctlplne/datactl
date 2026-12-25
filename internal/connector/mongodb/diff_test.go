//go:build connectors

package mongodb

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
)

// The differential test builds random users, roles and privileges on a real
// server, reads the access facts the connector emits, and asks the evaluator
// that answers operators what each user can do to each collection and view.
// Then it logs in as every user and tries a find, an insert or an update, and a delete. A
// refusal with code 13 (Unauthorized) means no; anything else (a result, a
// duplicate key, "not supported on a view") means the server let the command
// through its authorisation. The test fails when a scenario has a mismatch and
// prints the differences.

type diffWorld struct {
	e     *env
	rng   *rand.Rand
	dbs   []string
	colls []string // names present in every database
	roles []diffRole
	users []diffUser
	skips int
}

type diffRole struct{ db, name string }

type diffUser struct{ db, name, pw string }

var diffActions = []string{"find", "insert", "update", "remove", "listCollections", "collStats", "dropCollection", "createIndex", "dbStats"}

func (w *diffWorld) randomActions() bson.A {
	var out bson.A
	for _, a := range diffActions {
		if w.rng.Intn(3) == 0 {
			out = append(out, a)
		}
	}
	if len(out) == 0 || w.rng.Intn(4) == 0 {
		out = append(out, "find")
	}
	return out
}

// resource returns a privilege resource that the server accepts for a role of
// roleDB: roles outside admin may only name their own database.
func (w *diffWorld) resource(roleDB string) bson.D {
	db := roleDB
	if roleDB == "admin" && w.rng.Intn(5) != 0 {
		db = w.dbs[w.rng.Intn(len(w.dbs))]
	} else if roleDB == "admin" {
		db = ""
	}
	coll := ""
	switch w.rng.Intn(4) {
	case 2:
		coll = w.colls[w.rng.Intn(len(w.colls))]
	case 3:
		coll = "v1"
	}
	return bson.D{{Key: "db", Value: db}, {Key: "collection", Value: coll}}
}

func (w *diffWorld) build(nUsers, nRoles int) {
	e := w.e
	for i := range 4 {
		db := e.db(fmt.Sprintf("w%d", i))
		w.dbs = append(w.dbs, db)
		for _, c := range w.colls {
			e.insert(db, c, bson.D{{Key: "_id", Value: "seed"}, {Key: "v", Value: 1}})
		}
		e.run(db, bson.D{{Key: "create", Value: "v1"}, {Key: "viewOn", Value: "c1"}, {Key: "pipeline", Value: bson.A{}}})
	}
	for i := range nRoles {
		db := "admin"
		if w.rng.Intn(3) == 0 {
			db = w.dbs[w.rng.Intn(len(w.dbs))]
		}
		name := fmt.Sprintf("%s_r%d", e.prefix, i)
		privs, inherit := bson.A{}, bson.A{}
		for k := w.rng.Intn(4); k > 0; k-- {
			privs = append(privs, bson.D{{Key: "resource", Value: w.resource(db)}, {Key: "actions", Value: w.randomActions()}})
		}
		if len(w.roles) > 0 && w.rng.Intn(2) == 0 {
			// Only earlier roles, so the graph cannot cycle, and only roles the
			// server lets this one inherit: its own database or admin.
			for k := 1 + w.rng.Intn(2); k > 0; k-- {
				if p := w.roles[w.rng.Intn(len(w.roles))]; p.db == db || p.db == "admin" {
					inherit = append(inherit, bson.D{{Key: "role", Value: p.name}, {Key: "db", Value: p.db}})
				}
			}
		}
		err := e.root.Database(db).RunCommand(context.Background(), bson.D{{Key: "createRole", Value: name}, {Key: "privileges", Value: privs}, {Key: "roles", Value: inherit}}).Err()
		if err != nil {
			w.skips++
			w.e.t.Logf("role not created: %v", err)
			continue
		}
		e.roles = append(e.roles, [2]string{db, name})
		w.roles = append(w.roles, diffRole{db: db, name: name})
	}
	var builtin []bson.D
	for _, d := range w.dbs {
		for _, r := range []string{"read", "readWrite", "dbAdmin", "dbOwner", "userAdmin"} {
			builtin = append(builtin, bson.D{{Key: "role", Value: r}, {Key: "db", Value: d}})
		}
	}
	for _, r := range []string{"readAnyDatabase", "readWriteAnyDatabase", "clusterMonitor", "backup"} {
		builtin = append(builtin, bson.D{{Key: "role", Value: r}, {Key: "db", Value: "admin"}})
	}
	for i := range nUsers {
		db := "admin"
		if w.rng.Intn(4) == 0 {
			db = w.dbs[w.rng.Intn(len(w.dbs))]
		}
		name := fmt.Sprintf("%s_u%d", e.prefix, i)
		roles := bson.A{}
		for k := w.rng.Intn(4); k > 0; k-- {
			if len(w.roles) > 0 && w.rng.Intn(3) != 0 {
				r := w.roles[w.rng.Intn(len(w.roles))]
				roles = append(roles, bson.D{{Key: "role", Value: r.name}, {Key: "db", Value: r.db}})
			} else {
				roles = append(roles, builtin[w.rng.Intn(len(builtin))])
			}
		}
		pw := randHex(8)
		if err := e.root.Database(db).RunCommand(context.Background(), bson.D{{Key: "createUser", Value: name}, {Key: "pwd", Value: pw}, {Key: "roles", Value: roles}}).Err(); err != nil {
			w.skips++
			continue
		}
		e.users = append(e.users, [2]string{db, name})
		w.users = append(w.users, diffUser{db: db, name: name, pw: pw})
	}
}

func unauthorized(err error) bool {
	var ce mongo.CommandError
	return errors.As(err, &ce) && ce.Code == 13
}

func (w *diffWorld) login(u diffUser) *mongo.Client {
	c, err := mongo.Connect(options.Client().SetHosts([]string{w.e.srv.Addr()}).SetDirect(true).SetServerSelectionTimeout(20 * time.Second).
		SetAuth(options.Credential{Username: u.name, Password: u.pw, AuthSource: u.db}))
	if err != nil {
		w.e.t.Fatal(err)
	}
	return c
}

// actual tries a find, an insert and a delete as the user. The server reports
// an authorisation failure as a command error with code 13 and a failure of
// the write itself (a view cannot be inserted into) as writeErrors with ok 1.
func actual(c *mongo.Client, db, coll string, n int) (read, write, del bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := c.Database(db)
	run := func(cmd bson.D) bool { return !unauthorized(d.RunCommand(ctx, cmd).Err()) }
	read = run(bson.D{{Key: "find", Value: coll}, {Key: "filter", Value: bson.D{}}, {Key: "limit", Value: 1}})
	// "write" is the normalised action for insert and update: either one passes.
	write = run(bson.D{{Key: "insert", Value: coll}, {Key: "documents", Value: bson.A{bson.D{{Key: "_id", Value: "probe" + strconv.Itoa(n)}}}}}) ||
		run(bson.D{{Key: "update", Value: coll}, {Key: "updates", Value: bson.A{bson.D{{Key: "q", Value: bson.D{{Key: "_id", Value: "no-such-document"}}}, {Key: "u", Value: bson.D{{Key: "$set", Value: bson.D{{Key: "z", Value: 1}}}}}}}}})
	del = run(bson.D{{Key: "delete", Value: coll}, {Key: "deletes", Value: bson.A{bson.D{{Key: "q", Value: bson.D{{Key: "_id", Value: "no-such-document"}}}, {Key: "limit", Value: 1}}}}})
	return
}

func TestTheEvaluatorAgreesWithTheServerForGeneratedUsersRolesAndPrivileges(t *testing.T) {
	type scenario struct {
		seed         int64
		users, roles int
	}
	scenarios := []scenario{{1, 30, 14}, {2, 40, 20}, {3, 25, 30}, {4, 40, 12}}
	if v := os.Getenv("DATACTL_MONGO_DIFF_SCENARIOS"); v != "" {
		n, _ := strconv.Atoi(v)
		for i := len(scenarios); i < n; i++ {
			scenarios = append(scenarios, scenario{int64(i + 1), 40, 20})
		}
	}
	total, reads, writes := 0, 0, 0
	for _, sc := range scenarios {
		t.Run(fmt.Sprintf("seed%d", sc.seed), func(t *testing.T) {
			e := newEnv(t)
			w := &diffWorld{e: e, rng: rand.New(rand.NewSource(sc.seed)), colls: []string{"c1", "c2", "c3", "audit"}}
			w.build(sc.users, sc.roles)

			scan, pw := e.scanUser()
			s := open(t, e.settings(scan, "databases", strings.Join(w.dbs, ",")), pw)
			objs := discoverAll(t, s, connector.Scope{})
			f, err := readAccess(t, s)
			if err != nil {
				t.Fatal(err)
			}
			m := newModel(t, f, objs)

			var mismatches []string
			n := 0
			for _, u := range w.users {
				c := w.login(u)
				who := userID(u.db, u.name)
				if m.who[who] == nil {
					t.Fatalf("user %s.%s was not in the facts", u.db, u.name)
				}
				for _, db := range w.dbs {
					for _, coll := range append(slices.Clone(w.colls), "v1") {
						o := mustFind(t, objs, db+"/"+coll)
						r, wr, d := actual(c, db, coll, n)
						n++
						for _, x := range []struct {
							action string
							actual bool
						}{{"read", r}, {"write", wr}, {"delete", d}} {
							st, a := m.can(who, o.Ref.ID, x.action)
							got := st == access.Allowed || st == access.Limited
							total++
							if got != x.actual {
								why := "no path"
								if len(a.Paths) > 0 {
									why = fmt.Sprintf("path via grant %q", a.Paths[0].Grant.Native)
								}
								mismatches = append(mismatches, fmt.Sprintf("%s.%s %s on %s.%s: evaluator %s (%s), server allowed=%v", u.db, u.name, x.action, db, coll, st, why, x.actual))
							}
							switch {
							case x.actual && x.action == "read":
								reads++
							case x.actual && x.action == "write":
								writes++
							}
						}
					}
				}
				_ = c.Disconnect(context.Background())
			}
			for _, d := range mismatches[:min(len(mismatches), 25)] {
				t.Error(d)
			}
			if len(mismatches) > 0 {
				t.Fatalf("%d of %d comparisons disagree", len(mismatches), n*3)
			}
			t.Logf("seed %d: %d users, %d roles (%d not created), %d comparisons, zero mismatches", sc.seed, len(w.users), len(w.roles), w.skips, n*3)
		})
	}
	t.Logf("total %d comparisons; the server allowed %d reads and %d writes", total, reads, writes)
	if reads == 0 || writes == 0 || reads >= total/3 {
		t.Error("the generated world does not exercise both outcomes")
	}
}
