package redis

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Access facts.
//
// ACL users come from ACL LIST. Redis ACL rules are ordered and have selectors
// and key permissions of their own, so the connector does not evaluate them: it
// asks the server with ACL DRYRUN (Redis 7.0 and later, Valkey 7.2 and later),
// which says whether a user could run a command on a key without running it.
// For every user and every collection it asks about a few representative keys
// and the commands that read, write and delete that type of key. A user that
// may run any read command on every representative key can read the
// collection; one that may on some has a grant with a condition; one that may on
// none has none. The default user without a password is every client that can
// reach the server and is reported as the principal "anonymous".

type aclUser struct {
	name    string
	enabled bool
	nopass  bool
	keys    []string
	rules   string
}

func parseACL(line string) (aclUser, bool) {
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != "user" {
		return aclUser{}, false
	}
	u := aclUser{name: f[1]}
	var rules []string
	for _, t := range f[2:] {
		switch {
		case t == "on":
			u.enabled = true
		case t == "off":
		case t == "nopass":
			u.nopass = true
		case strings.HasPrefix(t, "#") || strings.HasPrefix(t, ">") || strings.HasPrefix(t, "<"):
			// a password hash is never kept
		case strings.HasPrefix(t, "~") || strings.HasPrefix(t, "%"):
			u.keys = append(u.keys, t)
			rules = append(rules, t)
		default:
			rules = append(rules, t)
		}
	}
	u.rules = strings.Join(rules, " ")
	return u, true
}

var readCmds = map[string][][]string{
	"string": {{"GET"}, {"MGET"}, {"GETRANGE", "0", "1"}}, "hash": {{"HGETALL"}, {"HGET", "f"}, {"HSCAN", "0"}}, "list": {{"LRANGE", "0", "1"}, {"LINDEX", "0"}},
	"set": {{"SMEMBERS"}, {"SSCAN", "0"}, {"SISMEMBER", "m"}}, "zset": {{"ZRANGE", "0", "1"}, {"ZSCAN", "0"}}, "stream": {{"XRANGE", "-", "+"}}, "ReJSON-RL": {{"JSON.GET"}},
}

var writeCmds = map[string][][]string{
	"string": {{"SET", "v"}, {"APPEND", "v"}}, "hash": {{"HSET", "f", "v"}}, "list": {{"LPUSH", "v"}, {"RPUSH", "v"}}, "set": {{"SADD", "v"}}, "zset": {{"ZADD", "1", "v"}},
	"stream": {{"XADD", "*", "f", "v"}}, "ReJSON-RL": {{"JSON.SET", "$", "1"}},
}

var deleteCmds = [][]string{{"DEL"}, {"UNLINK"}}

type target struct {
	id, typ string
	reps    []string
	db      int
}

func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	h, err := s.loadInfo(ctx)
	if err != nil {
		return err
	}
	r, err := s.one(ctx, 0, "ACL", "LIST")
	if err != nil {
		if KindOf(classify(err)) == ErrPermission {
			return newErr(ErrPermission, connector.ErrDenied, "ACL LIST is not allowed; run %s", aclSetup)
		}
		return classify(err)
	}
	var users []aclUser
	for _, l := range r.arr {
		if u, ok := parseACL(l.str); ok {
			users = append(users, u)
		}
	}
	sort.Slice(users, func(i, j int) bool { return users[i].name < users[j].name })
	var targets []target
	dbs, _, err := s.databaseList(ctx)
	if err != nil {
		return err
	}
	for _, n := range dbs {
		if h.mode == "cluster" && n != 0 || !scope.MayContain(fmt.Sprintf("db%d", n)) {
			continue
		}
		sc, err := s.scanGroups(ctx, n)
		if err != nil {
			return err
		}
		targets = append(targets, target{id: dbID(n), typ: "", db: n, reps: nil})
		for _, g := range sc.groups {
			if ok, _ := scope.Match(collPath(n, g.typ, g.pattern)); ok {
				targets = append(targets, target{id: collID(n, g.typ, g.pattern), typ: g.typ, reps: g.reps[:min(3, len(g.reps))], db: n})
			}
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].id < targets[j].id })
	t := true
	pid := func(u aclUser) string { return "rds:user:" + u.name }
	for _, u := range users {
		p := connector.Principal{Ref: connector.Ref{ID: pid(u), Path: u.name}, Kind: "user", Name: u.name, Enabled: &u.enabled,
			Attributes: map[string]string{"key_permissions": strings.Join(u.keys, " "), "rules": u.rules}}
		if u.nopass {
			p.Attributes["nopass"] = "true"
		}
		if u.name == "default" && u.nopass && u.enabled {
			p.Kind, p.Name = "anonymous", "default (no password: any client that can reach the server)"
			p.Enabled = &t
		}
		if err := emit(connector.AccessFact{Principal: &p}); err != nil {
			return err
		}
	}
	evaluated := true
	for _, u := range users {
		var cmds [][]string
		type q struct {
			t      int
			action string
			n      int
		}
		var qs []q
		for ti, tg := range targets {
			if tg.typ == "" {
				cmds = append(cmds, []string{"ACL", "DRYRUN", u.name, "FLUSHDB"})
				qs = append(qs, q{ti, "admin", 1})
				continue
			}
			for _, k := range tg.reps {
				for action, list := range map[string][][]string{"read": readCmds[tg.typ], "write": writeCmds[tg.typ], "delete": deleteCmds} {
					for _, c := range list {
						args := []string{"ACL", "DRYRUN", u.name, c[0], k}
						args = append(args, c[1:]...)
						cmds = append(cmds, args)
						qs = append(qs, q{ti, action, 1})
					}
				}
			}
		}
		allowed := map[[2]string]map[string]bool{} // target, action -> rep key -> ok
		for start := 0; start < len(cmds); start += 200 {
			end := min(start+200, len(cmds))
			rs, err := s.do(ctx, 0, cmds[start:end]...)
			if err != nil {
				return err
			}
			for i, r := range rs {
				if e := r.err(); e != nil {
					evaluated = false
					goto done
				}
				x := qs[start+i]
				k := [2]string{targets[x.t].id, x.action}
				if allowed[k] == nil {
					allowed[k] = map[string]bool{}
				}
				rep := cmds[start+i][4:]
				key := ""
				if len(rep) > 0 {
					key = rep[0]
				}
				if r.str == "OK" {
					allowed[k][key] = true
				} else if _, ok := allowed[k][key]; !ok {
					allowed[k][key] = false
				}
			}
		}
		for _, tg := range targets {
			for _, action := range []string{"read", "write", "delete", "admin"} {
				m := allowed[[2]string{tg.id, action}]
				yes, total := 0, len(m)
				for _, ok := range m {
					if ok {
						yes++
					}
				}
				if yes == 0 {
					continue
				}
				g := connector.Grant{Resource: tg.id, Principal: pid(u), Actions: []string{action}, Native: "ACL DRYRUN", Effect: "allow", Attributes: map[string]string{"basis": fmt.Sprintf("%d of %d representative keys", yes, total)}}
				if yes < total {
					g.Condition = "only the keys that match the user's key permissions: " + strings.Join(u.keys, " ")
				}
				if err := emit(connector.AccessFact{Grant: &g}); err != nil {
					return err
				}
			}
		}
	}
done:
	if evaluated {
		return nil
	}
	// Without ACL DRYRUN (Redis before 7.0, Valkey before 7.2, or a scan user
	// who may not call it) nobody's rights on the keys are known. Each database
	// says so; users are still reported, and removed ones still end.
	for _, tg := range targets {
		if tg.typ == "" {
			if err := emit(connector.AccessFact{Gap: &connector.Gap{Object: tg.id, Reason: "ACL DRYRUN is not available: the rights of users on the keys cannot be evaluated"}}); err != nil {
				return err
			}
		}
	}
	return nil
}
