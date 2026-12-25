package redis

import (
	"context"
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// needed are the commands a scan sends, with a key that exercises each.
var needed = [][]string{
	{"SCAN", "0"}, {"TYPE", "k"}, {"PTTL", "k"}, {"STRLEN", "k"}, {"GETRANGE", "k", "0", "1"}, {"HSCAN", "k", "0"}, {"LRANGE", "k", "0", "1"}, {"SSCAN", "k", "0"},
	{"ZRANGE", "k", "0", "1"}, {"XRANGE", "k", "-", "+"}, {"INFO", "keyspace"}, {"DBSIZE"}, {"SELECT", "1"}, {"ACL", "LIST"}, {"ACL", "WHOAMI"},
}

// dangerous are commands that a read-only scan has no use for.
var dangerous = [][]string{
	{"SET", "k", "v"}, {"DEL", "k"}, {"FLUSHALL"}, {"CONFIG", "SET", "maxmemory", "1"}, {"ACL", "SETUSER", "x"}, {"SHUTDOWN"}, {"EVAL", "return 1", "0"}, {"KEYS", "*"}, {"DEBUG", "SLEEP", "0"},
	{"SMEMBERS", "k"}, {"HGETALL", "k"}, {"MONITOR"},
}

func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{ReadProof: "none: the connection was not made", Properties: map[string]string{}}
	if _, err := s.one(ctx, 0, "PING"); err != nil {
		return rep, classify(err)
	}
	rep.Reachable = true
	h, err := s.loadInfo(ctx)
	if err != nil {
		return rep, err
	}
	rep.Product = fmt.Sprintf("%s %s, %s", h.product, h.version, h.mode)
	rep.Properties["version"], rep.Properties["mode"], rep.Properties["role"], rep.Properties["tls_mode"] = h.version, h.mode, h.role, s.st.tlsMode
	if w := s.st.tlsWarning(); w != "" {
		rep.Warnings = append(rep.Warnings, w)
	}
	if h.mode == "cluster" {
		rep.Warnings = append(rep.Warnings, "the server is a cluster node: only the keys of this node are read; list and scan every master separately")
	}
	if h.role == "slave" || h.role == "replica" {
		rep.Warnings = append(rep.Warnings, "this node is a replica, so reads can be a moment behind the primary")
	}
	me := s.st.user
	if r, err := s.one(ctx, 0, "ACL", "WHOAMI"); err == nil {
		me = r.str
	} else if KindOf(classify(err)) == ErrPermission {
		rep.Missing = append(rep.Missing, "permissions: ACL WHOAMI is not allowed; "+aclSetup)
	}
	if me == "" {
		me = "default"
	}
	rep.Identity = me
	dry := func(cmd []string) (allowed, known bool) {
		r, err := s.one(ctx, 0, append([]string{"ACL", "DRYRUN", me}, cmd...)...)
		if err != nil {
			return false, false
		}
		return r.str == "OK", true
	}
	if _, known := dry([]string{"GET", "k"}); !known {
		rep.Warnings = append(rep.Warnings, "ACL DRYRUN is not available (Redis before 7.0, Valkey before 7.2, or the account may not run it): rights of other accounts cannot be evaluated and excess rights of this one cannot be listed")
	} else {
		var miss []string
		for _, c := range needed {
			if ok, _ := dry(c); !ok {
				miss = append(miss, strings.ToLower(strings.Join(c[:min(len(c), 2)], "|")))
			}
		}
		if len(miss) > 0 {
			rep.Missing = append(rep.Missing, fmt.Sprintf("discover, sample, permissions: the account may not run %s; run ACL SETUSER %s %s", strings.Join(miss, ", "), me, "+"+strings.Join(miss, " +")))
		}
		var ex []string
		for _, c := range dangerous {
			if ok, _ := dry(c); ok {
				ex = append(ex, strings.ToLower(c[0]))
			}
		}
		if len(ex) > 0 {
			rep.Excess = append(rep.Excess, "may run "+strings.Join(ex, ", ")+": the account can change or lose data or block the server")
		}
	}
	// Whether the server asks for a password at all.
	if rep.Properties["authenticated"] = "yes"; s.password == "" && s.st.user == "" {
		rep.Properties["authenticated"] = "no"
		rep.Excess = append(rep.Excess, "the connection was made without a password: everybody who can reach the server may be allowed to use the default user")
	}
	dbs, ks, err := s.databaseList(ctx)
	if err == nil {
		var total int64
		for _, n := range dbs {
			total += ks[n]
		}
		rep.Properties["estimate"] = fmt.Sprintf("%d keys in %d databases", total, len(dbs))
		rep.Properties["load"] = fmt.Sprintf("one connection; SCAN COUNT 500 and bounded reads of at most %d bytes and %d elements per key; at most %d keys are inspected per database for the patterns; no command that grows with the data is ever sent", s.st.valueBytes, s.st.elements, s.st.discover)
	}
	rep.ReadProof = s.readProof(ctx, dbs)
	if strings.HasPrefix(rep.ReadProof, "none") {
		rep.Missing = append(rep.Missing, "sample: "+rep.ReadProof)
	}
	return rep, nil
}

func (s *session) readProof(ctx context.Context, dbs []int) string {
	for _, n := range dbs {
		r, err := s.one(ctx, n, "SCAN", "0", "COUNT", "100")
		if err != nil {
			return "none: SCAN failed (" + string(KindOf(classify(err))) + ")"
		}
		if len(r.arr) == 2 && len(r.arr[1].arr) > 0 {
			k := r.arr[1].arr[0].str
			t, err := s.one(ctx, n, "TYPE", k)
			if err != nil {
				return "none: TYPE failed (" + string(KindOf(classify(err))) + ")"
			}
			return fmt.Sprintf("SCAN 0 COUNT 100 on db%d returned %d keys and TYPE of the first is %s; the key was not read further", n, len(r.arr[1].arr), t.str)
		}
	}
	return "none: no database holds a key that could be scanned"
}
