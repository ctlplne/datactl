package activity

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// MySQL Enterprise Audit and Percona write JSON; the MariaDB server_audit
// plugin writes comma separated lines. All of them write local time without a
// zone, so the feed names the zone of the server.

var myDenied = map[int64]bool{1044: true, 1045: true, 1142: true, 1143: true, 1227: true, 1370: true}

func myTime(s, layout string, zone *time.Location) (time.Time, error) {
	t, err := time.ParseInLocation(layout, strings.TrimSuffix(s, " UTC"), zone)
	if err != nil {
		return time.Time{}, ProblemMalformed
	}
	return t.UTC(), nil
}

func myAction(verb string) string {
	if a, ok := verbs[verb]; ok {
		return a
	}
	return ActionAdmin
}

// myStatement turns a statement into events and drops the text.
func myStatement(base Event, db, query, key string) []Event {
	st := readStatement(query, dialectMySQL)
	if st.verb == "" || st.verb == "SET" || st.verb == "SHOW" {
		return nil
	}
	base.Native, base.Action = st.verb, myAction(st.verb)
	if st.leaves {
		base.Transfer, base.Attrs = true, map[string]string{"export": "outfile"}
	}
	var out []Event
	for _, r := range st.relations {
		one := base
		schema := r.schema
		if schema == "" {
			schema = db
		}
		one.What = What{Namespace: schema, Name: r.name, FromText: true}
		if schema != "" {
			one.What = What{Namespace: schema, Path: schema + "/" + r.name, FromText: true}
		}
		one.Key = key + "/table/" + schema + "." + r.name
		out = append(out, one)
	}
	if len(out) == 0 {
		base.What, base.Key = What{Namespace: db}, key+"/"
		out = []Event{base}
	}
	return out
}

type mysqlRecord struct {
	Timestamp    string `json:"timestamp"`
	ID           int64  `json:"id"`
	Class        string `json:"class"`
	Event        string `json:"event"`
	ConnectionID int64  `json:"connection_id"`
	Account      struct {
		User string `json:"user"`
		Host string `json:"host"`
	} `json:"account"`
	Login struct {
		User string `json:"user"`
		IP   string `json:"ip"`
	} `json:"login"`
	General struct {
		Command string `json:"command"`
		Query   string `json:"query"`
		Status  int64  `json:"status"`
	} `json:"general_data"`
	Table struct {
		DB    string `json:"db"`
		Table string `json:"table"`
		Query string `json:"query"`
		SQL   string `json:"sql_command"`
	} `json:"table_access_data"`
	Connection struct {
		Status int64  `json:"status"`
		DB     string `json:"db"`
	} `json:"connection_data"`
	Percona *struct {
		Name      string          `json:"name"`
		Record    string          `json:"record"`
		Timestamp string          `json:"timestamp"`
		Status    json.RawMessage `json:"status"`
		SQL       string          `json:"sqltext"`
		User      string          `json:"user"`
		Host      string          `json:"host"`
		IP        string          `json:"ip"`
		DB        string          `json:"db"`
	} `json:"audit_record"`
}

// MySQL Enterprise reports table access as read, insert, update or delete.
var tableEvents = map[string]string{"read": ActionRead, "insert": ActionWrite, "update": ActionWrite, "delete": ActionDelete}

func parseMySQLJSON(zone *time.Location) func([]byte) (Parsed, error) {
	return func(b []byte) (Parsed, error) {
		if !shallow(b) {
			return Parsed{}, ProblemTooDeep
		}
		var x mysqlRecord
		if json.Unmarshal(b, &x) != nil {
			return Parsed{}, ProblemMalformed
		}
		if p := x.Percona; p != nil {
			layout := "2006-01-02T15:04:05"
			at, err := myTime(p.Timestamp, layout, zone)
			if err != nil {
				return Parsed{}, err
			}
			out := Parsed{At: at}
			user, _, _ := strings.Cut(p.User, "[")
			status, _ := strconv.ParseInt(strings.Trim(string(p.Status), `"`), 10, 64)
			base := Event{At: at, Who: Who{Name: clip(user, 128), Host: clip(firstOf(p.Host, p.IP), 255)}, Address: clip(firstOf(p.IP, p.Host), 64), Outcome: OutcomeSuccess, Ref: clip("record "+p.Record, 100)}
			if status != 0 {
				if !myDenied[status] {
					return out, nil
				}
				base.Outcome = OutcomeDenied
			}
			switch {
			case p.Name == "Query" || p.Name == "Execute":
				out.Events = myStatement(base, p.DB, p.SQL, "percona/"+p.Record)
			case p.Name == "Connect" && status != 0:
				base.Action, base.Native, base.Key = ActionAdmin, "CONNECT", "percona/"+p.Record
				out.Events = []Event{base}
			}
			return out, nil
		}
		at, err := myTime(x.Timestamp, "2006-01-02 15:04:05", zone)
		if err != nil {
			return Parsed{}, err
		}
		out := Parsed{At: at}
		key := fmt.Sprintf("my/%s/%d/%d", x.Timestamp, x.ID, x.ConnectionID)
		base := Event{At: at, Who: Who{Name: clip(firstOf(x.Account.User, x.Login.User), 128), Host: clip(firstOf(x.Account.Host, x.Login.IP), 255)},
			Address: clip(x.Login.IP, 64), Outcome: OutcomeSuccess, Ref: clip(fmt.Sprintf("connection %d event %d at %s", x.ConnectionID, x.ID, x.Timestamp), 100)}
		switch x.Class {
		case "table_access":
			action, ok := tableEvents[x.Event]
			if !ok || x.Table.Table == "" {
				return out, nil
			}
			ev := base
			ev.Action, ev.Native, ev.Key = action, strings.ToUpper(x.Event), key
			ev.What = What{Namespace: x.Table.DB, Path: x.Table.DB + "/" + x.Table.Table}
			out.Events = []Event{ev}
		case "general":
			// Table access says what succeeded; only refusals are taken here.
			if myDenied[x.General.Status] {
				base.Outcome = OutcomeDenied
				out.Events = myStatement(base, "", x.General.Query, key)
			}
		case "connection":
			if x.Event == "connect" && myDenied[x.Connection.Status] {
				base.Outcome, base.Action, base.Native, base.Key = OutcomeDenied, ActionAdmin, "CONNECT", key
				base.What.Namespace = x.Connection.DB
				out.Events = []Event{base}
			}
		}
		return out, nil
	}
}

func firstOf(a ...string) string {
	for _, v := range a {
		if v != "" {
			return v
		}
	}
	return ""
}

var mariadbOps = map[string]string{"READ": ActionRead, "WRITE": ActionWrite, "CREATE": ActionAdmin, "ALTER": ActionAdmin, "RENAME": ActionAdmin, "DROP": ActionDelete}

// parseMariaDB reads one server_audit line:
// timestamp,serverhost,username,host,connectionid,queryid,operation,database,object,retcode
func parseMariaDB(zone *time.Location) func([]byte) (Parsed, error) {
	return func(b []byte) (Parsed, error) {
		f := strings.SplitN(string(b), ",", 9)
		if len(f) != 9 {
			return Parsed{}, ProblemMalformed
		}
		at, err := myTime(f[0], "20060102 15:04:05", zone)
		if err != nil {
			return Parsed{}, err
		}
		out := Parsed{At: at}
		server, user, host, conn, query, op, db := f[1], f[2], f[3], f[4], f[5], f[6], f[7]
		cut := strings.LastIndexByte(f[8], ',')
		if cut < 0 {
			return out, ProblemMalformed
		}
		object, code := f[8][:cut], f[8][cut+1:]
		var status int64
		if code != "" {
			if status, err = strconv.ParseInt(code, 10, 64); err != nil {
				return out, ProblemMalformed
			}
		}
		base := Event{At: at, Who: Who{Name: clip(user, 128), Host: clip(host, 255)}, Address: clip(host, 64), Outcome: OutcomeSuccess,
			Ref: clip(fmt.Sprintf("connection %s query %s", conn, query), 100)}
		if status != 0 {
			if !myDenied[status] {
				return out, nil // failed for another reason: nothing was used
			}
			base.Outcome = OutcomeDenied
		}
		key := "maria/" + server + "/" + conn + "/" + query
		switch {
		case op == "QUERY":
			text := object
			if len(text) >= 2 && text[0] == '\'' && text[len(text)-1] == '\'' {
				text = unescapeAudit(text[1 : len(text)-1])
			}
			out.Events = myStatement(base, db, text, key)
		case op == "FAILED_CONNECT" || op == "CONNECT" && base.Outcome == OutcomeDenied:
			base.Outcome, base.Action, base.Native, base.Key = OutcomeDenied, ActionAdmin, "CONNECT", key+"/connect"
			out.Events = []Event{base}
		case mariadbOps[op] != "" && object != "" && db != "":
			base.Action, base.Native, base.What = mariadbOps[op], op, What{Namespace: db, Path: db + "/" + object}
			base.Key = key + "/table/" + db + "." + object
			out.Events = []Event{base}
		}
		return out, nil
	}
}

func unescapeAudit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			default:
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
