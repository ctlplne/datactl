package activity

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// PostgreSQL writes its log as csvlog or jsonlog; pgaudit puts one line per
// statement, or per relation, into the message.

type pgRecord struct {
	at                                 time.Time
	user, db, from, session, line      string
	tag, severity, state, message, app string
}

// pgTime reads "2026-01-02 15:04:05.123 UTC". Other zone abbreviations name no
// single offset, so the server has to log in UTC or with numeric offsets.
func pgTime(s string) (time.Time, error) {
	i := strings.LastIndexByte(s, ' ')
	if i < 0 {
		return time.Time{}, ProblemMalformed
	}
	stamp, zone := s[:i], s[i+1:]
	switch zone {
	case "UTC", "GMT", "Etc/UTC", "UCT":
		zone = "+00"
	}
	if len(zone) == 3 {
		zone += ":00"
	}
	if len(zone) != 6 || zone[0] != '+' && zone[0] != '-' {
		return time.Time{}, ProblemTimeZone
	}
	t, err := time.Parse("2006-01-02 15:04:05.999999999-07:00", stamp+zone)
	if err != nil {
		return time.Time{}, ProblemMalformed
	}
	return t.UTC(), nil
}

func parsePgCSV(b []byte) (Parsed, error) {
	r := csv.NewReader(strings.NewReader(string(b)))
	r.FieldsPerRecord = -1
	f, err := r.Read()
	if err != nil || len(f) < 23 {
		return Parsed{}, ProblemMalformed
	}
	at, err := pgTime(f[0])
	if err != nil {
		return Parsed{}, err
	}
	return pgEvents(pgRecord{at: at, user: f[1], db: f[2], from: f[4], session: f[5], line: f[6], tag: f[7], severity: f[11], state: f[12], message: f[13], app: f[22]})
}

func parsePgJSON(b []byte) (Parsed, error) {
	var x struct {
		Timestamp string `json:"timestamp"`
		User      string `json:"user"`
		DB        string `json:"dbname"`
		Host      string `json:"remote_host"`
		Session   string `json:"session_id"`
		Line      int64  `json:"line_num"`
		Tag       string `json:"ps"`
		Severity  string `json:"error_severity"`
		State     string `json:"state_code"`
		Message   string `json:"message"`
		App       string `json:"application_name"`
	}
	if !shallow(b) {
		return Parsed{}, ProblemTooDeep
	}
	if json.Unmarshal(b, &x) != nil {
		return Parsed{}, ProblemMalformed
	}
	at, err := pgTime(x.Timestamp)
	if err != nil {
		return Parsed{}, err
	}
	return pgEvents(pgRecord{at: at, user: x.User, db: x.DB, from: x.Host, session: x.Session, line: strconv.FormatInt(x.Line, 10), tag: x.Tag, severity: x.Severity, state: x.State, message: x.Message, app: x.App})
}

var (
	pgRefused = regexp.MustCompile(`^permission denied for (table|relation|view|materialized view|foreign table|sequence|schema|database|function) "?([^"]+?)"?$`)
	pgClasses = map[string]bool{"READ": true, "WRITE": true, "ROLE": true, "DDL": true}
)

func pgEvents(rec pgRecord) (Parsed, error) {
	out := Parsed{At: rec.at}
	if rec.session == "" || rec.user == "" {
		return out, nil // the server's own messages, such as checkpoints
	}
	address := rec.from
	if i := strings.LastIndexByte(address, ':'); i > 0 && strings.Count(address, ":") == 1 {
		address = address[:i]
	}
	base := Event{At: rec.at, Who: Who{Name: clip(rec.user, 200)}, Client: clip(rec.app, 64), Address: clip(address, 64), Outcome: OutcomeSuccess,
		Ref: clip(fmt.Sprintf("session %s line %s", rec.session, rec.line), 100)}
	switch rec.state {
	case "42501":
		ev := base
		ev.Outcome, ev.Action, ev.Native = OutcomeDenied, ActionRead, "DENIED"
		if a, ok := verbs[strings.ToUpper(rec.tag)]; ok {
			ev.Action, ev.Native = a, strings.ToUpper(rec.tag)
		}
		ev.Key = "pg/" + rec.session + "/e" + rec.line
		ev.What.Namespace = rec.db
		if m := pgRefused.FindStringSubmatch(rec.message); m != nil && m[1] != "database" && m[1] != "schema" && m[1] != "function" {
			// The message comes from the server, the name from the statement.
			ev.What.Name, ev.What.FromText = m[2], true
		}
		out.Events = append(out.Events, ev)
		return out, nil
	case "28P01", "28000":
		ev := base
		ev.Outcome, ev.Action, ev.Native, ev.Key = OutcomeDenied, ActionAdmin, "LOGIN", "pg/"+rec.session+"/e"+rec.line
		ev.What.Namespace = rec.db
		out.Events = append(out.Events, ev)
		return out, nil
	}
	audit, ok := strings.CutPrefix(rec.message, "AUDIT: ")
	if !ok {
		return out, nil
	}
	r := csv.NewReader(strings.NewReader(audit))
	r.FieldsPerRecord = -1
	f, err := r.Read()
	if err != nil || len(f) < 8 {
		return out, ProblemMalformed
	}
	class, command, objectName, text := f[3], f[4], f[6], f[7]
	if !pgClasses[class] {
		return out, nil // functions and settings are not use of data
	}
	verb, _, _ := strings.Cut(command, " ")
	action, known := verbs[verb]
	if !known {
		action = ActionAdmin
	}
	var st statement
	if text != "" && text != "<not logged>" && text != "<previously logged>" {
		st = readStatement(text, dialectPostgres)
	}
	ev := base
	ev.Native, ev.Action = clip(verb, 20), action
	if verb == "COPY" {
		switch {
		case class == "WRITE":
			ev.Action = ActionWrite
		case st.verb != "COPY" || st.leaves:
			ev.Transfer, ev.Attrs = true, map[string]string{"export": "copy"}
		}
	}
	// With pgaudit.log_rows the number of rows follows the parameters.
	if len(f) >= 10 {
		if n, err := strconv.ParseInt(f[len(f)-1], 10, 64); err == nil && n >= 0 {
			ev.Volume, ev.Unit = n, UnitRows
		}
	}
	key := "pg/" + rec.session + "/" + f[1] + "/" + f[2]
	if objectName != "" {
		rel := qualified(objectName)
		one := ev
		one.What = What{Namespace: rec.db, Name: rel.name}
		if rel.schema != "" {
			one.What = What{Namespace: rec.db, Path: rel.schema + "/" + rel.name}
		}
		if f[5] != "" && f[5] != "TABLE" && f[5] != "VIEW" && f[5] != "MATERIALIZED VIEW" && f[5] != "FOREIGN TABLE" {
			one.What = What{Namespace: rec.db}
		}
		one.Key = key + "/" + objectName
		out.Events = append(out.Events, one)
		return out, nil
	}
	// Without pgaudit.log_relation the relations come from the text.
	if len(st.relations) == 0 {
		one := ev
		one.What, one.Key = What{Namespace: rec.db}, key+"/"
		out.Events = append(out.Events, one)
		return out, nil
	}
	for i, rel := range st.relations {
		one := ev
		one.What = What{Namespace: rec.db, Name: rel.name, FromText: true}
		if rel.schema != "" {
			one.What = What{Namespace: rec.db, Path: rel.schema + "/" + rel.name, FromText: true}
		}
		// The rows of a statement over several relations are counted once.
		if i > 0 {
			one.Volume, one.Unit = 0, ""
		}
		one.Key = key + "/#" + strconv.Itoa(i)
		out.Events = append(out.Events, one)
	}
	return out, nil
}
