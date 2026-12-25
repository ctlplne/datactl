package activity

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Import is one event in datactl's own format, for systems without a
// connector. See docs/operators/activity.md.
type Import struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Actor struct {
		ID    string `json:"id,omitempty"`
		Name  string `json:"name,omitempty"`
		Email string `json:"email,omitempty"`
	} `json:"actor"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	Object  struct {
		ID        string `json:"id,omitempty"`
		Namespace string `json:"namespace,omitempty"`
		Path      string `json:"path,omitempty"`
	} `json:"object"`
	Rows        int64  `json:"rows,omitempty"`
	Bytes       int64  `json:"bytes,omitempty"`
	Transferred bool   `json:"transferred,omitempty"`
	Address     string `json:"source_address,omitempty"`
	Client      string `json:"client,omitempty"`
	Reference   string `json:"reference,omitempty"`
}

var (
	actions  = map[string]bool{ActionRead: true, ActionWrite: true, ActionDelete: true, ActionShare: true, ActionAdmin: true, ActionList: true}
	outcomes = map[string]bool{OutcomeSuccess: true, OutcomeDenied: true, OutcomeUnknown: true}
)

// identifiers in imports are bounded so that a sender cannot fill the database
// with text.
const maxName = 512

func parseImport(b []byte) (Parsed, error) {
	if !shallow(b) {
		return Parsed{}, ProblemTooDeep
	}
	var x Import
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&x) != nil {
		return Parsed{}, ProblemMalformed
	}
	if x.ID == "" || len(x.ID) > 200 || x.Time.IsZero() || !actions[x.Action] || !outcomes[x.Outcome] || x.Actor.ID == "" && x.Actor.Name == "" && x.Actor.Email == "" ||
		x.Rows < 0 || x.Bytes < 0 || len(x.Actor.ID) > maxName || len(x.Actor.Name) > maxName || len(x.Actor.Email) > maxName || len(x.Object.ID) > 2048 || len(x.Object.Path) > 2048 || len(x.Object.Namespace) > maxName {
		return Parsed{}, ProblemMalformed
	}
	ev := Event{At: x.Time.UTC(), Key: "import/" + x.ID, Ref: clip(firstOf(x.Reference, x.ID), 100), Action: x.Action, Outcome: x.Outcome, Native: strings.ToUpper(x.Action),
		Client: clip(x.Client, 64), Address: clip(x.Address, 64), Transfer: x.Transferred,
		Who:  Who{Name: clip(x.Actor.Name, maxName), Email: clip(x.Actor.Email, maxName)},
		What: What{Namespace: clip(x.Object.Namespace, maxName), Path: clip(x.Object.Path, 2048)}}
	if x.Actor.ID != "" {
		ev.Who.IDs = []string{clip(x.Actor.ID, maxName)}
	}
	if x.Object.ID != "" {
		ev.What.IDs = []string{clip(x.Object.ID, 2048)}
	}
	switch {
	case x.Rows > 0:
		ev.Volume, ev.Unit = x.Rows, UnitRows
	case x.Bytes > 0:
		ev.Volume, ev.Unit = x.Bytes, UnitBytes
	}
	return Parsed{At: ev.At, Events: []Event{ev}}, nil
}

// OCSF 1.x, the classes API Activity (6003), Datastore Activity (6005) and File
// System Activity (1001). activity_name is preferred over the numeric code.
type ocsf struct {
	Class      int             `json:"class_uid"`
	ActivityID int             `json:"activity_id"`
	Activity   string          `json:"activity_name"`
	Time       json.RawMessage `json:"time"`
	Status     int             `json:"status_id"`
	Metadata   struct {
		UID string `json:"uid"`
	} `json:"metadata"`
	Actor struct {
		User struct {
			UID   string `json:"uid"`
			Name  string `json:"name"`
			Email string `json:"email_addr"`
		} `json:"user"`
	} `json:"actor"`
	API struct {
		Operation string `json:"operation"`
	} `json:"api"`
	Resources []struct {
		UID       string `json:"uid"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"resources"`
	Table struct {
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"table"`
	Database struct {
		Name string `json:"name"`
	} `json:"database"`
	File struct {
		Path string `json:"path"`
		UID  string `json:"uid"`
	} `json:"file"`
	Src struct {
		IP string `json:"ip"`
	} `json:"src_endpoint"`
	Request struct {
		Agent string `json:"user_agent"`
	} `json:"http_request"`
	Traffic struct {
		Out  int64 `json:"bytes_out"`
		Rows int64 `json:"rows"`
	} `json:"traffic"`
}

var ocsfNames = map[string]string{"read": ActionRead, "query": ActionRead, "get": ActionRead, "download": ActionRead, "export": ActionRead,
	"create": ActionWrite, "write": ActionWrite, "update": ActionWrite, "insert": ActionWrite, "upload": ActionWrite,
	"delete": ActionDelete, "drop": ActionDelete, "share": ActionShare, "set security": ActionShare, "list": ActionList}

// Numeric activity codes, by class, for senders without activity_name.
var ocsfCodes = map[int]map[int]string{
	6003: {1: ActionWrite, 2: ActionRead, 3: ActionWrite, 4: ActionDelete},
	6005: {1: ActionRead, 2: ActionWrite, 4: ActionRead, 5: ActionWrite, 6: ActionWrite, 7: ActionDelete},
	1001: {1: ActionWrite, 2: ActionRead, 3: ActionWrite, 4: ActionDelete},
}

func parseOCSF(b []byte) (Parsed, error) {
	if !shallow(b) {
		return Parsed{}, ProblemTooDeep
	}
	var x ocsf
	if json.Unmarshal(b, &x) != nil {
		return Parsed{}, ProblemMalformed
	}
	var at time.Time
	if ms, err := strconv.ParseInt(string(x.Time), 10, 64); err == nil && ms > 0 {
		at = time.UnixMilli(ms).UTC()
	} else {
		var s string
		if json.Unmarshal(x.Time, &s) == nil {
			at, _ = time.Parse(time.RFC3339, s)
		}
		at = at.UTC()
	}
	action := ocsfNames[strings.ToLower(x.Activity)]
	if action == "" {
		action = ocsfCodes[x.Class][x.ActivityID]
	}
	u := x.Actor.User
	if x.Metadata.UID == "" || len(x.Metadata.UID) > 200 || at.IsZero() || action == "" || u.UID == "" && u.Name == "" && u.Email == "" {
		return Parsed{At: at}, ProblemMalformed
	}
	ev := Event{At: at, Key: "ocsf/" + x.Metadata.UID, Ref: clip(x.Metadata.UID, 100), Action: action, Outcome: OutcomeUnknown, Native: clip(strings.ToUpper(firstOf(x.API.Operation, x.Activity, action)), 60),
		Client: clip(x.Request.Agent, 64), Address: clip(x.Src.IP, 64), Who: Who{Name: clip(u.Name, maxName), Email: clip(u.Email, maxName)}}
	if u.UID != "" {
		ev.Who.IDs = []string{clip(u.UID, maxName)}
	}
	switch x.Status {
	case 1:
		ev.Outcome = OutcomeSuccess
	case 2:
		ev.Outcome = OutcomeDenied
	}
	switch {
	case len(x.Resources) > 0:
		r := x.Resources[0]
		ev.What = What{Namespace: clip(r.Namespace, maxName), Path: clip(r.Name, 2048)}
		if r.UID != "" {
			ev.What.IDs = []string{clip(r.UID, 2048)}
		}
	case x.Table.Name != "":
		ev.What = What{Namespace: clip(x.Database.Name, maxName), Path: clip(x.Table.Name, 2048)}
		if x.Table.UID != "" {
			ev.What.IDs = []string{clip(x.Table.UID, 2048)}
		}
	case x.File.Path != "":
		ev.What = What{Path: clip(x.File.Path, 2048)}
		if x.File.UID != "" {
			ev.What.IDs = []string{clip(x.File.UID, 2048)}
		}
	}
	switch {
	case x.Traffic.Rows > 0:
		ev.Volume, ev.Unit = x.Traffic.Rows, UnitRows
	case x.Traffic.Out > 0:
		ev.Volume, ev.Unit, ev.Transfer = x.Traffic.Out, UnitBytes, true
	}
	return Parsed{At: at, Events: []Event{ev}}, nil
}
