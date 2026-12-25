package slack

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

type identity struct {
	Team       string `json:"team_id"`
	TeamName   string `json:"team"`
	User       string `json:"user_id"`
	Bot        string `json:"bot_id"`
	Enterprise string `json:"enterprise_id"`
}

type user struct {
	ID          string `json:"id"`
	Team        string `json:"team_id"`
	Name        string `json:"name"`
	RealName    string `json:"real_name"`
	Deleted     bool   `json:"deleted"`
	Bot         bool   `json:"is_bot"`
	Admin       bool   `json:"is_admin"`
	Guest       bool   `json:"is_restricted"`
	SingleGuest bool   `json:"is_ultra_restricted"`
	Stranger    bool   `json:"is_stranger"`
	Profile     struct {
		Email string `json:"email"`
	} `json:"profile"`
}

type channel struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Private   bool     `json:"is_private"`
	IM        bool     `json:"is_im"`
	MPIM      bool     `json:"is_mpim"`
	Archived  bool     `json:"is_archived"`
	ExtShared bool     `json:"is_ext_shared"`
	OrgShared bool     `json:"is_org_shared"`
	Connected []string `json:"connected_team_ids"`
	User      string   `json:"user"` // the other side of a direct message
}

// public reports a channel that every full member can find, view and join.
func (c *channel) public() bool { return !c.Private && !c.IM && !c.MPIM }

type message struct {
	Type    string `json:"type"`
	Subtype string `json:"subtype"`
	TS      string `json:"ts"`
	User    string `json:"user"`
	Text    string `json:"text"`
	Thread  string `json:"thread_ts"`
	Replies *int   `json:"reply_count"`
	Latest  string `json:"latest_reply"`
	Edited  *struct {
		TS string `json:"ts"`
	} `json:"edited"`
}

type file struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Title     string   `json:"title"`
	Mimetype  string   `json:"mimetype"`
	Filetype  string   `json:"filetype"`
	Mode      string   `json:"mode"`
	External  bool     `json:"is_external"`
	Size      int64    `json:"size"`
	Created   int64    `json:"created"`
	User      string   `json:"user"`
	Public    bool     `json:"is_public"`
	PublicURL bool     `json:"public_url_shared"`
	Download  string   `json:"url_private"`
	Channels  []string `json:"channels"`
	Groups    []string `json:"groups"`
	IMs       []string `json:"ims"`
	Shares    struct {
		Public  map[string]json.RawMessage `json:"public"`
		Private map[string]json.RawMessage `json:"private"`
	} `json:"shares"`
}

// threaded reports a message that may have replies. Slack's pages do not say
// that history messages carry reply_count; without it, either of the other two
// marks of a parent is followed up.
func (m *message) threaded() bool {
	if m.Replies != nil {
		return *m.Replies > 0
	}
	return m.Thread == m.TS && m.TS != "" || m.Latest != ""
}

// stamp reads a Slack timestamp such as "1512085950.000216".
func stamp(ts string) time.Time {
	sec, frac, _ := strings.Cut(ts, ".")
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil || n < 0 || n > 1<<40 {
		return time.Time{}
	}
	var micro int64
	if len(frac) == 6 {
		micro, _ = strconv.ParseInt(frac, 10, 64)
	}
	return time.Unix(n, micro*1000).UTC()
}

func ts(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) + ".000000" }
