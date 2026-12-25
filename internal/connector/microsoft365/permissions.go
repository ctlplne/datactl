package microsoft365

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// userSelect are the fields of a user that are read.
const userSelect = "id,displayName,userPrincipalName,mail,userType,accountEnabled"

// permission is the part of a driveItem permission that is read. The secrets of
// a link, its address and share ID, are never decoded.
type permission struct {
	ID    string   `json:"id"`
	Roles []string `json:"roles"`
	Link  *struct {
		Type             string `json:"type"`
		Scope            string `json:"scope"`
		PreventsDownload bool   `json:"preventsDownload"`
	} `json:"link"`
	GrantedTo  *identitySet  `json:"grantedToV2"`
	GrantedAll []identitySet `json:"grantedToIdentitiesV2"`
	Inherited  *struct {
		ID      string `json:"id"`
		DriveID string `json:"driveId"`
	} `json:"inheritedFrom"`
	Invitation *struct {
		Email string `json:"email"`
	} `json:"invitation"`
	Expires     string `json:"expirationDateTime"`
	HasPassword bool   `json:"hasPassword"`
}

// identitySet is a sharePointIdentitySet.
type identitySet struct {
	User        *spIdentity `json:"user"`
	Group       *spIdentity `json:"group"`
	SiteUser    *spIdentity `json:"siteUser"`
	SiteGroup   *spIdentity `json:"siteGroup"`
	SPGroup     *spIdentity `json:"sharePointGroup"`
	Application *spIdentity `json:"application"`
}

type spIdentity struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	LoginName   string `json:"loginName"`
}

// expires is the end of a permission. DateTime.MinValue means none.
func (p *permission) expires() time.Time {
	t, err := time.Parse(time.RFC3339, p.Expires)
	if err != nil || t.Year() < 1900 {
		return time.Time{}
	}
	return t.UTC()
}

// The audiences that stand for people nobody listed.
const (
	whoAnonymous    = "m365:anonymous"
	whoOrganization = "m365:organization"
	whoInternal     = "m365:internal" // everyone except external users
)

// grantee is one holder of a permission as the permission names it.
type grantee struct {
	kind     string // user, group, application, anonymous, organization, internal, sitegroup, invite or unknown
	id, name string
}

func (g grantee) key() string { return g.kind + ":" + g.id }

// claim recognises the two audiences that SharePoint names by claim. Microsoft
// Graph's reference does not document these login names; a real tenant has to
// confirm them. Anything that is not recognised stays a group that nobody can
// list, never nobody.
func claim(login string) string {
	switch {
	case strings.Contains(login, "|rolemanager|spo-grid-all-users/"):
		return "internal"
	case login == "c:0(.s|true":
		return "organization"
	}
	return ""
}

func (set *identitySet) grantee(siteID string) (grantee, bool) {
	if u := set.SiteUser; u != nil {
		if k := claim(u.LoginName); k != "" {
			return grantee{kind: k}, true
		}
	}
	switch {
	case set.User != nil && set.User.ID != "":
		return grantee{"user", set.User.ID, set.User.DisplayName}, true
	case set.Group != nil && set.Group.ID != "":
		return grantee{"group", set.Group.ID, set.Group.DisplayName}, true
	case set.SPGroup != nil && set.SPGroup.ID != "":
		return grantee{"sitegroup", siteID + ":" + set.SPGroup.ID, set.SPGroup.DisplayName}, true
	case set.SiteGroup != nil && set.SiteGroup.ID != "":
		return grantee{"sitegroup", siteID + ":" + set.SiteGroup.ID, set.SiteGroup.DisplayName}, true
	case set.Application != nil && set.Application.ID != "":
		return grantee{"application", set.Application.ID, set.Application.DisplayName}, true
	case set.SiteUser != nil && set.SiteUser.ID != "":
		return grantee{"sitegroup", siteID + ":user:" + set.SiteUser.ID, set.SiteUser.DisplayName}, true
	}
	return grantee{}, false
}

// grantees lists who a permission is for, in a stable order. existing reports
// a link that only points at access that people already have.
func (p *permission) grantees(siteID string) (out []grantee, existing bool) {
	add := func(set *identitySet) {
		if g, ok := set.grantee(siteID); ok {
			out = append(out, g)
		}
	}
	scope := ""
	if p.Link != nil {
		scope = p.Link.Scope
	}
	switch scope {
	case "existingAccess":
		return nil, true
	case "anonymous":
		return []grantee{{kind: "anonymous"}}, false
	case "organization":
		return []grantee{{kind: "organization"}}, false
	}
	if p.GrantedTo != nil {
		add(p.GrantedTo)
	}
	for i := range p.GrantedAll {
		add(&p.GrantedAll[i])
	}
	if len(out) == 0 && p.Invitation != nil && p.Invitation.Email != "" {
		out = append(out, grantee{"invite", strings.ToLower(p.Invitation.Email), strings.ToLower(p.Invitation.Email)})
	}
	if len(out) == 0 {
		// Somebody holds it, or could, and the answer does not say who. A link
		// for specific people that nobody has opened names nobody.
		if p.Link == nil || scope != "users" {
			out = append(out, grantee{kind: "unknown", id: p.ID, name: "Holders that Microsoft 365 does not name"})
		}
	}
	slices.SortFunc(out, func(a, b grantee) int { return strings.Compare(a.key(), b.key()) })
	return slices.CompactFunc(out, func(a, b grantee) bool { return a.key() == b.key() }), false
}

// signature is everything that has to be the same for two permissions of an
// item and its folder to be one inherited permission.
func (p *permission) signature() string {
	g, _ := p.grantees("")
	keys := make([]string, len(g))
	for i := range g {
		keys[i] = g[i].key()
	}
	link := []string{"", ""}
	if p.Link != nil {
		link = []string{p.Link.Type, p.Link.Scope}
	}
	b, _ := json.Marshal([]any{p.ID, slices.Sorted(slices.Values(p.Roles)), link, keys, p.Expires, p.HasPassword})
	return string(b)
}

// actions maps the documented roles. A role that is not documented gives at
// least reading.
func actions(roles []string) []string {
	out := []string{"list", "read"}
	for _, r := range roles {
		switch r {
		case "write":
			out = append(out, "write", "delete")
		case "owner":
			out = append(out, "write", "delete", "share", "admin")
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(out)))
}

// describe says what a permission is, for people.
func (p *permission) describe() string {
	role := strings.Join(p.Roles, " and ")
	if p.Link == nil {
		if role == "" {
			role = "unspecified"
		}
		return "direct grant of " + role
	}
	audience := map[string]string{"anonymous": "anyone with the link", "organization": "people in the organisation", "users": "specific people"}[p.Link.Scope]
	if audience == "" {
		audience = "an audience that is not named"
	}
	text := fmt.Sprintf("%s link for %s", map[string]string{"view": "view", "edit": "edit", "embed": "embed"}[p.Link.Type], audience)
	if p.Link.PreventsDownload {
		text += ", download blocked"
	}
	if p.HasPassword {
		text += ", with a password"
	}
	if t := p.expires(); !t.IsZero() {
		text += ", until " + t.Format(time.DateOnly)
	}
	return strings.TrimSpace(text)
}

// removable says why a permission cannot be removed by datactl, or "".
func (p *permission) removable() string {
	if slices.Contains(p.Roles, "owner") {
		return "it is an owner's permission"
	}
	if p.Link != nil {
		return ""
	}
	sets := []*identitySet{p.GrantedTo}
	for i := range p.GrantedAll {
		sets = append(sets, &p.GrantedAll[i])
	}
	for _, s := range sets {
		if s != nil && s.User == nil && s.Group == nil && (s.SiteGroup != nil || s.SPGroup != nil) {
			return "it belongs to a SharePoint group of the site; change it in the site"
		}
	}
	return ""
}
