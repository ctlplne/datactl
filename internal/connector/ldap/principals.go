package ldap

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

// view gives case-insensitive access to the attributes of one entry. Servers
// return attribute names in their own case, and Active Directory appends
// options such as ;range=0-1499.
type view struct {
	e     *goldap.Entry
	by    map[string]*goldap.EntryAttribute
	dirty bool // some value was not valid UTF-8 or contained control characters
}

func newView(e *goldap.Entry) *view {
	v := &view{e: e, by: make(map[string]*goldap.EntryAttribute, len(e.Attributes))}
	for _, a := range e.Attributes {
		v.by[strings.ToLower(a.Name)] = a
	}
	return v
}

// raw returns the first value as bytes, or nil.
func (v *view) raw(name string) []byte {
	a := v.by[strings.ToLower(name)]
	if a == nil {
		return nil
	}
	if len(a.ByteValues) > 0 {
		return a.ByteValues[0]
	}
	if len(a.Values) > 0 {
		return []byte(a.Values[0])
	}
	return nil
}

// str returns the first value as safe text.
func (v *view) str(name string) string {
	a := v.by[strings.ToLower(name)]
	if a == nil || len(a.Values) == 0 && len(a.ByteValues) == 0 {
		return ""
	}
	var s string
	if len(a.ByteValues) > 0 {
		s = string(a.ByteValues[0])
	} else {
		s = a.Values[0]
	}
	out, ok := validText(s)
	if !ok {
		v.dirty = true
	}
	return out
}

// strs returns all values as safe text.
func (v *view) strs(name string) []string {
	a := v.by[strings.ToLower(name)]
	if a == nil {
		return nil
	}
	var raw []string
	if len(a.ByteValues) > 0 {
		raw = make([]string, len(a.ByteValues))
		for i, b := range a.ByteValues {
			raw[i] = string(b)
		}
	} else {
		raw = a.Values
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		t, ok := validText(s)
		if !ok {
			v.dirty = true
		}
		out = append(out, t)
	}
	return out
}

func (v *view) has(name string) bool { return v.by[strings.ToLower(name)] != nil }

// classes returns the lower-cased object classes.
func (v *view) classes() map[string]bool {
	vals := v.strs("objectClass")
	m := make(map[string]bool, len(vals))
	for _, c := range vals {
		m[strings.ToLower(c)] = true
	}
	return m
}

// Roles of an indexed entry.
const (
	roleUser    = 'u' // person, service account or computer
	roleGroup   = 'g'
	roleForeign = 'f' // AD foreign security principal
)

// idOf computes the stable provider ID of an entry and says how it was
// derived. objectGUID and the textual UUID attributes survive a rename or a
// move; the DN does not and is used only when nothing better exists.
func (s *session) idOf(v *view) (id, basis string) {
	if b := v.raw(s.st.idAttr); len(b) > 0 {
		switch {
		case strings.EqualFold(s.st.idAttr, "objectGUID") && len(b) == 16:
			if g, err := guidString(b); err == nil {
				return "guid:" + g, "objectGUID"
			}
		default:
			if u, ok := canonicalUUID(string(b)); ok {
				return "uuid:" + u, s.st.idAttr
			}
			if strings.EqualFold(s.st.idAttr, "objectGUID") {
				// textual GUID, as some proxies return it
				if u, ok := canonicalUUID(string(b)); ok {
					return "guid:" + u, "objectGUID"
				}
			}
			// An opaque but unique value from an operator-chosen attribute.
			if t, ok := validText(string(b)); ok && t != "" && len(t) <= 200 {
				return "attr:" + strings.ToLower(s.st.idAttr) + ":" + t, s.st.idAttr
			}
		}
	}
	// Fall back to the other well-known identifiers before the DN.
	if b := v.raw("entryUUID"); len(b) > 0 {
		if u, ok := canonicalUUID(string(b)); ok {
			return "uuid:" + u, "entryUUID"
		}
	}
	if b := v.raw("nsUniqueId"); len(b) > 0 {
		if u, ok := canonicalUUID(string(b)); ok {
			return "uuid:" + u, "nsUniqueId"
		}
	}
	return dnID(v.e.DN), "dn"
}

// sidOf returns the textual SID of an entry, or "".
func (v *view) sidOf() string {
	b := v.raw("objectSid")
	if len(b) == 0 {
		return ""
	}
	s, err := sidString(b)
	if err != nil {
		v.dirty = true
		return ""
	}
	return s
}

// identity says what kind of account an entry is, with the evidence.
type identity struct {
	kind       string // connector.Principal kind: user, service
	class      string // human, service, machine
	confidence string // certain or likely
	basis      []string
	directory  string // directory class, for example computer or gmsa
}

func (s *session) classify(v *view, uac uint64, hasUAC bool) identity {
	oc := v.classes()
	id := identity{kind: "user", class: "human", confidence: "likely"}
	switch {
	case oc["msds-groupmanagedserviceaccount"]:
		return identity{kind: "service", class: "service", confidence: "certain", directory: "gmsa", basis: []string{"objectClass=msDS-GroupManagedServiceAccount"}}
	case oc["msds-managedserviceaccount"]:
		return identity{kind: "service", class: "service", confidence: "certain", directory: "msa", basis: []string{"objectClass=msDS-ManagedServiceAccount"}}
	case oc["computer"]:
		id = identity{kind: "service", class: "machine", confidence: "certain", directory: "computer", basis: []string{"objectClass=computer"}}
		if hasUAC {
			switch {
			case uac&uacServerTrust != 0:
				id.basis = append(id.basis, "userAccountControl=SERVER_TRUST_ACCOUNT")
				id.directory = "domain_controller"
			case uac&uacWorkstationTrust != 0:
				id.basis = append(id.basis, "userAccountControl=WORKSTATION_TRUST_ACCOUNT")
			}
		}
		return id
	}
	if hasUAC {
		switch {
		case uac&uacInterdomainTrust != 0:
			return identity{kind: "service", class: "machine", confidence: "certain", directory: "trust", basis: []string{"userAccountControl=INTERDOMAIN_TRUST_ACCOUNT"}}
		case uac&(uacWorkstationTrust|uacServerTrust) != 0:
			return identity{kind: "service", class: "machine", confidence: "certain", directory: "computer", basis: []string{"userAccountControl=WORKSTATION_TRUST_ACCOUNT"}}
		}
	}
	if spns := v.strs("servicePrincipalName"); len(spns) > 0 {
		return identity{kind: "service", class: "service", confidence: "likely", directory: "user", basis: []string{"servicePrincipalName is set (" + strconv.Itoa(len(spns)) + ")"}}
	}
	person := oc["person"] || oc["inetorgperson"] || oc["organizationalperson"] || oc["nsperson"]
	switch {
	case oc["user"] && person:
		id.basis = []string{"objectClass=user", "objectClass=person"}
		id.directory = "user"
	case person:
		id.basis = []string{"objectClass=" + firstOf(oc, "inetorgperson", "nsperson", "organizationalperson", "person")}
		id.directory = "person"
	case oc["simplesecurityobject"] || oc["applicationprocess"] || oc["device"] || oc["applicationentity"]:
		return identity{kind: "service", class: "service", confidence: "likely", directory: "service",
			basis: []string{"objectClass=" + firstOf(oc, "simplesecurityobject", "applicationprocess", "device", "applicationentity"), "no person object class"}}
	case oc["posixaccount"] || oc["account"] || oc["nsaccount"]:
		if n, ok := parseUint(v.str("uidNumber")); ok && n > 0 && n < 1000 {
			return identity{kind: "service", class: "machine", confidence: "likely", directory: "system", basis: []string{"posixAccount without a person object class", "uidNumber below 1000"}}
		}
		id.basis = []string{"objectClass=" + firstOf(oc, "posixaccount", "nsaccount", "account"), "no person object class"}
		id.directory = "account"
		id.confidence = "weak"
	default:
		id.basis = []string{"matched the user filter; no object class identifies a person"}
		id.confidence = "weak"
		id.directory = "unknown"
	}
	return id
}

func firstOf(m map[string]bool, names ...string) string {
	for _, n := range names {
		if m[n] {
			return n
		}
	}
	return ""
}

// accountState holds the decoded state of an account.
type accountState struct {
	state       string // enabled, disabled, expired or locked
	enabled     *bool
	attrs       map[string]string
	hasEvidence bool
}

func boolp(b bool) *bool { return &b }

// state decodes the account state from Active Directory attributes, 389
// Directory Server's nsAccountLock, OpenLDAP's password policy overlay and
// shadow attributes.
func (s *session) state(v *view, uac uint64, hasUAC bool, now time.Time) accountState {
	a := accountState{state: "enabled", attrs: map[string]string{}}
	disabled, locked, expired, pwExpired := false, false, false, false
	known := false
	if hasUAC {
		known = true
		disabled = uac&uacAccountDisable != 0
		a.attrs["password_never_expires"] = strconv.FormatBool(uac&uacDontExpirePassword != 0)
		if uac&uacPasswdNotReqd != 0 {
			a.attrs["password_not_required"] = "true"
		}
		if uac&uacSmartcardRequired != 0 {
			a.attrs["smartcard_required"] = "true"
		}
		if uac&uacTrustedForDelegation != 0 {
			a.attrs["trusted_for_delegation"] = "true"
		}
	}
	// msDS-User-Account-Control-Computed is the server's own evaluation of
	// lockout and password expiry; lockoutTime alone does not say whether the
	// lockout duration has already passed.
	if c := v.str("msDS-User-Account-Control-Computed"); c != "" {
		if n, ok := parseUint(c); ok {
			locked = n&uacLockout != 0
			pwExpired = n&uacPasswordExpired != 0
			known = true
		}
	} else if lt := v.str("lockoutTime"); lt != "" {
		if _, st := filetime(lt); st == timeValid {
			locked = true
			a.attrs["lockout_note"] = "lockoutTime is set; the lockout may have lapsed (msDS-User-Account-Control-Computed was not readable)"
		}
		known = true
	}
	if ae := v.str("accountExpires"); ae != "" || hasUAC {
		t, st := filetime(ae)
		switch st {
		case timeValid:
			a.attrs["account_expires"] = t.Format(time.RFC3339)
			expired = !t.After(now)
		case timeUnset, timeNever:
			a.attrs["account_expires"] = "never"
		case timeInvalid:
			a.attrs["account_expires"] = "unknown"
			v.dirty = true
		}
		known = true
	}
	if pl := v.str("pwdLastSet"); pl != "" {
		t, st := filetime(pl)
		switch st {
		case timeValid:
			a.attrs["password_last_set"] = t.Format(time.RFC3339)
		case timeUnset:
			// Zero means the user must change the password at the next logon,
			// not that the password was never set.
			a.attrs["password_last_set"] = "must_change_at_next_logon"
			pwExpired = pwExpired || false
		case timeNever:
			a.attrs["password_last_set"] = "unknown"
		}
	}
	if ll := v.str("lastLogonTimestamp"); ll != "" {
		if t, st := filetime(ll); st == timeValid {
			a.attrs["last_logon"] = t.Format(time.RFC3339)
			a.attrs["last_logon_accuracy"] = "lastLogonTimestamp is replicated lazily and can lag the real logon by 14 days or more"
		}
	}
	// 389 Directory Server and Red Hat IdM.
	if nl := strings.ToLower(v.str("nsAccountLock")); nl != "" {
		known = true
		disabled = disabled || nl == "true"
	}
	if pe := v.str("passwordExpirationTime"); pe != "" {
		if t, ok := generalizedTime(pe); ok {
			pwExpired = pwExpired || !t.After(now)
			known = true
		}
	}
	// OpenLDAP ppolicy.
	if pl := v.str("pwdAccountLockedTime"); pl != "" {
		known = true
		if t, ok := generalizedTime(pl); ok {
			// 000001010000Z is the permanent lock marker.
			locked = locked || t.Year() <= 1 || !t.After(now)
		} else {
			locked = true
		}
	}
	if pe := v.str("pwdEndTime"); pe != "" {
		if t, ok := generalizedTime(pe); ok {
			a.attrs["account_expires"] = t.Format(time.RFC3339)
			expired = expired || !t.After(now)
			known = true
		}
	}
	// POSIX shadow: days since 1970-01-01.
	if se := v.str("shadowExpire"); se != "" {
		if n, err := strconv.ParseInt(se, 10, 64); err == nil && n >= 0 && n < 3_000_000 {
			t := time.Unix(n*86400, 0).UTC()
			a.attrs["account_expires"] = t.Format(time.RFC3339)
			expired = expired || !t.After(now)
			known = true
		}
	}
	switch {
	case disabled:
		a.state = "disabled"
	case expired:
		a.state = "expired"
	case locked:
		a.state = "locked"
	}
	if pwExpired {
		a.attrs["password_expired"] = "true"
	}
	if locked {
		a.attrs["locked"] = "true"
	}
	a.hasEvidence = known
	switch {
	case disabled || expired:
		a.enabled = boolp(false)
	case known:
		a.enabled = boolp(true)
	}
	return a
}

// principalAttrs lists everything a principal read asks for. Attributes the
// server does not know are ignored by it. Password hashes and other secrets
// are never in this list.
func (s *session) principalAttrs() []string {
	a := []string{"objectClass", "entryUUID", "nsUniqueId", "objectGUID", "objectSid", "distinguishedName",
		"cn", "displayName", "name", "mail", "userPrincipalName", "sAMAccountName", "uid", "uidNumber", "gidNumber", "primaryGroupID",
		"department", "departmentNumber", "manager", "servicePrincipalName", "groupType", "adminCount",
		"userAccountControl", "msDS-User-Account-Control-Computed", "accountExpires", "pwdLastSet", "lastLogonTimestamp", "lockoutTime",
		"nsAccountLock", "passwordExpirationTime", "pwdAccountLockedTime", "pwdEndTime", "shadowExpire",
		"whenCreated", "createTimestamp", "memberURL", "description"}
	for _, x := range []string{s.st.idAttr, s.st.loginAttr, s.st.nameAttr} {
		if x != "" {
			a = appendUnique(a, x)
		}
	}
	return a
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return list
		}
	}
	return append(list, v)
}

// displayName chooses the human name.
func (s *session) displayName(v *view) string {
	for _, a := range []string{s.st.nameAttr, "displayName", "cn", "name", s.st.loginAttr, "sAMAccountName", "uid"} {
		if a == "" {
			continue
		}
		if n := strings.TrimSpace(v.str(a)); n != "" {
			return clip(n, 300)
		}
	}
	return clip(rdnValue(v.e.DN), 300)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// principalOf builds the principal for an entry. resolve maps a DN to the ID
// of an indexed principal, or "" when the DN is not in the directory read.
func (s *session) principalOf(v *view, role byte, base string, now time.Time, resolve func(dn string) string) connector.Principal {
	id, idBasis := s.idOf(v)
	p := connector.Principal{Ref: connector.Ref{Namespace: base, ID: id, Path: v.e.DN}, Name: s.displayName(v)}
	attrs := map[string]string{"dn": clip(v.e.DN, 1000), "id_source": idBasis}
	sid := v.sidOf()
	if sid != "" {
		attrs["sid"] = sid
		if dom, _, ok := sidParts(sid); ok {
			p.Ref.Account = dom
		}
	}
	if login := v.str(s.st.loginAttr); login != "" {
		attrs["login"] = clip(login, 300)
	}
	if upn := v.str("userPrincipalName"); upn != "" {
		attrs["upn"] = clip(upn, 300)
	}
	if n := v.str("sAMAccountName"); n != "" {
		attrs["sam_account_name"] = clip(n, 300)
	}
	if n := v.str("uidNumber"); n != "" {
		attrs["uid_number"] = clip(n, 20)
	}
	if n := v.str("gidNumber"); n != "" {
		attrs["gid_number"] = clip(n, 20)
	}
	if t := v.str("whenCreated"); t != "" {
		attrs["created"] = clip(t, 40)
	} else if t := v.str("createTimestamp"); t != "" {
		attrs["created"] = clip(t, 40)
	}
	switch role {
	case roleGroup:
		p.Kind = "group"
		attrs["identity_class"] = "group"
		attrs["members_complete"] = "unknown"
		if gt := v.str("groupType"); gt != "" {
			if n, err := strconv.ParseInt(gt, 10, 64); err == nil {
				n32 := int32(n)
				attrs["group_security"] = map[bool]string{true: "security", false: "distribution"}[n32 < 0]
				switch {
				case n32&2 != 0:
					attrs["group_scope"] = "global"
				case n32&4 != 0:
					attrs["group_scope"] = "domain_local"
				case n32&8 != 0:
					attrs["group_scope"] = "universal"
				}
				if n32&1 != 0 {
					attrs["group_scope"] = "builtin"
				}
			}
		}
		if ac := v.str("adminCount"); ac == "1" {
			attrs["admin_count"] = "1"
		}
		if len(v.strs("memberURL")) > 0 {
			attrs["dynamic_group"] = "true"
		}
		if d := v.str("description"); d != "" {
			attrs["description"] = clip(d, 300)
		}
	case roleForeign:
		p.Kind = "external"
		attrs["identity_class"] = "external"
		attrs["resolution"] = "foreign_security_principal"
		attrs["directory_class"] = "foreignSecurityPrincipal"
		if sid != "" {
			p.Name = sid
		}
	default:
		var uac uint64
		var hasUAC bool
		if u := v.str("userAccountControl"); u != "" {
			uac, hasUAC = parseUint(u)
		}
		ident := s.classify(v, uac, hasUAC)
		p.Kind = ident.kind
		attrs["identity_class"] = ident.class
		attrs["identity_confidence"] = ident.confidence
		attrs["identity_basis"] = strings.Join(ident.basis, "; ")
		attrs["directory_class"] = ident.directory
		if ident.directory == "gmsa" || ident.directory == "msa" {
			attrs["managed_service_account"] = ident.directory
		}
		st := s.state(v, uac, hasUAC, now)
		attrs["account_state"] = st.state
		for k, val := range st.attrs {
			attrs[k] = val
		}
		p.Enabled = st.enabled
		if mail := strings.TrimSpace(v.str("mail")); mail != "" {
			p.Email = clip(mail, 320)
		}
		if d := v.str("department"); d != "" {
			attrs["department"] = clip(d, 300)
		} else if d := v.str("departmentNumber"); d != "" {
			attrs["department"] = clip(d, 300)
		}
		if m := v.str("manager"); m != "" {
			ref := resolve(m)
			if ref == "" {
				ref = dnID(m)
			}
			attrs["manager"] = clip(ref, 600)
		}
		if n := len(v.strs("servicePrincipalName")); n > 0 {
			attrs["service_principal_names"] = strconv.Itoa(n)
		}
	}
	if v.dirty {
		attrs["value_issues"] = "some values were not valid UTF-8 or held control characters and were repaired"
	}
	p.Attributes = attrs
	return p
}

// dnID is the ID of a principal known only by its DN, or an unresolved
// reference to one. A DN that is not valid UTF-8 is encoded, so that two
// different byte strings never share an ID after the store repairs text.
func dnID(dn string) string { return "dn:" + idSafe(normDN(dn)) }

func idSafe(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return "b64:" + base64.RawURLEncoding.EncodeToString([]byte(s))
}
