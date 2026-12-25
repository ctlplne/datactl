package ldap

import (
	"context"
	"crypto/tls"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

// rootDSE is the server's description of itself, read without any base DN.
type rootDSE struct {
	vals map[string][]string
}

func (r *rootDSE) first(name string) string {
	if v := r.vals[strings.ToLower(name)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (r *rootDSE) all(name string) []string { return r.vals[strings.ToLower(name)] }

func (r *rootDSE) has(name, value string) bool {
	return slices.ContainsFunc(r.all(name), func(v string) bool { return strings.EqualFold(v, value) })
}

// isAD reports whether the server speaks the Active Directory dialect: the
// capability OID of Active Directory (also set by Samba AD).
func (r *rootDSE) isAD() bool {
	return r.has("supportedCapabilities", "1.2.840.113556.1.4.800") || r.first("dsServiceName") != ""
}

var rootAttrs = []string{"namingContexts", "defaultNamingContext", "configurationNamingContext", "rootDomainNamingContext",
	"supportedControl", "supportedExtension", "supportedFeatures", "supportedLDAPVersion", "supportedSASLMechanisms", "supportedCapabilities",
	"vendorName", "vendorVersion", "subschemaSubentry", "objectClass", "configContext", "monitorContext",
	"dsServiceName", "serverName", "highestCommittedUSN", "domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
	"supportedLDAPPolicies", "isSynchronized", "dnsHostName", "currentTime"}

func (s *session) rootDSE(ctx context.Context) (*rootDSE, error) {
	if s.root != nil {
		return s.root, nil
	}
	r := &rootDSE{vals: map[string][]string{}}
	var found bool
	err := s.retrying(ctx, func() error {
		_, err := s.search(ctx, searchReq{base: "", scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: rootAttrs}, func(e *goldap.Entry) error {
			found = true
			for _, a := range e.Attributes {
				for i, val := range a.Values {
					if len(a.ByteValues) > i {
						val = string(a.ByteValues[i])
					}
					t, _ := validText(val)
					r.vals[strings.ToLower(a.Name)] = append(r.vals[strings.ToLower(a.Name)], t)
				}
			}
			return nil
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, newErr(KindMalformed, "search", s.server.String(), 0, "the root DSE was empty", nil)
	}
	s.root = r
	return r, nil
}

var functionalLevels = map[string]string{"0": "Windows 2000", "1": "Windows Server 2003 interim", "2": "Windows Server 2003", "3": "Windows Server 2008",
	"4": "Windows Server 2008 R2", "5": "Windows Server 2012", "6": "Windows Server 2012 R2", "7": "Windows Server 2016", "10": "Windows Server 2025"}

// product names the server and its version as far as the root DSE says.
func (r *rootDSE) product() string {
	switch {
	case r.isAD():
		lvl := r.first("domainControllerFunctionality")
		name := "Active Directory"
		if l, ok := functionalLevels[lvl]; ok {
			name += " (domain controller functional level " + l + ")"
		} else if lvl != "" {
			name += " (domain controller functional level " + lvl + ")"
		}
		return name + "; Samba AD reports the same attributes"
	case r.first("vendorName") != "":
		return strings.TrimSpace(r.first("vendorName") + " " + r.first("vendorVersion"))
	case r.has("objectClass", "OpenLDAProotDSE") || r.first("configContext") != "":
		return "OpenLDAP (version is not published in the root DSE)"
	}
	return "LDAPv3 server (the root DSE names no product)"
}

// deltaMode says how incremental reads would work on this server.
func (r *rootDSE) deltaMode() string {
	switch {
	case r.isAD() && r.first("highestCommittedUSN") != "":
		return "uSNChanged"
	case r.first("vendorName") != "" || r.has("objectClass", "OpenLDAProotDSE"):
		return "modifyTimestamp"
	}
	return "none"
}

// Check proves the read works without writing anything, and reports what the
// account can and cannot see.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Properties: map[string]string{}}
	if err := s.ensure(ctx); err != nil {
		return rep, err
	}
	rep.Reachable = true
	rep.Properties["server"] = s.server.String()
	if s.st.bindDN == "" {
		rep.Warnings = append(rep.Warnings, "no bind account is set: the connector binds anonymously, and most directories hide most attributes from anonymous readers")
	}
	if !s.secure {
		rep.Warnings = append(rep.Warnings, "tls_mode none: the connection is in clear text, so every attribute read, and the bind password if one is set, can be read or changed on the network")
		rep.Properties["tls"] = "none"
	} else if st, ok := s.tlsState(); ok {
		rep.Properties["tls"] = tlsVersion(st.Version) + " " + tls.CipherSuiteName(st.CipherSuite) + ", certificate chain and host name verified"
	}
	if s.policy != nil && s.policy.passwordExpiresIn >= 0 {
		days := s.policy.passwordExpiresIn / 86400
		rep.Properties["bind_password_expires_in_days"] = strconv.Itoa(days)
		if days <= 14 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("the bind account's password expires in %d days; the scan will fail with %s when it does", days, KindPasswordExpired))
		}
	}

	root, err := s.rootDSE(ctx)
	if err != nil {
		rep.Missing = append(rep.Missing, "root DSE: "+err.Error())
	} else {
		rep.Product = root.product()
		if nc := root.all("namingContexts"); len(nc) > 0 {
			rep.Properties["naming_contexts"] = strings.Join(nc, "; ")
		}
		if d := root.first("defaultNamingContext"); d != "" {
			rep.Properties["default_naming_context"] = d
		}
		rep.Properties["delta_mode"] = root.deltaMode()
		if !root.has("supportedControl", oidPaging) {
			rep.Missing = append(rep.Missing, "the server does not list paged results (1.2.840.113556.1.4.319): large directories cannot be read completely and the read will stop at the server size limit")
		}
		rep.Properties["paged_results"] = strconv.FormatBool(root.has("supportedControl", oidPaging))
		if root.isAD() {
			rep.Properties["dialect"] = "active_directory"
		}
		if s.d.Kind == KindAD && !root.isAD() {
			rep.Warnings = append(rep.Warnings, "this source is configured as Active Directory but the server does not look like it; use the ldap connector and a preset, or check the server address")
		}
		if s.d.Kind == KindLDAP && root.isAD() {
			rep.Warnings = append(rep.Warnings, "the server is Active Directory; use the active_directory connector so that the primary group, ranges, SIDs and account flags are read")
		}
		s.checkNamingContexts(&rep, root)
	}

	s.checkIdentity(ctx, &rep, root)
	s.checkLimits(ctx, &rep, root)
	s.checkBases(ctx, &rep, root)
	return rep, nil
}

func (s *session) tlsState() (tls.ConnectionState, bool) {
	if s.l == nil {
		return tls.ConnectionState{}, false
	}
	return s.l.TLSConnectionState()
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	}
	return "TLS"
}

func (s *session) checkNamingContexts(rep *connector.CheckReport, root *rootDSE) {
	ncs := append(root.all("namingContexts"), root.all("defaultNamingContext")...)
	if len(ncs) == 0 {
		return
	}
	for _, b := range s.st.bases {
		covered := false
		for _, nc := range ncs {
			if dnUnder(b, nc) {
				covered = true
			}
		}
		if !covered {
			rep.Missing = append(rep.Missing, "search base "+b+" is not below any naming context of the server; a referral to another server is expected")
		}
	}
}

// checkIdentity reports who the server believes the account is and, when it
// can be told, whether that account is more privileged than the connector
// needs.
func (s *session) checkIdentity(ctx context.Context, rep *connector.CheckReport, root *rootDSE) {
	if s.st.bindDN == "" {
		rep.Identity = "anonymous"
		return
	}
	identity, unconfirmed := "", "the server does not support the Who Am I extended operation, so the identity is the configured bind account and was not confirmed by the server"
	if root != nil && (root.has("supportedExtension", oidWhoAmI) || len(root.all("supportedExtension")) == 0) {
		s.op("extended:" + oidWhoAmI)
		if res, err := s.l.WhoAmI(nil); err == nil && res.AuthzID != "" {
			identity, _ = validText(res.AuthzID)
			unconfirmed = ""
		} else if err != nil {
			unconfirmed = "who am I: " + safeErr("whoami", s.server.String(), err).Error()
		}
	}
	// Active Directory also says which identifiers the signed-in account has,
	// whatever name was used to sign in.
	token := s.ownToken(ctx, root)
	self := s.accountOf(ctx, root, token)
	if self != "" {
		unconfirmed = ""
	} else {
		self = s.findSelf(ctx, rep, root, identity)
	}
	if unconfirmed != "" {
		rep.Missing = append(rep.Missing, unconfirmed)
	}
	if rep.Identity = identity; identity == "" {
		rep.Identity = s.st.bindDN
	}
	if self != "" && !strings.EqualFold(self, rep.Identity) {
		rep.Identity += " (" + self + ")"
	}
	// Privileges.
	if self != "" || len(token) > 0 {
		s.checkPrivileges(ctx, rep, root, self, token)
	}
}

// ownToken reads the security identifiers of the signed-in account and of all
// its groups from the root DSE of an Active Directory server.
func (s *session) ownToken(ctx context.Context, root *rootDSE) [][]byte {
	if root == nil || !root.isAD() {
		return nil
	}
	var sids [][]byte
	_, _ = s.search(ctx, searchReq{base: "", scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: []string{"tokenGroups"}}, func(e *goldap.Entry) error {
		if a := newView(e).by["tokengroups"]; a != nil {
			sids = append(sids, a.ByteValues...)
		}
		return nil
	})
	return sids
}

// accountOf finds the account among the identifiers of a token. The others are
// groups and well-known identities.
func (s *session) accountOf(ctx context.Context, root *rootDSE, token [][]byte) string {
	var domain []string
	for _, b := range token {
		if sid, err := sidString(b); err == nil && strings.HasPrefix(sid, "S-1-5-21-") {
			domain = append(domain, "(objectSid="+goldap.EscapeFilter(string(b))+")")
		}
	}
	for part := range slices.Chunk(domain, 50) {
		var dn string
		_, err := s.search(ctx, searchReq{base: root.first("defaultNamingContext"), scope: goldap.ScopeWholeSubtree, filter: "(&(objectClass=user)(|" + strings.Join(part, "") + "))", attrs: []string{"1.1"}, limit: 1}, func(e *goldap.Entry) error {
			dn = e.DN
			return nil
		})
		if err == nil && dn != "" {
			return dn
		}
	}
	return ""
}

func safeErr(op, server string, err error) error { return classify(op, server, err, nil) }

// findSelf resolves the bound entry's DN.
func (s *session) findSelf(ctx context.Context, rep *connector.CheckReport, root *rootDSE, authz string) string {
	if dn, ok := strings.CutPrefix(authz, "dn:"); ok && dn != "" {
		return dn
	}
	if _, err := goldap.ParseDN(s.st.bindDN); err == nil && strings.Contains(s.st.bindDN, "=") {
		return s.st.bindDN
	}
	// A user principal name or a short name: look the account up. The value
	// is escaped; it is the operator's own setting, but a filter is built from
	// it, so it gets the same treatment as any other value.
	//
	// Active Directory also accepts DOMAIN\name, and name@domain for accounts
	// that have no principal name of their own. The account is often outside
	// the search bases, which name the people to read.
	name, short, bases := goldap.EscapeFilter(s.st.bindDN), s.st.bindDN, s.st.bases
	if _, after, ok := strings.Cut(short, `\`); ok {
		short = after
	}
	if root != nil && root.isAD() {
		domain := root.first("defaultNamingContext")
		if i := strings.LastIndexByte(short, '@'); i > 0 && strings.EqualFold(short[i+1:], dnsName(domain)) {
			short = short[:i]
		}
		if domain != "" {
			bases = []string{domain}
		}
	}
	filter := "(|(userPrincipalName=" + name + ")(sAMAccountName=" + goldap.EscapeFilter(short) + ")(uid=" + name + "))"
	var dn string
	for _, base := range bases {
		_, err := s.search(ctx, searchReq{base: base, scope: goldap.ScopeWholeSubtree, filter: filter, attrs: []string{"1.1"}, limit: 2}, func(e *goldap.Entry) error {
			if dn == "" {
				dn = e.DN
			}
			return nil
		})
		if err == nil && dn != "" {
			return dn
		}
	}
	rep.Missing = append(rep.Missing, "the bind account was not found under the search bases, so its group memberships and rights cannot be assessed")
	return ""
}

// dnsName turns DC=corp,DC=example,DC=org into corp.example.org.
func dnsName(dn string) string {
	p, err := goldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	var parts []string
	for _, rdn := range p.RDNs {
		if len(rdn.Attributes) != 1 || !strings.EqualFold(rdn.Attributes[0].Type, "dc") {
			return ""
		}
		parts = append(parts, rdn.Attributes[0].Value)
	}
	return strings.Join(parts, ".")
}

// Well-known privileged groups, by relative identifier (domain groups) or
// whole SID (built-in groups).
var privilegedRIDs = map[uint32]string{
	500: "Administrator account", 512: "Domain Admins", 516: "Domain Controllers", 518: "Schema Admins", 519: "Enterprise Admins",
	520: "Group Policy Creator Owners", 521: "Read-only Domain Controllers", 526: "Key Admins", 527: "Enterprise Key Admins",
}

var privilegedBuiltin = map[string]string{
	"S-1-5-32-544": "Administrators", "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators",
	"S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators", "S-1-5-32-552": "Replicators",
}

var directoryManagerDNs = []string{"cn=directory manager", "cn=manager,", "cn=admin,", "cn=root,", "cn=directory administrator"}

func (s *session) checkPrivileges(ctx context.Context, rep *connector.CheckReport, root *rootDSE, self string, sids [][]byte) {
	if root != nil && root.isAD() {
		var adminCount string
		var err error
		if self != "" {
			_, err = s.search(ctx, searchReq{base: self, scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: []string{"tokenGroups", "adminCount", "objectSid", "userAccountControl"}}, func(e *goldap.Entry) error {
				v := newView(e)
				adminCount = v.str("adminCount")
				if a := v.by["tokengroups"]; a != nil && len(sids) == 0 {
					sids = append(sids, a.ByteValues...)
				}
				return nil
			})
		}
		if err != nil && len(sids) == 0 {
			rep.Missing = append(rep.Missing, "own group memberships (tokenGroups) could not be read, so excessive rights cannot be assessed: "+safeErr("search", s.server.String(), err).Error())
			return
		}
		var hits []string
		for _, b := range sids {
			sid, err := sidString(b)
			if err != nil {
				continue
			}
			if n, ok := privilegedBuiltin[sid]; ok {
				hits = append(hits, n+" ("+sid+")")
			} else if _, rid, ok := sidParts(sid); ok && strings.HasPrefix(sid, "S-1-5-21-") {
				if n, ok := privilegedRIDs[rid]; ok {
					hits = append(hits, n+" (RID "+strconv.FormatUint(uint64(rid), 10)+")")
				}
			}
		}
		sort.Strings(hits)
		for _, h := range hits {
			rep.Excess = append(rep.Excess, "the bind account is, directly or through nesting, a member of "+h+"; a read-only account needs no such membership")
		}
		if adminCount == "1" && len(hits) == 0 {
			rep.Warnings = append(rep.Warnings, "the bind account has adminCount=1: it is, or once was, a member of a protected administrative group")
		}
		rep.Properties["bind_account_privileged_groups"] = strconv.Itoa(len(hits))
		return
	}
	low := strings.ToLower(normDN(self))
	for _, m := range directoryManagerDNs {
		if strings.HasPrefix(low, m) {
			rep.Excess = append(rep.Excess, "the bind account looks like the directory's root or manager account, which bypasses access control and can write; create a dedicated account that can only read")
			break
		}
	}
	// memberOf, when the server maintains it.
	var groups []string
	_, err := s.search(ctx, searchReq{base: self, scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: []string{"memberOf", "isMemberOf"}}, func(e *goldap.Entry) error {
		v := newView(e)
		groups = append(groups, v.strs("memberOf")...)
		groups = append(groups, v.strs("isMemberOf")...)
		return nil
	})
	if err == nil {
		for _, g := range groups {
			n := strings.ToLower(rdnValue(g))
			if n == "directory administrators" || n == "administrators" || n == "admins" || n == "domain admins" {
				rep.Excess = append(rep.Excess, "the bind account is a member of the group "+rdnValue(g)+"; a read-only account needs no administrative membership")
			}
		}
	}
	rep.Properties["write_access"] = "not tested: the connector never writes, so write rights can only be inferred from identity and group membership"
}

// checkLimits learns the page size the server will honour and the limits it
// publishes.
func (s *session) checkLimits(ctx context.Context, rep *connector.CheckReport, root *rootDSE) {
	rep.Properties["page_size_requested"] = strconv.Itoa(s.st.pageSize)
	if root != nil && root.isAD() {
		cfgNC := root.first("configurationNamingContext")
		if cfgNC != "" {
			base := "CN=Default Query Policy,CN=Query-Policies,CN=Directory Service,CN=Windows NT,CN=Services," + cfgNC
			var limits []string
			_, err := s.search(ctx, searchReq{base: base, scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: []string{"lDAPAdminLimits"}}, func(e *goldap.Entry) error {
				limits = append(limits, newView(e).strs("lDAPAdminLimits")...)
				return nil
			})
			if err != nil {
				rep.Missing = append(rep.Missing, "the query policy (limits such as MaxPageSize and MaxValRange) is not readable; the page size is learnt from the server's answers instead")
			}
			for _, l := range limits {
				k, v, ok := strings.Cut(l, "=")
				if !ok {
					continue
				}
				switch strings.ToLower(k) {
				case "maxpagesize":
					rep.Properties["max_page_size"] = v
					if n, err := strconv.Atoi(v); err == nil && n > 0 && n < s.pageSize {
						s.pageSize = n
						rep.Warnings = append(rep.Warnings, "the server's MaxPageSize is "+v+"; pages are limited to that")
					}
				case "maxvalrange":
					rep.Properties["max_val_range"] = v
				case "maxresultsetsize":
					rep.Properties["max_result_set_size"] = v
				case "maxqueryduration":
					rep.Properties["max_query_duration_seconds"] = v
				case "maxtempTablesize", "maxtemptablesize":
					rep.Properties["max_temp_table_size"] = v
				}
			}
		}
	}
	rep.Properties["page_size"] = strconv.Itoa(s.pageSize)
	rep.Properties["request_timeout"] = s.st.timeout.String()
}

// checkBases reads from every base as proof, samples what attributes the
// account can see, and flags secrets it can read.
func (s *session) checkBases(ctx context.Context, rep *connector.CheckReport, root *rootDSE) {
	secretAttrs := []string{"userPassword", "unixUserPassword", "sambaNTPassword", "sambaLMPassword", "ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msDS-ManagedPassword"}
	need := []string{s.st.idAttr, "objectClass", "member", "uniqueMember", "memberUid"}
	if root != nil && root.isAD() {
		need = []string{s.st.idAttr, "objectSid", "userAccountControl", "primaryGroupID", "member"}
	}
	proven := false
	var proofs []string
	readable := map[string]bool{}
	secretHits := map[string]int{}
	sampled, dnIDs := 0, 0
	for _, base := range s.st.bases {
		for _, role := range []struct {
			name, filter string
		}{{"users", s.st.userFilter}, {"groups", s.st.groupFilter}} {
			const sample = 100
			attrs := append(slices.Clone(need), secretAttrs...)
			attrs = appendUnique(attrs, s.st.loginAttr)
			for _, a := range []string{"entryUUID", "nsUniqueId", "objectGUID"} {
				attrs = appendUnique(attrs, a)
			}
			n := 0
			_, err := s.search(ctx, searchReq{base: base, scope: goldap.ScopeWholeSubtree, filter: role.filter, attrs: attrs, limit: sample}, func(e *goldap.Entry) error {
				n++
				v := newView(e)
				sampled++
				if _, basis := s.idOf(v); basis == "dn" {
					dnIDs++
				}
				for _, a := range need {
					if v.has(a) {
						readable[strings.ToLower(a)] = true
					}
				}
				for _, a := range secretAttrs {
					if t := v.by[strings.ToLower(a)]; t != nil && (len(t.Values) > 0 || len(t.ByteValues) > 0) {
						secretHits[a]++
					}
				}
				return nil
			})
			if err != nil {
				switch KindOf(err) {
				case KindNoSuchObject:
					rep.Missing = append(rep.Missing, "search base "+base+" does not exist or is not visible to this account")
				case KindInsufficientAccess:
					rep.Missing = append(rep.Missing, "the account may not read "+role.name+" under "+base)
				default:
					rep.Missing = append(rep.Missing, role.name+" under "+base+" could not be read: "+err.Error())
				}
				continue
			}
			if n == 0 {
				rep.Missing = append(rep.Missing, "no "+role.name+" were returned under "+base+": the filter matches nothing or the account cannot see them")
				continue
			}
			proven = true
			proofs = append(proofs, fmt.Sprintf("search base=%q scope=subtree filter=%q returned %d %s (limit %d)", base, role.filter, n, role.name, sample))
		}
	}
	for _, a := range need {
		if !readable[strings.ToLower(a)] && !strings.EqualFold(a, "uniqueMember") && !strings.EqualFold(a, "memberUid") && !strings.EqualFold(a, "member") {
			rep.Missing = append(rep.Missing, "attribute "+a+" was not returned for any sampled entry: it may not exist in this directory or the account may not read it")
		}
	}
	if !readable["member"] && !readable["uniquemember"] && !readable["memberuid"] && proven {
		rep.Missing = append(rep.Missing, "no membership attribute (member, uniqueMember, memberUid) was returned for any sampled group, so memberships cannot be read until the account may read them")
	}
	if dnIDs > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d of %d sampled entries have no readable %s, so their ID is their DN: renaming or moving such an entry looks like a delete and a create", dnIDs, sampled, s.st.idAttr))
	}
	names := make([]string, 0, len(secretHits))
	for a := range secretHits {
		names = append(names, a)
	}
	sort.Strings(names)
	for _, a := range names {
		rep.Excess = append(rep.Excess, fmt.Sprintf("the account can read the attribute %s on %d sampled entries; the connector never requests it for scans and discards the value, but the right is not needed", a, secretHits[a]))
	}
	if proven {
		rep.ReadProof = "bind, then " + strings.Join(proofs, "; ") + "; the identifier attribute " + s.st.idAttr + " of the first entries was read"
	} else {
		rep.ReadProof = "no search below the configured bases returned an entry"
		if len(rep.Missing) == 0 {
			rep.Missing = append(rep.Missing, "no search below the configured bases returned an entry")
		}
	}
	if len(s.referralsSeen()) > 0 {
		rep.Properties["referrals"] = strings.Join(s.referralsSeen(), "; ")
	}
}

// referralsSeen lists the referral targets met in this session with what was
// done about them.
func (s *session) referralsSeen() []string {
	var out []string
	for _, r := range s.referrals {
		state := "not followed (not a configured server)"
		switch {
		case r.followed:
			state = "followed (a configured server)"
		case r.allowed:
			state = "configured server, not followed"
		}
		switch {
		case r.empty:
			state = "not needed: it names only parts of the forest that hold no accounts"
		case r.underBase:
			state += ", names a DN below a search base"
		}
		out = append(out, r.host+" "+state)
	}
	sort.Strings(out)
	return out
}
