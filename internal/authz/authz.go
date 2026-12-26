// Package authz defines permissions, built-in roles and the effective access
// of a signed-in principal. Everything is denied unless a role binding grants
// it. Holding an administrative role never grants a view of customer content.
package authz

import (
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/ids"
)

// Permission names one kind of action.
type Permission string

const (
	PlatformTenants  Permission = "platform.tenants"  // create, suspend and list tenants
	PlatformSettings Permission = "platform.settings" // installation-wide settings, keys and egress
	PlatformHealth   Permission = "platform.health"   // detailed health of the installation

	UsersRead      Permission = "users.read"
	UsersManage    Permission = "users.manage"
	RolesManage    Permission = "roles.manage"
	SettingsManage Permission = "settings.manage"
	ServicesRead   Permission = "services.read"
	ServicesManage Permission = "services.manage" // workers, gateways, endpoints and integrations

	SourcesRead   Permission = "sources.read"
	SourcesManage Permission = "sources.manage"
	SourcesScan   Permission = "sources.scan"

	InventoryRead     Permission = "inventory.read"
	FindingsReview    Permission = "findings.review"
	ContentView       Permission = "content.view" // audited, time-limited look at source values
	ClassifiersManage Permission = "classifiers.manage"

	AccessRead      Permission = "access.read"
	OwnershipManage Permission = "ownership.manage"

	PoliciesRead    Permission = "policies.read"
	PoliciesAuthor  Permission = "policies.author"
	PoliciesApprove Permission = "policies.approve"
	PoliciesDeploy  Permission = "policies.deploy"
	DecisionsRead   Permission = "decisions.read"
	MailRead        Permission = "mail.read"    // metadata of mail that a gateway holds: sender, recipients, classes and reason, never content
	MailRelease     Permission = "mail.release" // release or refuse held mail

	AgentsRead   Permission = "agents.read"
	AgentsManage Permission = "agents.manage"
	GrantsIssue  Permission = "grants.issue"

	AIRead     Permission = "ai.read"
	AIManage   Permission = "ai.manage"   // declare, edit and reconcile entries of the AI inventory
	AIApprove  Permission = "ai.approve"  // approve or prohibit AI systems and accept their changes
	AIDiscover Permission = "ai.discover" // name the servers and files that discovery reads

	ExportManage Permission = "export.manage" // choose the systems that events are sent to

	ReviewsManage Permission = "reviews.manage" // start and end access review campaigns

	ExposureWeights   Permission = "exposure.weights"   // change how much each factor of the ranking counts
	ExposureChallenge Permission = "exposure.challenge" // say that one factor of one object should not count
	ExposureConfirm   Permission = "exposure.confirm"   // confirm or refuse such a challenge of somebody else

	ChangesRead    Permission = "changes.read"
	ChangesPropose Permission = "changes.propose"
	ChangesApprove Permission = "changes.approve"
	ChangesExecute Permission = "changes.execute"

	CasesRead   Permission = "cases.read"
	CasesWork   Permission = "cases.work"
	CasesManage Permission = "cases.manage" // escalation policies, routing and notification channels

	PrivacyRead    Permission = "privacy.read"
	PrivacyWork    Permission = "privacy.work"
	PrivacyApprove Permission = "privacy.approve"
	PrivacyFulfil  Permission = "privacy.fulfil"
	PrivacyManage  Permission = "privacy.manage" // deadline rules, retention of requests and the public form

	ActivityRead   Permission = "activity.read"   // who did what with data, which is monitoring of people
	ActivityManage Permission = "activity.manage" // detection thresholds, windows and retention

	ReportsRead    Permission = "reports.read"
	AuditRead      Permission = "audit.read"
	EvidenceExport Permission = "evidence.export"
	TenantExport   Permission = "tenant.export" // take a complete copy of everything away, and see what is left behind
	AssistantUse   Permission = "assistant.use"
)

// Role is a named set of permissions.
type Role struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Permissions []Permission `json:"permissions"`
	Platform    bool         `json:"platform,omitempty"` // assignable only in the platform tenant
	Privileged  bool         `json:"privileged"`         // requires a second factor
}

// readBase is what every human role can see inside its scope.
var readBase = []Permission{SourcesRead, InventoryRead, AccessRead, PoliciesRead, AgentsRead, AIRead, ChangesRead, CasesRead, ReportsRead}

func with(base []Permission, more ...Permission) []Permission {
	out := append(slices.Clone(base), more...)
	slices.Sort(out)
	return slices.Compact(out)
}

var roles = []Role{
	{ID: "platform_admin", Name: "Platform administrator", Platform: true, Privileged: true,
		Description: "Operates the installation: tenants, keys, network destinations, upgrades and backups. Sees no findings or content.",
		Permissions: with(nil, PlatformTenants, PlatformSettings, PlatformHealth, ServicesRead, AuditRead)},
	{ID: "tenant_admin", Name: "Tenant administrator", Privileged: true,
		Description: "Manages people, roles, sources and services of one tenant. Cannot approve own changes or view content.",
		Permissions: with(readBase, UsersRead, UsersManage, RolesManage, SettingsManage, ServicesRead, ServicesManage, SourcesManage, SourcesScan,
			OwnershipManage, CasesManage, AgentsManage, DecisionsRead, AuditRead, PlatformHealth, TenantExport, MailRead,
			AIManage, AIApprove, AIDiscover, ActivityRead, ActivityManage, ExposureWeights, ReviewsManage, ExportManage)},
	{ID: "security_analyst", Name: "Security analyst", Privileged: true,
		Description: "Investigates exposure, reviews findings, proposes changes and policies, works cases.",
		Permissions: with(readBase, UsersRead, SourcesScan, FindingsReview, ClassifiersManage, OwnershipManage, PoliciesAuthor, DecisionsRead,
			ChangesPropose, CasesWork, AssistantUse, AuditRead, MailRead, MailRelease, AIManage, ActivityRead, ActivityManage, ExposureChallenge, ReviewsManage)},
	{ID: "responder", Name: "Incident responder", Privileged: true,
		Description: "Works cases, contains exposure through reviewed changes and hands evidence to others.",
		Permissions: with(readBase, CasesWork, ChangesPropose, ChangesExecute, DecisionsRead, AuditRead, EvidenceExport, AssistantUse, ActivityRead)},
	{ID: "data_engineer", Name: "Data engineer",
		Description: "Connects sources and runs scans within its scope.",
		Permissions: with(nil, SourcesRead, SourcesManage, SourcesScan, InventoryRead, AccessRead, ServicesRead, CasesRead)},
	{ID: "data_owner", Name: "Data owner",
		Description: "Accepts responsibility for data, reviews its findings and access, and approves changes to it.",
		Permissions: with(nil, SourcesRead, InventoryRead, AccessRead, FindingsReview, ChangesRead, ChangesApprove, CasesRead, CasesWork, ReportsRead, ActivityRead, ExposureChallenge)},
	{ID: "data_steward", Name: "Data steward",
		Description: "Corrects classifications, maintains customer classes and labels.",
		Permissions: with(readBase, FindingsReview, ClassifiersManage, ChangesPropose, ExposureChallenge)},
	{ID: "policy_author", Name: "Policy author", Privileged: true,
		Description: "Writes, tests and deploys policies that another person approved.",
		Permissions: with(readBase, PoliciesAuthor, PoliciesDeploy, DecisionsRead, AssistantUse)},
	{ID: "approver", Name: "Independent approver", Privileged: true,
		Description: "Approves or refuses policies, exceptions and changes that someone else proposed.",
		Permissions: with(readBase, PoliciesApprove, ChangesApprove, DecisionsRead, AuditRead, MailRead, MailRelease, AIApprove, ExposureConfirm)},
	{ID: "change_operator", Name: "Change operator", Privileged: true,
		Description: "Executes approved provider changes and verifies their effect.",
		Permissions: with(readBase, ChangesPropose, ChangesExecute, CasesWork)},
	{ID: "ai_developer", Name: "AI developer",
		Description: "Registers agents and requests task grants for them.",
		Permissions: with(nil, InventoryRead, SourcesRead, PoliciesRead, AgentsRead, AgentsManage, AIRead, AIManage, GrantsIssue, DecisionsRead)},
	{ID: "privacy_officer", Name: "Privacy officer", Privileged: true,
		Description: "Runs privacy requests, processing records and assessments, and approves disclosures.",
		Permissions: with(readBase, PrivacyRead, PrivacyWork, PrivacyApprove, PrivacyManage, AuditRead, AssistantUse, ActivityRead)},
	{ID: "privacy_reviewer", Name: "Privacy reviewer", Privileged: true,
		Description: "Reviews matches and redactions for privacy requests without fulfilling them.",
		Permissions: with(nil, PrivacyRead, PrivacyWork, InventoryRead, SourcesRead, CasesRead)},
	{ID: "legal_approver", Name: "Legal approver", Privileged: true,
		Description: "Approves releases, deletions and legal holds that other people prepared.",
		Permissions: with(nil, PrivacyRead, PrivacyApprove)},
	{ID: "privacy_fulfiller", Name: "Privacy fulfilment", Privileged: true,
		Description: "Carries out approved privacy tasks in the systems that hold the data.",
		Permissions: with(nil, PrivacyRead, PrivacyFulfil, InventoryRead, SourcesRead, ChangesRead, ChangesExecute)},
	{ID: "content_reviewer", Name: "Content reviewer", Privileged: true,
		Description: "May request a time-limited, audited view of source values for a finding. Assign sparingly and with an end date.",
		Permissions: with(nil, SourcesRead, InventoryRead, ContentView)},
	{ID: "auditor", Name: "Auditor", Privileged: true,
		Description: "Reads audit records and exports evidence. Changes nothing.",
		Permissions: with(readBase, UsersRead, ServicesRead, DecisionsRead, PrivacyRead, AuditRead, EvidenceExport, ActivityRead)},
	{ID: "viewer", Name: "Viewer",
		Description: "Reads inventory, findings and reports within its scope.",
		Permissions: with(readBase)},
}

// Roles lists the built-in roles.
func Roles() []Role { return slices.Clone(roles) }

// LookupRole finds a built-in role.
func LookupRole(id string) (Role, bool) {
	i := slices.IndexFunc(roles, func(r Role) bool { return r.ID == id })
	if i < 0 {
		return Role{}, false
	}
	return roles[i], true
}

// Scope limits a binding.
type Scope struct {
	Type string   `json:"type"` // tenant, site or source
	ID   ids.UUID `json:"-"`
}

// Binding is one role held by a principal.
type Binding struct {
	Role      string
	Scope     Scope
	ExpiresAt *time.Time
}

// Access is the effective authority of a principal in one tenant.
type Access struct {
	tenant  map[Permission]bool
	sites   map[Permission][]ids.UUID
	sources map[Permission][]ids.UUID
	roles   []string
	priv    bool
}

// Resolve computes access from bindings. Expired bindings, unknown roles and
// platform roles outside the platform tenant grant nothing.
func Resolve(bindings []Binding, platformTenant bool, now time.Time) *Access {
	a := &Access{tenant: map[Permission]bool{}, sites: map[Permission][]ids.UUID{}, sources: map[Permission][]ids.UUID{}}
	for _, b := range bindings {
		r, ok := LookupRole(b.Role)
		if !ok || r.Platform && !platformTenant || b.ExpiresAt != nil && !b.ExpiresAt.After(now) {
			continue
		}
		if !slices.Contains(a.roles, r.ID) {
			a.roles = append(a.roles, r.ID)
		}
		a.priv = a.priv || r.Privileged
		for _, p := range r.Permissions {
			switch b.Scope.Type {
			case "tenant":
				a.tenant[p] = true
			case "site":
				a.sites[p] = append(a.sites[p], b.Scope.ID)
			case "source":
				a.sources[p] = append(a.sources[p], b.Scope.ID)
			}
		}
	}
	slices.Sort(a.roles)
	return a
}

// Restrict returns access limited to the listed permissions, for API tokens.
func (a *Access) Restrict(allowed []Permission) *Access {
	keep := func(p Permission) bool { return slices.Contains(allowed, p) }
	out := &Access{tenant: map[Permission]bool{}, sites: map[Permission][]ids.UUID{}, sources: map[Permission][]ids.UUID{}, roles: a.roles, priv: a.priv}
	for p := range a.tenant {
		if keep(p) {
			out.tenant[p] = true
		}
	}
	for p, v := range a.sites {
		if keep(p) {
			out.sites[p] = v
		}
	}
	for p, v := range a.sources {
		if keep(p) {
			out.sources[p] = v
		}
	}
	return out
}

// Roles lists role IDs that contributed.
func (a *Access) Roles() []string { return a.roles }

// Privileged reports whether any role requires a second factor.
func (a *Access) Privileged() bool { return a.priv }

// Can reports tenant-wide authority.
func (a *Access) Can(p Permission) bool { return a != nil && a.tenant[p] }

// CanSomewhere reports authority in at least one scope. Handlers that use it
// must filter rows with Filter.
func (a *Access) CanSomewhere(p Permission) bool {
	return a != nil && (a.tenant[p] || len(a.sites[p]) > 0 || len(a.sources[p]) > 0)
}

// CanOn reports authority over one source in one site.
func (a *Access) CanOn(p Permission, source, site ids.UUID) bool {
	if a == nil {
		return false
	}
	return a.tenant[p] || !site.IsNil() && slices.Contains(a.sites[p], site) || slices.Contains(a.sources[p], source)
}

// Filter returns the row filter for a permission. When all is true no filter
// applies. Queries add: AND ($all OR source_id = ANY($sources) OR site_id = ANY($sites)).
func (a *Access) Filter(p Permission) (all bool, sources, sites []string) {
	if a == nil {
		return false, []string{}, []string{}
	}
	return a.tenant[p], texts(a.sources[p]), texts(a.sites[p])
}

func texts(in []ids.UUID) []string {
	out := make([]string, 0, len(in))
	for _, u := range in {
		out = append(out, u.String())
	}
	return out
}

// Permissions lists tenant-wide permissions for the console.
func (a *Access) Permissions() []Permission {
	out := make([]Permission, 0, len(a.tenant))
	for p := range a.tenant {
		out = append(out, p)
	}
	slices.SortFunc(out, func(x, y Permission) int { return strings.Compare(string(x), string(y)) })
	return out
}

// ScopedPermissions lists permissions held only on some sites or sources.
func (a *Access) ScopedPermissions() []Permission {
	seen := map[Permission]bool{}
	for p := range a.sites {
		seen[p] = true
	}
	for p := range a.sources {
		seen[p] = true
	}
	var out []Permission
	for p := range seen {
		if !a.tenant[p] {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}
