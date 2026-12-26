package access

import (
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/ids"
)

// rules are what one kind of source does with its permission facts.
type rules struct {
	// edge reports whether a membership counts for an object, whether the member
	// has to take a step to use it, and a condition that stays open.
	edge func(e *Edge, o *Object) (counts, step bool, open string)
	// become reports whether the member can act as the group instead of itself.
	// It then has the group's rights and no longer its own.
	become func(e *Edge) bool
	// covers reports whether a grant on the object or a container around it
	// gives the action on the object, and what it leaves open.
	covers func(g *Grant, on *Object, o *Object, action string) (yes bool, open string)
	// personal reports a right that belongs to one identity and is not passed on
	// to members, such as the superuser attribute.
	personal func(g *Grant) bool
	// limits names conditions on the rows that a principal sees through a grant.
	limits func(e *Evaluator, g *Grant, p *Principal, held map[ids.UUID]hold) []string
	// needs lists rights that must exist besides the grant itself.
	needs func(o *Object, action string) []need
	// applies lets the provider ignore a grant for a principal, for example the
	// "other" file class for a member of the owning group.
	applies func(gr *Graph, g *Grant, p *Principal, held map[ids.UUID]hold, o *Object) bool
	// counts lets the provider choose among the grants that an identity holds,
	// where they do not simply add up. It returns a test for each of them.
	counts func(e *Evaluator, p *Principal, held map[ids.UUID]hold) func(g *Grant) bool
	// joins says which audiences that stand for people nobody listed include
	// an identity, so that it also holds what the audience was made part of.
	// Without it, everybody who signed in holds only what was granted to the
	// audience directly.
	joins func(audience, p *Principal) bool
	// denies: an explicit denial wins over every permission.
	denies bool
	// missing states which permission sources the connector does not read.
	missing string
}

// need is one further right the principal must hold.
type need struct {
	what string
	on   *Object
	ok   func(g *Grant) bool
	// also are containers on which the same right counts, where a right granted
	// higher up is inherited.
	also []*Object
	// entry rights are checked once, when the identity signs in. Acting as
	// somebody else later neither needs nor replaces them.
	entry bool
}

// always counts every membership as taken without a step. A condition that the
// connector wrote on it stays open.
func always(e *Edge, _ *Object) (bool, bool, string) { return true, false, e.Condition }

// ruleSets are the rules of each kind of source. A kind without an entry has
// genericRules.
var ruleSets = map[string]*rules{
	"kafka":              &kafkaRules,
	"dynamodb":           &dynamodbRules,
	"opensearch":         &searchRules,
	"okta":               &oktaRules,
	"aws_account":        &awsAccountRules,
	"azure_subscription": &azureSubscriptionRules,
	"azureblob":          &azureRules,
	"bigquery":           &bigqueryRules,
	"confluence":         &confluenceRules,
	"databricks":         &databricksRules,
	"files":              &filesRules,
	"gcp_project":        &gcpProjectRules,
	"gcs":                &gcsRules,
	"github":             &githubRules,
	"gitlab":             &gitlabRules,
	"googleworkspace":    &googleWorkspaceRules,
	"jira":               &jiraRules,
	"mariadb":            &mysqlRules,
	"microsoft365":       &microsoft365Rules,
	"mongodb":            &mongoRules,
	"mysql":              &mysqlRules,
	"postgres":           &postgresRules,
	"redshift":           &redshiftRules,
	"s3":                 &s3Rules,
	"slack":              &slackRules,
	"snowflake":          &snowflakeRules,
}

func rulesFor(kind string) *rules {
	if r, ok := ruleSets[kind]; ok {
		return r
	}
	return &genericRules
}

// genericRules suit sources whose grants already say what they give: direct
// grants, inherited grants on containers, and denials that win.
var genericRules = rules{
	edge: func(e *Edge, _ *Object) (bool, bool, string) { return true, !e.Inherits, e.Condition },
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) {
			return false, ""
		}
		if on != o && g.Attributes["scope"] == "this" {
			return false, ""
		}
		return true, g.Condition
	},
	denies: true,
}

// PostgreSQL ------------------------------------------------------------------

// Rights are additive and there are no denials. Members hold a role's rights
// when the membership inherits. With the SET option they can become the role,
// which replaces their own rights. Reading a table also needs USAGE on its
// schema and CONNECT on the database. Superuser and BYPASSRLS belong to the role
// itself and are never inherited.
var postgresRules = rules{
	edge: func(e *Edge, o *Object) (bool, bool, string) {
		if db := e.Attributes["database_id"]; db != "" && !slices.ContainsFunc(o.chain(), func(x *Object) bool { return x.Attributes["provider_id"] == db }) {
			return false, false, "" // ownership of another database
		}
		return e.Inherits, false, ""
	},
	become: func(e *Edge) bool { return e.Attributes["set_option"] == "true" },
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) {
			return false, ""
		}
		if on == o {
			return true, ""
		}
		return on.Kind == "database" && g.Attributes["implicit"] != "" && g.Attributes["implicit"] != "ownership", ""
	},
	personal: func(g *Grant) bool { return g.Attributes["implicit"] == "superuser" },
	limits: func(e *Evaluator, g *Grant, p *Principal, held map[ids.UUID]hold) []string {
		mode := e.o.Protection["row_level_security"]
		if mode == "" || mode == "disabled" || p.Attributes["bypass_rls"] == "true" || p.Attributes["superuser"] == "true" {
			return nil
		}
		if mode != "enabled_forced" {
			// Whoever holds the owner's rights counts as the owner, and owners see
			// every row unless the table forces its policies on them.
			for _, x := range e.grants[e.o.ID] {
				if h, ok := held[x.Principal]; ok && !h.step && x.Native == "OWNER" {
					return nil
				}
			}
		}
		if g.Condition != "" {
			return []string{g.Condition}
		}
		return []string{"only the rows that the table's row policies allow"}
	},
	needs: func(o *Object, action string) []need {
		if o.Kind == "database" || o.Kind == "schema" || action == "admin" {
			return nil
		}
		var out []need
		for _, c := range o.Within {
			switch c.Kind {
			case "schema":
				out = append(out, need{what: "USAGE on schema " + c.Name, on: c, ok: func(g *Grant) bool { return hasWord(g.Native, "USAGE") }})
			case "database":
				out = append(out, need{what: "CONNECT on database " + c.Name, on: c, ok: func(g *Grant) bool { return hasWord(g.Native, "CONNECT") }, entry: true})
			}
		}
		return out
	},
}

func hasWord(native, word string) bool {
	return slices.Contains(strings.Split(native, ","), word)
}

// MySQL and MariaDB ----------------------------------------------------------

// Global, table and column grants add up. Grants on a database do not: for one
// database only the entries with the best rank count, and what competes with
// what differs between the two products. A partial revoke takes a database out
// of the global grants of the account that holds it, and leaves what the
// account has through roles. A role that is not active at login needs SET ROLE.
// The connector documents how these rules were found, and a test compares them
// with real servers.
var mysqlRules = rules{
	edge: func(e *Edge, _ *Object) (bool, bool, string) {
		if e.Attributes["proxy"] == "true" {
			return true, true, "an authentication plug-in has to map the account"
		}
		return true, !e.Inherits, ""
	},
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) || g.Attributes["level"] == "definer" {
			return false, ""
		}
		if on == o {
			return g.Attributes["kind"] != "routine" || o.Kind != "database", g.Condition
		}
		return on.Kind == "database" && (g.Attributes["level"] == "global" || g.Attributes["level"] == "database") && g.Attributes["kind"] != "routine", g.Condition
	},
	counts: mysqlCounts,
}

func mysqlCounts(e *Evaluator, p *Principal, held map[ids.UUID]hold) func(g *Grant) bool {
	type entry struct {
		g    *Grant
		rank int
	}
	var entries []entry
	taken := map[ids.UUID]bool{} // principals whose global grants a partial revoke cuts
	roles := false
	for id, h := range held {
		if !h.step && id != p.ID && !e.g.principals[id].Broad() {
			roles = true
		}
	}
	for _, on := range e.o.chain() {
		for _, g := range e.grants[on.ID] {
			h, ok := held[g.Principal]
			switch {
			case !ok:
			case g.Deny && slices.Contains(g.Actions, e.action):
				taken[g.Principal] = true
			case !g.Deny && g.Attributes["level"] == "database" && !h.step:
				n, err := strconv.Atoi(g.Attributes["rank"])
				if err != nil {
					n = 0
				}
				entries = append(entries, entry{g, n})
			}
		}
	}
	best, own, exact := -1, map[ids.UUID]int{}, false
	for _, x := range entries {
		best = max(best, x.rank)
		if n, ok := own[x.g.Principal]; !ok || x.rank > n {
			own[x.g.Principal] = x.rank
		}
		exact = exact || x.g.Attributes["match"] == "exact"
	}
	return func(g *Grant) bool {
		switch g.Attributes["level"] {
		case "global":
			return !taken[g.Principal]
		case "database":
		default:
			return true
		}
		if h := held[g.Principal]; h.step {
			return true // which entries compete then depends on the roles the account chooses
		}
		n, _ := strconv.Atoi(g.Attributes["rank"])
		switch {
		case g.Attributes["rank_scope"] == "principal":
			return n == own[g.Principal]
		case roles:
			return !exact || g.Attributes["match"] == "exact"
		}
		return n == best
	}
}

// MongoDB ---------------------------------------------------------------------

// Rights are additive and there are no denials. A member holds the rights of
// every role it holds, and a role holds those of the roles it inherits. A grant
// on a database covers the collections in it, except the server's system
// collections, which no pattern on a database or on every collection reaches.
// The server has no row or field policies; a view is its own collection with
// its own grants. A server that does not enforce access control gives every
// right to the principal "anonymous", which counts as everybody.
var mongoRules = rules{
	edge: always,
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) {
			return false, ""
		}
		if on != o && strings.HasPrefix(o.Name, "system.") {
			return false, ""
		}
		return true, g.Condition
	},
	missing: "Users and roles that the server learns from LDAP authorization or from x509 role mapping are not stored in it and are not read. Network restrictions of an account are listed as an attribute and not evaluated.",
}

// S3 --------------------------------------------------------------------------

// An explicit denial wins. Policies name keys by pattern, and conditions such
// as a source network cannot be settled from the outside.
var s3Rules = rules{
	edge: always,
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) {
			return false, ""
		}
		if on == o {
			return true, g.Condition
		}
		if g.Attributes["resource_scope"] == "bucket" && action != "list" {
			return false, ""
		}
		pattern := g.Attributes["key_pattern"]
		if pattern == "" && g.Attributes["resource_scope"] == "objects" {
			pattern = "*"
		}
		if pattern != "" && !matchKey(pattern, keyOf(on, o)) {
			return false, ""
		}
		return true, g.Condition
	},
	applies: func(gr *Graph, g *Grant, p *Principal, _ map[ids.UUID]hold, _ *Object) bool {
		// "Everyone except": the named principals are outside.
		holder := gr.principals[g.Principal]
		return holder == nil || holder.Attributes["excluded"] == "" || !slices.Contains(strings.Split(holder.Attributes["excluded"], "|"), p.ProviderID)
	},
	denies:  true,
	missing: "Identity policies in IAM, organisation policies and object ACLs are not read, so further principals may have access.",
}

func keyOf(bucket, o *Object) string {
	return strings.TrimPrefix(strings.TrimPrefix(o.Path, bucket.Path), "/")
}

// matchKey matches the wildcards of S3 policies: * for any text including
// slashes and ? for one character.
func matchKey(pattern, key string) bool {
	p, k, star, mark := 0, 0, -1, 0
	for k < len(key) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == key[k] && pattern[p] != '*'):
			p++
			k++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, k
			p++
		case star >= 0:
			mark++
			p, k = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// Cloud accounts --------------------------------------------------------------

// Permissions add up and an explicit denial wins. A permission for every
// resource is recorded on the account, with the kinds of store it applies to.
// Every other grant is on one store. Conditions and whatever else a connector
// could not settle stay as text and keep the answer open.
func cloudRules(missing string) rules {
	return rules{
		edge: func(e *Edge, _ *Object) (bool, bool, string) { return true, !e.Inherits, e.Condition },
		covers: func(g *Grant, on, o *Object, action string) (bool, string) {
			if !slices.Contains(g.Actions, action) {
				return false, ""
			}
			if on == o {
				return true, g.Condition
			}
			kinds := g.Attributes["store_types"]
			if kinds == "" || !slices.Contains(strings.Fields(kinds), o.Attributes["store_type"]) {
				return false, "" // a grant on one store says nothing about another
			}
			return true, g.Condition
		},
		applies: func(gr *Graph, g *Grant, p *Principal, held map[ids.UUID]hold, o *Object) bool {
			if x := g.Attributes["excluded_from_grant"]; x != "" && slices.Contains(strings.Split(x, "|"), p.ProviderID) {
				return false
			}
			return s3Rules.applies(gr, g, p, held, o)
		},
		denies:  true,
		missing: missing,
	}
}

var awsAccountRules = cloudRules("Service and resource control policies, session policies, VPC endpoint policies, KMS key policies, network rules and the database's own users are not evaluated, so a denial there may stop somebody who is listed, and users of a database itself are not listed.")

var azureSubscriptionRules = cloudRules("The members of Entra groups, Azure Policy, network rules, shared keys and SAS tokens, Cosmos DB data roles and the database's own users are not read, so further people and programs may have access, and a rule there may stop some who are listed.")

var gcpProjectRules = cloudRules("The members of Google groups and domains, deny policies, organisation policies, VPC Service Controls, access control lists of buckets, Cloud SQL users and authorized networks are not evaluated, so further people may have access, and a rule there may stop some who are listed.")

// Azure Blob Storage ----------------------------------------------------------

// Role assignments, deny assignments, stored access policies, public access
// and the account key all grant on a container and everything in it. An ACL of
// a Data Lake file or folder grants on that object only, and the connector has
// already followed the execute rights on the folders above it: "traverse" is
// ok, missing or unknown. Within ACLs the owner is judged by the owner entry
// alone, and the entry for other never applies to the owner or to a member of
// the owning group. An explicit denial wins.
var azureRules = rules{
	edge: always,
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) {
			return false, ""
		}
		if g.Attributes["source"] != "acl" {
			return true, g.Condition
		}
		if on != o {
			return false, ""
		}
		switch g.Attributes["traverse"] {
		case "missing":
			return false, ""
		case "unknown":
			open := "needs execute permission on the folders above, which depends on group membership"
			if g.Condition != "" {
				open += "; " + g.Condition
			}
			return true, open
		}
		return true, g.Condition
	},
	applies: func(gr *Graph, g *Grant, p *Principal, held map[ids.UUID]hold, _ *Object) bool {
		if holder := gr.principals[g.Principal]; holder != nil && holder.Attributes["excluded"] != "" &&
			slices.Contains(strings.Split(holder.Attributes["excluded"], "|"), p.ProviderID) {
			return false
		}
		if g.Attributes["source"] != "acl" {
			return true
		}
		owner := "azure:principal:" + g.Attributes["acl_owner"]
		class := g.Attributes["acl_class"]
		switch {
		case class == "owner":
			return p.ProviderID == owner
		case p.ProviderID == owner:
			return false
		case class == "other":
			// Whoever has an entry of their own, or is in the owning group or
			// a named group, is judged by that entry and never by other.
			skip := strings.Split(g.Attributes["acl_named"], "|")
			skip = append(skip, "azure:principal:"+g.Attributes["acl_group"])
			for id := range held {
				if h := gr.principals[id]; h != nil && slices.Contains(skip, h.ProviderID) {
					return false
				}
			}
		}
		return true
	},
	denies:  true,
	missing: "Microsoft Entra group membership, ABAC conditions, issued SAS tokens, Azure Policy and private endpoint or firewall rules are not evaluated, so further principals may have access or reach it only from some networks.",
}

// Google Cloud Storage ---------------------------------------------------------

// IAM bindings on a bucket cover the bucket and every object in it; bindings on
// a managed folder cover the objects under its prefix and are recorded on the
// bucket with a key pattern, like S3 policies. Object ACLs grant on one object.
// Conditions stay as text and keep the answer open. Deny policies are not read.
var gcsRules = rules{
	edge: always,
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if on != o && g.Attributes["resource_scope"] == "object" {
			return false, "" // an ACL on one object says nothing about others
		}
		return s3Rules.covers(g, on, o, action)
	},
	applies: s3Rules.applies,
	denies:  true,
	missing: "Project IAM is read only where the connector was given the permission. Organisation and folder IAM, deny policies, VPC Service Controls and the members of Google groups are not read, so further principals may have access, and a deny policy may stop some that are listed.",
}

// Google Workspace --------------------------------------------------------------

// Google computes the permissions of each item, with what it inherits from
// folders and shared drives, and the connector records them on the item. So a
// grant applies to its own item and to nothing below it. A mailbox is the
// exception: whoever owns it reaches the messages and labels in it.
var googleWorkspaceRules = rules{
	edge: always,
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) || on != o && g.Attributes["source"] != "mailbox_owner" {
			return false, ""
		}
		return true, g.Condition
	},
	missing: "Gmail delegation, members of target audiences and of groups outside the customer, Cloud Identity policies and trust rules are not read, so further people may have access.",
}

// Files -----------------------------------------------------------------------

// The connector already evaluated the mode bits, the ACL and the directories on
// the way. What is left is the order of the classes: the owner is judged by the
// owner's bits only, and a member of the owning group never by the bits for
// others.
var filesRules = rules{
	edge: always,
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if on != o || !slices.Contains(g.Actions, action) {
			return false, ""
		}
		if slices.Contains(strings.Split(g.Attributes["uncertain_actions"], ","), action) {
			return true, "depends on " + g.Attributes["uncertain_reason"]
		}
		return true, g.Condition
	},
	applies: func(gr *Graph, g *Grant, p *Principal, held map[ids.UUID]hold, o *Object) bool {
		class := g.Attributes["class"]
		if owner := o.Attributes["owner_id"]; owner != "" && p.ProviderID == owner {
			return class == "owner"
		}
		if class != "other" {
			return true
		}
		group := o.Attributes["group_id"]
		for id := range held {
			if h := gr.principals[id]; h != nil && group != "" && h.ProviderID == group {
				return false
			}
		}
		return true
	},
	missing: "Root and processes with special capabilities can read every file.",
}

// Microsoft 365 ----------------------------------------------------------------

// Permissions add up and there are no denials. The connector reads the
// permissions of every file and folder, inherited ones included, so a grant on
// a drive or folder says nothing about what is in it. Channels and mailboxes
// pass their members on to what they hold. A sharing link is a group whose
// holders may be an audience: everyone in the organisation, which includes
// guests, or everyone except external users. A link for anyone does not make
// every account a reader: it takes the link, and the list names "anyone".
var microsoft365Rules = rules{
	edge: func(e *Edge, _ *Object) (bool, bool, string) { return true, false, e.Condition },
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) || on != o && g.Attributes["scope"] != "tree" {
			return false, ""
		}
		return true, g.Condition
	},
	joins: func(audience, p *Principal) bool {
		if audience.Kind != "everyone" || p.Kind != "user" && p.Kind != "external" {
			return false
		}
		return audience.Attributes["excludes_outside"] != "true" || !p.Outside()
	},
	missing: "Members of SharePoint site groups, site collection administrators, mailbox delegates, permissions of lists and policies such as conditional access or sharing restrictions of the tenant are not read, so further people may have access, and a policy may stop some who are listed.",
}

// Snowflake ---------------------------------------------------------------------

// Rights are additive and there are no denials. A role holds what the roles
// and database roles granted to it hold. A user holds at sign-in what PUBLIC
// and the active roles hold; another granted role needs USE ROLE. PUBLIC is a
// role that every user and role has, so what was granted to it comes along.
// Reading a table or stage also needs USAGE, or ownership, on its database and
// schema. A right on a database or schema passes on only where the connector
// says so, such as MANAGE GRANTS or IMPORTED PRIVILEGES. Row access and masking
// policies limit what a reader sees; their logic is not evaluated.
var snowflakeRules = rules{
	edge: func(e *Edge, _ *Object) (bool, bool, string) { return true, !e.Inherits, e.Condition },
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) || on != o && g.Attributes["scope"] != "tree" {
			return false, ""
		}
		return true, g.Condition
	},
	joins: func(audience, p *Principal) bool { return audience.Kind == "everyone" && p.Kind != "external" },
	limits: func(e *Evaluator, _ *Grant, _ *Principal, _ map[ids.UUID]hold) []string {
		var out []string
		if p := e.o.Protection["row_access_policy"]; p != "" {
			out = append(out, "only the rows that the row access policy "+p+" allows")
		} else if e.o.Protection["row_level_security"] == "unknown" {
			out = append(out, "whether a row access policy hides rows is unknown")
		}
		return out
	},
	needs: func(o *Object, action string) []need {
		if o.Kind == "database" || o.Kind == "schema" || action == "admin" || action == "share" {
			return nil
		}
		var out []need
		for _, c := range o.Within {
			if c.Kind == "database" || c.Kind == "schema" {
				out = append(out, need{what: "USAGE on " + c.Kind + " " + c.Name, on: c, ok: func(g *Grant) bool {
					return g.Native == "USAGE" || g.Native == "OWNERSHIP" || g.Native == "IMPORTED PRIVILEGES"
				}})
			}
		}
		return out
	},
	missing: "Secure views, stored procedures with owner's rights, the logic of row access and masking policies, session policies, network policies are not evaluated, future grants are shown only as far as the scanning role may see them, and ACCOUNT_USAGE shows grants up to three hours late.",
}

// BigQuery ---------------------------------------------------------------------

// IAM and dataset entries add up, and a right on a project or dataset covers
// what is in it. Conditions stay as text and keep the answer open. A group of
// people that stands for an authorised view passes on what it may read under
// that condition. Deny policies are not read. Row access policies and policy
// tags limit what a reader gets; who they let through is not read.
var bigqueryRules = rules{
	edge: func(e *Edge, _ *Object) (bool, bool, string) { return true, false, e.Condition },
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) || on != o && g.Attributes["scope"] != "tree" {
			return false, ""
		}
		return true, g.Condition
	},
	limits: func(e *Evaluator, _ *Grant, _ *Principal, _ map[ids.UUID]hold) []string {
		var out []string
		switch e.o.Protection["row_level_security"] {
		case "enabled":
			out = append(out, "only the rows that the row access policies allow, which may be none")
		case "unknown":
			out = append(out, "whether a row access policy hides rows is unknown")
		}
		return out
	},
	missing: "IAM deny policies, principal access boundaries, VPC Service Controls, the members of groups and domains, who may read columns with a policy tag and the grantees of row access policies are not read.",
}

// Slack -----------------------------------------------------------------------

// Rights are additive. A channel passes its members on to the messages in it; a
// file has its own grants, since being listed under a workspace says nothing
// about who reads it. A public link is for whoever has it and does not make
// every account a reader.
var slackRules = rules{
	edge: func(e *Edge, _ *Object) (bool, bool, string) { return true, false, e.Condition },
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) || on != o && g.Attributes["scope"] != "tree" {
			return false, ""
		}
		return true, g.Condition
	},
	joins:   func(*Principal, *Principal) bool { return false },
	missing: "Shares of a file into private conversations that the scanning account is not in are not reported by Slack, and private channels that it is not in are seen only on Enterprise Grid. Exports and data access that an owner has set up are not evaluated.",
}

// Redshift ---------------------------------------------------------------------

// Rights add up and there are no denials. Members of a group or role hold its
// rights without a step, and every user holds what PUBLIC holds. Reading a
// table also needs USAGE on its schema, or ownership of the schema; a superuser
// needs nothing else. A privilege on the tables of a schema or database covers
// them.
var redshiftRules = rules{
	edge: always,
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) || on != o && g.Attributes["scope"] != "tree" {
			return false, ""
		}
		return true, g.Condition
	},
	joins: func(audience, p *Principal) bool { return audience.Kind == "everyone" && p.Kind != "external" },
	limits: func(e *Evaluator, _ *Grant, p *Principal, _ map[ids.UUID]hold) []string {
		if p.Attributes["superuser"] == "true" {
			return nil
		}
		switch e.o.Protection["row_level_security"] {
		case "enabled":
			return []string{"only the rows that row-level security allows"}
		case "unknown":
			return []string{"whether row-level security hides rows is unknown"}
		}
		return nil
	},
	needs: func(o *Object, action string) []need {
		if o.Kind == "database" || o.Kind == "schema" || action == "admin" {
			return nil
		}
		var out []need
		for _, c := range o.Within {
			if c.Kind == "schema" {
				out = append(out, need{what: "USAGE on schema " + c.Name, on: c, ok: func(g *Grant) bool { return g.Native == "USAGE" || g.Native == "OWNER" }})
			}
		}
		return out
	},
	missing: "Grants that the user that reads cannot see are shown as gaps. IAM and Lake Formation permissions, views and procedures that run with their owner's rights, and the logic of policies are not evaluated.",
}

// Confluence and Jira ---------------------------------------------------------

// Rights add up and pass down the tree. A view restriction or an issue security
// level then asks for one thing more on every page or issue that has one, around
// the object as well as on it: the identity must be among those it names.
func treeCovers(g *Grant, on, o *Object, action string) (bool, string) {
	if !slices.Contains(g.Actions, action) || on != o && g.Attributes["scope"] != "tree" {
		return false, ""
	}
	return true, g.Condition
}

var confluenceRules = rules{
	edge:   always,
	covers: treeCovers,
	needs: func(o *Object, _ string) []need {
		var out []need
		for _, c := range o.chain() {
			if c.Protection["view_restriction"] != "" {
				out = append(out, need{what: "a place in the view restriction of " + c.Name, on: c, ok: func(g *Grant) bool { return g.Native == "view restriction" }})
			}
		}
		return out
	},
	missing: "Product access, rights of space and site administrators over restricted pages, space roles, public access links and restrictions of folders are not read.",
}

var jiraRules = rules{
	edge:   always,
	covers: treeCovers,
	needs: func(o *Object, _ string) []need {
		var out []need
		for _, c := range o.chain() {
			if v := c.Protection["comment_visibility"]; v != "" {
				out = append(out, need{what: "a place in the audience of " + c.Name, on: c, ok: func(g *Grant) bool { return g.Native == "comment visibility "+v }})
			}
			if level := c.Protection["security_level"]; level != "" {
				out = append(out, need{what: "a place in the security level of " + c.Name, on: c, ok: func(g *Grant) bool { return g.Native == "security level "+level }})
			}
		}
		return out
	},
	missing: "Product licences, attachments of restricted comments, and what filters, boards and dashboards are shared with are not evaluated.",
}

// GitHub ----------------------------------------------------------------------

// Rights add up: what the organisation grants over all repositories, and what
// visibility, teams, collaborators, keys and apps give on one.
var githubRules = rules{
	edge:    always,
	covers:  treeCovers,
	missing: "Single sign-on and IP allow lists, rights of enterprise owners and security managers, organisation roles and which repositories an app was limited to are not read.",
}

// GitLab ----------------------------------------------------------------------

// Rights add up: roles held directly, inherited from groups or brought by an
// invitation, what visibility opens, and deploy keys and tokens. The connector
// grants each part of a project on its own, so nothing further is asked.
var gitlabRules = rules{
	edge:    always,
	covers:  treeCovers,
	missing: "Protected branch rules, custom roles, external users, administrators of the instance and enforced single sign-on are not read.",
}

// Databricks ------------------------------------------------------------------

// Rights add up. A grant on the metastore, a catalog or a schema that the
// connector marks for the tree covers what is in it, on the kinds of object
// that the privilege is for. Reading also needs USE CATALOG and USE SCHEMA,
// which may be granted on the schema or inherited from the catalog. Recipients
// of shares are not among the account's users.
var databricksRules = rules{
	edge: always,
	covers: func(g *Grant, on, o *Object, action string) (bool, string) {
		if !slices.Contains(g.Actions, action) || on != o && g.Attributes["scope"] != "tree" {
			return false, ""
		}
		switch o.Kind {
		case "account", "database", "schema":
		default:
			if kinds := g.Attributes["applies"]; kinds != "" && !slices.Contains(strings.Fields(kinds), o.Kind) {
				return false, ""
			}
		}
		return true, g.Condition
	},
	joins: func(audience, p *Principal) bool { return audience.Kind == "everyone" && p.Kind != "external" },
	limits: func(e *Evaluator, _ *Grant, p *Principal, _ map[ids.UUID]hold) []string {
		var out []string
		switch e.o.Protection["row_level_security"] {
		case "enabled":
			out = append(out, "only the rows that the row filter allows, which may be none")
		case "unknown":
			out = append(out, "whether a row filter hides rows is unknown")
		}
		if d := e.o.Protection["deny_policy"]; d != "" {
			out = append(out, "a deny policy may remove this right: "+d)
		}
		if e.o.Protection["workspace_binding"] == "isolated" && p.Kind != "external" {
			out = append(out, "only from the workspaces that the catalog is bound to")
		}
		return out
	},
	needs: func(o *Object, action string) []need {
		if o.Kind == "account" || o.Kind == "database" || o.Kind == "schema" || action == "admin" {
			return nil
		}
		var out []need
		var above []*Object
		// The nearest container comes first, so what is above is gathered from
		// the top down.
		for i := len(o.Within) - 1; i >= 0; i-- {
			c := o.Within[i]
			switch c.Kind {
			case "database":
				out = append(out, need{what: "USE CATALOG on " + c.Name, on: c, ok: func(g *Grant) bool {
					return g.Native == "USE_CATALOG" || g.Native == "ALL_PRIVILEGES" || g.Native == "OWNER"
				}})
				above = append(above, c)
			case "schema":
				out = append(out, need{what: "USE SCHEMA on " + c.Name, on: c, also: slices.Clone(above), ok: func(g *Grant) bool {
					return g.Native == "USE_SCHEMA" || g.Native == "ALL_PRIVILEGES" || g.Native == "OWNER_USE" || g.Native == "OWNER" && g.Attributes["level"] == "schema"
				}})
			}
		}
		return out
	},
	missing: "IAM and cloud storage permissions, path access to the files of external tables, the functions of row filters, column masks and attribute-based policies, and what recipients of a share pass on are not evaluated.",
}

// Okta ------------------------------------------------------------------------

// An application is reached by those assigned to it, directly or through a
// group. Sign-on policies can still refuse, which is said.
var oktaRules = rules{
	edge:    always,
	covers:  treeCovers,
	missing: "Sign-on and authentication policies, network zones and administrator roles' own reach are not evaluated.",
}

// OpenSearch and Elasticsearch -----------------------------------------------

// Rights add up. The connector has matched the patterns of the roles against
// the indices, so a grant names what it is on.
var searchRules = func() rules {
	r := genericRules
	r.missing = "Users of LDAP, SAML and other outside realms are not listed, roles kept in files are not read, and rules on the network or at a proxy are not evaluated."
	return r
}()

// Apache Kafka ----------------------------------------------------------------

// ACLs add up and a denial wins. The connector has matched their resource
// patterns against the topics, so a grant names what it is on.
var kafkaRules = func() rules {
	r := genericRules
	r.missing = "Groups and roles of an authorizer other than the standard one, and rules on the network or at a proxy, are not evaluated."
	return r
}()

var dynamodbRules = cloudRules("Service control policies, session policies, VPC endpoint policies and KMS key policies are not read, and permission boundaries are not evaluated, so a denial there may stop somebody who is listed.")
