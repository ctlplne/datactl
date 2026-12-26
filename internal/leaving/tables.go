package leaving

import "github.com/ctlplne/datactl/internal/authz"

// table says how the rows of a database table appear in an export. A test
// compares this list with the real database: a table or a doubtful column that
// nobody decided about fails the build.
type table struct {
	name  string // in the database and in the export
	about string // what one row is
	key   string // columns that identify a row, separated by commas
	// ids gives the public prefix of columns that hold identifiers, where the
	// usual meaning of the column name (see usual) is wrong or missing.
	ids map[string]string
	// by gives the prefix of an identifier that depends on another column.
	by map[string]choice
	// without lists columns that stay out, with the reason.
	without map[string]string
	where   string           // which rows belong into an export; empty means all
	needs   authz.Permission // a permission beyond the right to export
}

// choice picks the prefix of an identifier by the value of another column.
type choice struct {
	column string
	prefix map[string]string
}

const (
	replaced = "A credential. Create a new one in the system that takes over."
	chosen   = "The hash of what a person chose. They choose a new one in the system that takes over."
	hashed   = "The hash of a token. It is of no use without the token."
	internal = "datactl uses it to recognise a row. It means nothing elsewhere."
	personal = "What a requester told you, sealed. Hand out what people need before you leave."
	keyed    = "A keyed hash of a value about a person. It means nothing without the key."
	position = "The place where a reader stopped. Only datactl can go on from it."
)

// usual is the prefix that a column name stands for in every table.
var usual = map[string]string{
	"source_id": "src", "site_id": "sit", "object_id": "obj", "parent_id": "obj", "inherited_from": "obj", "finding_id": "fnd", "rule_id": "rul",
	"principal_id": "prn", "member_id": "prn", "identity_id": "idn", "owner_steward": "stw",
	"scan_id": "scn", "last_scan_id": "scn", "case_id": "cas", "change_id": "chg", "reverses": "chg",
	"service_id": "svc", "gateway_id": "svc", "agent_id": "svc", "destination_id": "dst", "destinations": "dst", "set_id": "pol",
	"channel_id": "ntc", "contact_id": "nct", "copy_id": "cpy",
	"provider_id": "idp", "user_id": "usr", "owner_user_id": "usr", "owner_id": "usr", "on_behalf_of": "usr", "recipient_id": "usr", "actor_id": "usr", "assignee": "usr", "exception_asked": "usr",
	"created_by": "usr", "updated_by": "usr", "granted_by": "usr", "requested_by": "usr", "proposed_by": "usr", "decided_by": "usr", "executed_by": "usr", "closed_by": "usr",
	"activated_by": "usr", "ended_by": "usr", "issued_by": "usr", "revoked_by": "usr", "started_by": "usr", "asked_by": "usr", "opened_by": "usr", "taken_by": "usr",
	"fixed_by": "usr", "added_by": "usr", "identity_by": "usr", "exception_by": "usr",
	"status_by": "usr",
}

// tables are in an export, in this order.
var tables = []table{
	// The organisation.
	{name: "tenants", about: "Your organisation in datactl, one row", key: "id", ids: map[string]string{"id": "ten"}},
	{name: "sites", about: "A place or legal entity with data and workers of its own", key: "id", ids: map[string]string{"id": "sit"}},
	{name: "workers", about: "A process that reads or read the sources of a site from there", key: "id", ids: map[string]string{"id": "wrk", "service_id": "svc"}},
	{name: "users", about: "A person who can sign in, or could", key: "id", ids: map[string]string{"id": "usr"},
		without: map[string]string{"password_hash": chosen, "scim_rev": internal}},
	{name: "groups", about: "A group of people that receives roles", key: "id", ids: map[string]string{"id": "grp"}},
	{name: "group_members", about: "A person in a group", key: "group_id,user_id", ids: map[string]string{"group_id": "grp"}},
	{name: "role_bindings", about: "A role that a person, group or service holds, where and until when", key: "id", ids: map[string]string{"id": "rbd"},
		by: map[string]choice{
			"principal_id": {"principal_type", map[string]string{"user": "usr", "service": "svc", "group": "grp"}},
			"scope_id":     {"scope_type", map[string]string{"site": "sit", "source": "src"}},
		}},
	{name: "service_identities", about: "A worker, gateway, agent, application or integration with an identity of its own", key: "id", ids: map[string]string{"id": "svc"},
		without: map[string]string{"token_hash": hashed}},
	{name: "api_tokens", about: "A token that a person created for scripts", key: "id", ids: map[string]string{"id": "tok"}, without: map[string]string{"token_hash": hashed}},
	{name: "invites", about: "An invitation to a person", key: "id", ids: map[string]string{"id": "inv"}, without: map[string]string{"token_hash": hashed}},

	// Identity providers and provisioning.
	{name: "identity_providers", about: "An identity provider that signs people in, with its settings and state", key: "id", ids: map[string]string{"id": "idp"},
		without: map[string]string{"secret": "The sealed client secret or the private key of datactl. Create new ones at the system that takes over."}},
	{name: "identity_domains", about: "A mail domain that sends people to a provider, and whether it was verified", key: "provider_id,domain"},
	{name: "external_identities", about: "Which identity at which provider is which person, and the groups it last had", key: "issuer,subject"},
	{name: "identity_link_offers", about: "An administrator's permission for a sign-in at a provider to take over an account", key: "user_id,provider_id"},
	{name: "idp_role_mappings", about: "Which group of a provider means which role", key: "id", ids: map[string]string{"id": "irm"}},
	{name: "idp_role_grants", about: "A role that a person holds because of a group", key: "user_id,role,origin"},
	{name: "scim_credentials", about: "A credential that a provider uses to provision people, without its value", key: "id", ids: map[string]string{"id": "scm"}, without: map[string]string{"token_hash": hashed}},
	{name: "scim_groups", about: "A group that a provider created through provisioning", key: "id", ids: map[string]string{"id": "sgr"}, without: map[string]string{"rev": internal}},
	{name: "scim_group_members", about: "A person in a provisioned group", key: "group_id,user_id", ids: map[string]string{"group_id": "sgr"}},

	// Sources and what was found in them.
	{name: "sources", about: "A connected database, store, file system or directory, with its settings", key: "id", ids: map[string]string{"id": "src"},
		without: map[string]string{"delta_cursor": position}},
	{name: "source_secrets", about: "Which credentials a source needs, and where they come from when they are references", key: "source_id,key", without: map[string]string{"sealed": replaced}},
	{name: "scans", about: "One look at a source: when, how, what it counted and why it stopped", key: "id", ids: map[string]string{"id": "scn"}, without: map[string]string{"cursor": position}},
	{name: "objects", about: "A table, file, bucket, folder or other object, with its place, state and highest level", key: "id", ids: map[string]string{"id": "obj"}},
	{name: "cloud_exposure", about: "Since when a data store of a cloud account is public", key: "object_id", ids: map[string]string{"object_id": "obj"}},
	{name: "object_fingerprints", about: "A keyed hash of the content of an object. Equal values mean equal content", key: "object_id,kind,value", where: "kind = 'exact'"},
	{name: "findings", about: "A class of sensitive data in an object, with counts, confidence and reasons, never values", key: "id", ids: map[string]string{"id": "fnd"}},
	{name: "finding_reviews", about: "What a person decided about a finding", key: "id", ids: map[string]string{"id": "rev"}},
	{name: "custom_classes", about: "A class of data that your organisation defined", key: "class_id"},
	{name: "classifier_rules", about: "A rule that your organisation added to the detectors", key: "id", ids: map[string]string{"id": "rul"},
		without: map[string]string{"sealed": "Keyed hashes of exact values. Give the original list to the system that takes over."}},

	// Who can reach what.
	{name: "identities", about: "A person, service or agent behind one or more accounts", key: "id", ids: map[string]string{"id": "idn"}},
	{name: "principals", about: "An account, group or role in a source", key: "id", ids: map[string]string{"id": "prn"}},
	{name: "memberships", about: "An account or group in a group or role, with the time it was seen", key: "id", ids: map[string]string{"id": "mem", "group_id": "prn"}},
	{name: "access_gaps", about: "Permissions that a source did not let datactl read, of an object or of the members of a group, since when", key: "id", ids: map[string]string{"id": "gap"},
		by: map[string]choice{"target_id": {column: "target_type", prefix: map[string]string{"object": "obj", "group": "prn"}}}},
	{name: "grants", about: "A permission of an account or group on an object, with the time it was seen", key: "id", ids: map[string]string{"id": "agr"}, without: map[string]string{"fingerprint": internal}},
	{name: "access_approvals", about: "An access that somebody responsible wants, with a reason and an end", key: "id", ids: map[string]string{"id": "apa"}},
	{name: "activity", about: "A use of data that a source reported", key: "at,id", ids: map[string]string{"id": "", "feed_id": "afd"},
		without: map[string]string{"event_key": internal}},
	{name: "activity_feeds", about: "Where the activity of a source is read from, and how far it is known", key: "id", ids: map[string]string{"id": "afd"},
		without: map[string]string{"sealed": replaced}},
	{name: "activity_positions", about: "A log file or counter that was read, and how far", key: "feed_id,id", ids: map[string]string{"id": "", "feed_id": "afd"},
		without: map[string]string{"head": internal}},
	{name: "activity_gaps", about: "A stretch of time for which a feed has no or weak evidence", key: "id", ids: map[string]string{"id": "agp", "feed_id": "afd"}},
	{name: "activity_baselines", about: "What one identity used in one source on one day, as counts", key: "source_id,actor,day"},
	{name: "activity_seen", about: "When an identity first and last used a sensitive object or a network", key: "source_id,actor,kind,ref"},
	{name: "activity_alerts", about: "Something unusual that was noticed, with the numbers behind it", key: "id", ids: map[string]string{"id": "alt"}},
	{name: "activity_windows", about: "A time in which a service identity is expected to work", key: "id", ids: map[string]string{"id": "win"}},
	{name: "activity_settings", about: "The thresholds and retention your organisation chose", key: "updated_at"},

	// How exposed data is.
	{name: "exposure_weights", about: "A version of the weights of the ranking, who proposed it and who activated it", key: "version"},
	{name: "exposure_scores", about: "The rank of an object with the facts it was computed from, never names or values", key: "object_id"},
	{name: "exposure_history", about: "Why the rank of an object moved", key: "id", ids: map[string]string{"id": ""}},
	{name: "exposure_challenges", about: "A factor that one person set aside for an object and another confirmed", key: "id", ids: map[string]string{"id": "xch"}},

	// Access reviews.
	{name: "review_campaigns", about: "An access review: its scope, deadline and state", key: "id", ids: map[string]string{"id": "rvc", "fallback_id": "usr", "built_object": "obj"}},
	{name: "review_items", about: "One access that somebody was asked about, what they were shown, the decision and what became of it", key: "id",
		ids: map[string]string{"id": "rvi", "campaign_id": "rvc", "reviewer_id": "usr", "approval_id": "apa"}},
	{name: "review_events", about: "One step in the history of an access review", key: "id", ids: map[string]string{"id": "", "campaign_id": "rvc", "item_id": "rvi"}},

	// Who is responsible, and what they did.
	{name: "stewardships", about: "A person asked to be responsible for a source, object, agent or destination, and the answer", key: "id", ids: map[string]string{"id": "stw"},
		by: map[string]choice{"target_id": {"target_type", map[string]string{"source": "src", "object": "obj", "agent": "svc", "destination": "dst", "ai": "ais"}}}},
	{name: "cases", about: "A problem that somebody had to deal with", key: "id", ids: map[string]string{"id": "cas"},
		by: map[string]choice{"target_id": {"target_type", caseTargets}}},
	{name: "case_asked", about: "A person who was asked to deal with a case", key: "case_id,user_id,round"},
	{name: "case_events", about: "One step in the history of a case", key: "id", ids: map[string]string{"id": ""}},
	{name: "case_links", about: "A change, object, ticket or other thing that belongs to a case", key: "case_id,type,ref"},
	{name: "case_plans", about: "Who is asked when nobody answers, by severity, with every version", key: "severity,version"},
	{name: "case_rooms", about: "A shared channel that hears about cases", key: "channel_id"},
	{name: "case_rules", about: "A rule for opening cases that your organisation changed", key: "rule"},

	// Policy and enforcement.
	{name: "destinations", about: "A model, tool, partner or person that data can go to", key: "id", ids: map[string]string{"id": "dst"}},
	{name: "gateway_routes", about: "A way through the gateway to a destination", key: "id", ids: map[string]string{"id": "rte"}},
	{name: "agents", about: "An AI agent: what it is for and which routes it may use", key: "service_id"},
	{name: "task_grants", about: "A task that a person gave to an agent, for one resource and a limited time", key: "id", ids: map[string]string{"id": "gnt"}},
	{name: "policy_sets", about: "A policy, with its name and who looks after it", key: "id", ids: map[string]string{"id": "pol"}},
	{name: "policy_revisions", about: "One revision of a policy, its text, who wrote it and who approved it", key: "set_id,revision"},
	{name: "gateway_groups", about: "A group of gateways and what it enforces", key: "name"},
	{name: "gateway_group_members", about: "A gateway in a group", key: "gateway_id"},
	{name: "policy_rollouts", about: "A policy revision going out to a group of gateways", key: "id", ids: map[string]string{"id": "rol"}},
	{name: "gateway_copies", about: "A process that runs or ran as a gateway, and what it last reported", key: "gateway_id,id", ids: map[string]string{"id": "cpy"}},
	{name: "decisions", about: "One decision of a gateway: who, what, where to, which rule, never content", key: "at,id", ids: map[string]string{"id": "dec", "destination_id": "", "on_behalf_of": ""}},

	{name: "mail_holds", about: "Mail that a gateway held for a reviewer: sender, recipients, classes and reason, never the message", key: "id", ids: map[string]string{"id": "mhd", "gateway_id": "svc", "settled_by": "mhd"}, needs: authz.MailRead,
		without: map[string]string{"message_id": internal}},

	// Export to other systems.
	{name: "export_streams", about: "A system that events are sent to, what is sent and how far it got", key: "id", ids: map[string]string{"id": "exs"},
		without: map[string]string{"secret": "The sealed credential. Create a new one.", "lease_owner": internal, "pos_xid": position, "pos_seq": position}},

	// Changes at providers.
	{name: "changes", about: "A reviewed change at a source: the plan, who proposed, approved and carried it out, and the result", key: "id", ids: map[string]string{"id": "chg"}},
	{name: "change_items", about: "One step of a change, with the state before it and the statement that takes it back", key: "id", ids: map[string]string{"id": ""},
		by: map[string]choice{"target_id": {"target_type", map[string]string{"membership": "mem", "grant": "agr"}}}},
	{name: "change_events", about: "One step in the history of a change", key: "id", ids: map[string]string{"id": ""}},

	// Messages.
	{name: "notify_channels", about: "A mail server, webhook, chat room or paging service that datactl writes to", key: "id", ids: map[string]string{"id": "ntc"}},
	{name: "notify_channel_secrets", about: "Which credentials a channel needs, and where they come from when they are references", key: "channel_id,key", without: map[string]string{"sealed": replaced}},
	{name: "notify_contacts", about: "An address of a person and when they confirmed it", key: "id", ids: map[string]string{"id": "nct"},
		without: map[string]string{"code_hash": "The hash of a one-time code.", "code_sealed": "A one-time code."}},
	{name: "notify_deliveries", about: "One message to one receiver and what became of it", key: "id", ids: map[string]string{"id": "ntf"}},

	// The AI inventory.
	{name: "ai_assets", about: "An AI system: an application, agent, model, tool server, store, dataset or framework, with its review", key: "id",
		ids: map[string]string{"id": "ais", "parent_id": "ais", "merged_into": "ais", "approved_destinations": "dst"}},
	{name: "ai_identities", about: "The evidence by which an observation is recognised as an entry", key: "key", ids: map[string]string{"asset_id": "ais"}},
	{name: "ai_facts", about: "One statement about an entry, whether declared, observed or inferred, and where it came from", key: "asset_id,attribute,value,basis,origin", ids: map[string]string{"asset_id": "ais"}},
	{name: "ai_definitions", about: "A version of the definition of a tool, resource or prompt, as the server gave it", key: "asset_id,digest", ids: map[string]string{"asset_id": "ais"}},
	{name: "ai_links", about: "An entry that uses, offers or serves another", key: "from_id,to_id,kind", ids: map[string]string{"from_id": "ais", "to_id": "ais"}},
	{name: "ai_reviews", about: "A change that somebody had to look at, and the decision", key: "id", ids: map[string]string{"id": "air", "asset_id": "ais"}},
	{name: "ai_distinct", about: "Two entries that somebody found to be different things", key: "first_id,second_id", ids: map[string]string{"first_id": "ais", "second_id": "ais"}},
	{name: "ai_discovery", about: "A server or files source that discovery reads; credentials are references", key: "id", ids: map[string]string{"id": "aid"}},

	// Privacy requests. What requesters wrote and what reviewers noted is sealed
	// and stays; take the packages out before you leave.
	{name: "privacy_settings", about: "Time zone, holidays, retention and the public form of privacy requests", key: "updated_at"},
	{name: "privacy_rules", about: "The deadline rule of one kind of request", key: "kind"},
	{name: "privacy_requests", about: "A request of an individual: kind, state and dates, without who asked", key: "id", ids: map[string]string{"id": "prq", "appeals": "prq", "approved_by": "usr", "submitted_by": "usr", "ended_by": "usr"},
		without: map[string]string{"sealed": personal}},
	{name: "privacy_identifiers", about: "That a request has an identifier of a kind, without its value", key: "id", ids: map[string]string{"id": "pid", "request_id": "prq"},
		without: map[string]string{"sealed": personal, "hash": keyed}},
	{name: "privacy_workers", about: "A person who worked on a request and so cannot approve it", key: "request_id,user_id", ids: map[string]string{"request_id": "prq"}},
	{name: "privacy_events", about: "One step in the history of a request", key: "id", ids: map[string]string{"id": "", "request_id": "prq"}, without: map[string]string{"note": personal}},
	{name: "privacy_checks", about: "One identity check of a request", key: "id", ids: map[string]string{"id": "pvk", "request_id": "prq", "record_id": "prr", "checked_by": "usr"},
		without: map[string]string{"code_hash": "The hash of a one-time code."}},
	{name: "privacy_searches", about: "What became of the look into one source for a request", key: "request_id,source_id", ids: map[string]string{"request_id": "prq"}},
	{name: "privacy_records", about: "A record that may be about a requester: where it is and what was decided, never its values", key: "id", ids: map[string]string{"id": "prr", "request_id": "prq"},
		without: map[string]string{"fingerprint": keyed}},
	{name: "privacy_redactions", about: "A reviewer's change to what is blacked out in a record", key: "record_id,field,from_byte,to_byte", ids: map[string]string{"record_id": "prr", "by_user": "usr"}},
	{name: "privacy_tasks", about: "The work of a request in one system", key: "id", ids: map[string]string{"id": "ptk", "request_id": "prq", "done_by": "usr"}, without: map[string]string{"proof": personal}},
	{name: "privacy_holds", about: "A legal hold, who proposed and approved it", key: "id", ids: map[string]string{"id": "phd", "approved_by": "usr"},
		without: map[string]string{"title": "Sealed text. Copy the holds that stay in force.", "reason": "Sealed text. Copy the reasons of holds that stay in force."}},
	{name: "privacy_hold_scopes", about: "What a legal hold covers", key: "id", ids: map[string]string{"id": "", "hold_id": "phd"},
		by:      map[string]choice{"target_id": {"kind", map[string]string{"source": "src", "object": "obj"}}},
		without: map[string]string{"hash": keyed}},
	{name: "privacy_packages", about: "A package that was built for a requester, without its content", key: "id", ids: map[string]string{"id": "pkg", "request_id": "prq"},
		without: map[string]string{"content": "The sealed package. datactl cannot open it without the link and the code.", "link_hash": hashed, "code_hash": "The hash of a one-time code."}},

	{name: "evidence_exports", about: "An evidence bundle that somebody asked for. The bundles themselves are files you downloaded", key: "id", ids: map[string]string{"id": "evd"}},
}

var caseTargets = map[string]string{"ai": "ais", "source": "src", "object": "obj", "principal": "prn", "agent": "svc", "service": "svc", "destination": "dst", "change": "chg", "identity": "idn", "gateway": "svc", "case": "cas", "scan": "scn"}

// absent are tables that are not in an export, with the reason.
var absent = map[string]string{
	"audit_events":      "In audit.jsonl, in the form that its signatures cover.",
	"audit_checkpoints": "In checkpoints.jsonl.",
	"audit_heads":       "The last line of audit.jsonl.",
	"signing_keys":      "Private keys. Their public halves are in keys.json.",
	"tenant_keys":       "Keys that protect stored credentials.",
	"user_totp":         "Second factors. People set up a new one in the system that takes over.",
	"user_totp_pending": "Second factors that were never finished.",
	"recovery_codes":    "Hashes of recovery codes.",
	"sessions":          "Browser sessions. Every sign-in is in audit.jsonl.",
	"idempotency":       "Answers kept for a few hours so that a repeated request does nothing twice.",
	"jobs":              "The work queue.",
	"worker_calls":      "Steps that a worker of another site carries out, kept for seconds.",
	"worker_frames":     "What such a step found, on its way into the inventory.",
	"activity_pending":  "Events that detection has not looked at yet; they are in activity.jsonl.",
	"exposure_sources":  "Which sources still have to be ranked again.",
	"outbox":            "Events that wait to be exported. They point at records that are in this export.",
	"gateway_bundles":   "What gateways load: the policies, routes, destinations and rules of this export in compiled form.",
	"evidence_chunks":   "The bytes of evidence bundles. Download those you need before you leave.",
	"sso_seen":          "Identifiers of assertions, logout tokens and sign-ins that were used, kept for minutes.",
	"scim_requests":     "Identifiers of provisioning messages, kept for days so that a repeated message does nothing twice.",
	"auth_throttle":     "Counters of failed sign-ins.",
	"installation":      "The state of the server itself, for all organisations on it.",
	"backup_runs":       "Backups of the server, for all organisations on it.",
	"schema_migrations": "The version of the database.",
}
