package ai

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/tooldef"
)

// Entry is what a person declares about an AI system.
type Entry struct {
	Kind        string   `json:"kind" enum:"application,assistant,agent,model,model_runtime,model_gateway,mcp_server,vector_store,retrieval_index,knowledge_source,training_dataset,evaluation_dataset,framework,model_file"`
	Name        string   `json:"name" minLength:"1" maxLength:"300" doc:"For a model the name that the service uses"`
	Description string   `json:"description,omitempty" maxLength:"4000"`
	Purpose     string   `json:"purpose,omitempty" maxLength:"200"`
	Environment string   `json:"environment,omitempty" enum:"production,test,development,unknown,"`
	URL         string   `json:"url,omitempty" maxLength:"500" doc:"Address of an MCP server, or of the service that offers a model"`
	Digest      string   `json:"digest,omitempty" maxLength:"100" doc:"Digest of a model file or dataset, as sha256:…"`
	ServiceID   string   `json:"service_id,omitempty" maxLength:"40" doc:"The registered identity of an agent or application"`
	Accounts    []string `json:"account_ids,omitempty" maxItems:"50" doc:"Accounts in connected sources that it reads data with"`
}

// key is the evidence by which observations are recognised as this entry. A
// name alone serves only when there is nothing better, and then nothing that
// is observed joins it by itself.
func (e *Entry) key() (string, error) {
	switch {
	case e.ServiceID != "" && (e.Kind == "agent" || e.Kind == "application" || e.Kind == "assistant"):
		u, err := ids.Parse("svc", e.ServiceID)
		if err != nil {
			return "", err
		}
		return "svc:" + u.String(), nil
	case e.URL != "":
		u := tooldef.URL(e.URL)
		if u == "" {
			return "", fmt.Errorf("%w: the address has to be http or https", ErrInvalid)
		}
		switch e.Kind {
		case "mcp_server":
			return "mcp:" + u, nil
		case "model":
			return "model:" + tooldef.Origin(u) + "/" + e.Name, nil
		case "model_runtime", "model_gateway":
			return "runtime:" + tooldef.Origin(u), nil
		}
		return e.Kind + ":" + u, nil
	case e.Digest != "":
		return "modelfile:" + e.Digest, nil
	case e.Kind == "framework":
		return "framework:" + strings.ToLower(e.Name), nil
	}
	return "declared:" + e.Kind + ":" + fold(e.Name), nil
}

func (e *Entry) check() error {
	e.Name = clean(e.Name, maxName)
	e.Description, e.Purpose = clean(e.Description, maxDescribed), clean(e.Purpose, 200)
	if e.Name == "" || fold(e.Name) == "" {
		return fmt.Errorf("%w: a name with letters or digits is needed", ErrInvalid)
	}
	if !slices.Contains(Kinds, e.Kind) || e.Kind == "mcp_tool" || e.Kind == "mcp_resource" || e.Kind == "mcp_prompt" {
		return fmt.Errorf("%w: this kind cannot be declared", ErrInvalid)
	}
	if e.Environment == "" {
		e.Environment = "unknown"
	}
	if !slices.Contains([]string{"production", "test", "development", "unknown"}, e.Environment) {
		return fmt.Errorf("%w: unknown environment", ErrInvalid)
	}
	return nil
}

func checkAccounts(ctx context.Context, tx db.Tx, accounts []string) ([]string, error) {
	var out []string
	for _, a := range accounts {
		u, err := ids.Parse("prn", a)
		if err != nil {
			return nil, err
		}
		var ok bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM principals WHERE id = $1)", u.String()).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: an account does not exist", ErrInvalid)
		}
		out = append(out, a)
	}
	return out, nil
}

// add stores a declared entry inside a transaction.
func (s *Service) add(ctx context.Context, tx db.Tx, p *authn.Principal, e Entry, origin string) (ids.UUID, error) {
	var id ids.UUID
	if err := e.check(); err != nil {
		return id, err
	}
	key, err := e.key()
	if err != nil {
		return id, err
	}
	var service ids.UUID
	if e.ServiceID != "" {
		if service, err = ids.Parse("svc", e.ServiceID); err != nil {
			return id, err
		}
		var ok bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM service_identities WHERE id = $1 AND kind IN ('agent','application'))", service.String()).Scan(&ok); err != nil {
			return id, err
		}
		if !ok {
			return id, fmt.Errorf("%w: there is no agent or application with this identity", ErrInvalid)
		}
	}
	accounts, err := checkAccounts(ctx, tx, e.Accounts)
	if err != nil {
		return id, err
	}
	k, err := lookup(ctx, tx, clipKey(key))
	if err != nil {
		return id, err
	}
	if k != nil {
		return id, fmt.Errorf("%w: the inventory has it already as %s", ErrConflict, ids.Format("ais", k.id))
	}
	id = ids.New()
	now := s.now()
	if _, err := tx.Exec(ctx, `INSERT INTO ai_assets (tenant_id, id, kind, name, name_key, description, service_id, purpose, environment, declared, status, created_by, baseline_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,true,'under_review',$10,$11)`, p.Tenant.String(), id.String(), e.Kind, e.Name, fold(e.Name), e.Description, nullable(service), e.Purpose, e.Environment, p.ID.String(), now); err != nil {
		if _, dup := db.IsUnique(err); dup {
			return id, fmt.Errorf("%w: this identity has an entry already", ErrConflict)
		}
		return id, err
	}
	if err := addIdentity(ctx, tx, p.Tenant, id, clipKey(key), now); err != nil {
		return id, err
	}
	if err := s.declare(ctx, tx, p.Tenant, id, origin, e.URL, e.Purpose, e.Environment, accounts); err != nil {
		return id, err
	}
	return id, s.record(ctx, tx, p.Tenant, p.Actor(), "ai.register", "ai_asset", ids.Format("ais", id), map[string]any{"kind": e.Kind, "origin": origin})
}

func (s *Service) declare(ctx context.Context, tx db.Tx, tenant, id ids.UUID, origin, url, purpose, environment string, accounts []string) error {
	k := &known{id: id}
	facts := []fact{{"url", tooldef.URL(url), Declared}, {"purpose", purpose, Declared}}
	if environment != "unknown" {
		facts = append(facts, fact{"environment", environment, Declared})
	}
	for _, a := range accounts {
		facts = append(facts, fact{"account_id", a, Declared})
	}
	for _, f := range facts {
		if _, _, err := s.addFact(ctx, tx, tenant, k, f, origin, s.now()); err != nil {
			return err
		}
	}
	return nil
}

// Declare adds an entry that a person declares.
func (s *Service) Declare(ctx context.Context, p *authn.Principal, e Entry) (*Detail, error) {
	var out *Detail
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := s.lockTenant(ctx, tx, p.Tenant); err != nil {
			return err
		}
		id, err := s.add(ctx, tx, p, e, "person")
		if err != nil {
			return err
		}
		if err := s.reconsider(ctx, tx, p.Tenant); err != nil {
			return err
		}
		out, err = s.detail(ctx, tx, id)
		return err
	})
	return out, err
}

// Edit changes what a person says about an entry.
type Edit struct {
	Version      int      `json:"version"`
	Name         string   `json:"name" minLength:"1" maxLength:"300"`
	Description  string   `json:"description" maxLength:"4000"`
	Purpose      string   `json:"purpose" maxLength:"200"`
	Environment  string   `json:"environment" enum:"production,test,development,unknown"`
	Tiers        []string `json:"approved_tiers" maxItems:"4" nullable:"false" doc:"Data tiers it may reach and receive"`
	Destinations []string `json:"approved_destinations" maxItems:"100" nullable:"false"`
	Accounts     []string `json:"account_ids" maxItems:"50" nullable:"false" doc:"Accounts in connected sources that it reads data with; they are added to what was declared before"`
}

// Update changes an entry. Changing what is approved needs the right to
// approve.
func (s *Service) Update(ctx context.Context, p *authn.Principal, id ids.UUID, in Edit) (*Detail, error) {
	if err := checkTiers(in.Tiers); err != nil {
		return nil, err
	}
	dests := []string{}
	for _, d := range in.Destinations {
		u, err := ids.Parse("dst", d)
		if err != nil {
			return nil, err
		}
		dests = append(dests, u.String())
	}
	if in.Name = clean(in.Name, maxName); fold(in.Name) == "" {
		return nil, fmt.Errorf("%w: a name with letters or digits is needed", ErrInvalid)
	}
	slices.Sort(in.Tiers)
	slices.Sort(dests)
	var out *Detail
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := s.lockTenant(ctx, tx, p.Tenant); err != nil {
			return err
		}
		old, err := s.detail(ctx, tx, id)
		if err != nil {
			return err
		}
		was := slices.Clone(old.ApprovedTiers)
		slices.Sort(was)
		wasDest := []string{}
		for _, d := range old.Destinations {
			u, err := ids.Parse("dst", d)
			if err != nil {
				return err
			}
			wasDest = append(wasDest, u.String())
		}
		slices.Sort(wasDest)
		if (!slices.Equal(was, in.Tiers) || !slices.Equal(wasDest, dests)) && !p.Access.Can(authz.AIApprove) {
			return fmt.Errorf("%w: changing what is approved needs the right to approve", ErrForbidden)
		}
		accounts, err := checkAccounts(ctx, tx, in.Accounts)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE ai_assets SET name = $1, name_key = $2, description = $3, purpose = $4, environment = $5, approved_tiers = $6, approved_destinations = $7::uuid[], declared = true,
			version = version + 1, updated_at = $8 WHERE id = $9 AND version = $10 AND merged_into IS NULL`, in.Name, fold(in.Name), clean(in.Description, maxDescribed), clean(in.Purpose, 200), in.Environment,
			append([]string{}, in.Tiers...), dests, s.now(), id.String(), in.Version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrChanged
		}
		if err := s.declare(ctx, tx, p.Tenant, id, "person", "", clean(in.Purpose, 200), in.Environment, accounts); err != nil {
			return err
		}
		if err := s.record(ctx, tx, p.Tenant, p.Actor(), "ai.update", "ai_asset", ids.Format("ais", id), map[string]any{"approved_tiers": in.Tiers, "approved_destinations": len(dests)}); err != nil {
			return err
		}
		if err := s.reconsider(ctx, tx, p.Tenant); err != nil {
			return err
		}
		out, err = s.detail(ctx, tx, id)
		return err
	})
	return out, err
}

// definitionsDigest covers the definition of an entry and of everything it
// offers, so that an approval is about what the approver saw.
func definitionsDigest(ctx context.Context, tx db.Tx, id ids.UUID) (string, error) {
	rows, err := tx.Query(ctx, "SELECT id::text, digest FROM ai_assets WHERE (id = $1 OR parent_id = $1) AND digest <> '' AND gone_at IS NULL AND merged_into IS NULL ORDER BY id LIMIT 10000", id.String())
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var i, d string
		if err := rows.Scan(&i, &d); err != nil {
			return "", err
		}
		b.WriteString(i + " " + d + "\n")
	}
	if err := rows.Err(); err != nil || b.Len() == 0 {
		return "", err
	}
	return crypto.Digest([]byte(b.String())), nil
}

// Decision sets the review status of an entry.
type Decision struct {
	Status string `json:"status" enum:"discovered,under_review,approved,restricted,prohibited,retired"`
	Note   string `json:"note" maxLength:"2000"`
	Digest string `json:"definitions_digest,omitempty" doc:"Required to approve an entry that has definitions: the one you looked at"`
	// What the approval covers. Absent keeps what was approved before.
	Tiers        []string `json:"approved_tiers,omitempty" maxItems:"4" doc:"Only with approved or restricted"`
	Destinations []string `json:"approved_destinations,omitempty" maxItems:"100" doc:"Only with approved or restricted"`
}

// approval tells which statuses need the right to approve.
var approval = []string{"approved", "restricted", "prohibited", "retired"}

// SetStatus records the review of an entry. Approving it approves the
// definitions that it and everything it offers have now.
func (s *Service) SetStatus(ctx context.Context, p *authn.Principal, id ids.UUID, in Decision) (*Detail, error) {
	if !slices.Contains(Statuses, in.Status) {
		return nil, fmt.Errorf("%w: unknown status", ErrInvalid)
	}
	if (in.Tiers != nil || in.Destinations != nil) && in.Status != "approved" && in.Status != "restricted" {
		return nil, fmt.Errorf("%w: tiers and destinations belong to an approval", ErrInvalid)
	}
	if err := checkTiers(in.Tiers); err != nil {
		return nil, err
	}
	var dests []string
	if in.Destinations != nil {
		dests = []string{}
		for _, d := range in.Destinations {
			u, err := ids.Parse("dst", d)
			if err != nil {
				return nil, err
			}
			dests = append(dests, u.String())
		}
	}
	var out *Detail
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := s.lockTenant(ctx, tx, p.Tenant); err != nil {
			return err
		}
		old, err := s.detail(ctx, tx, id)
		if err != nil {
			return err
		}
		if (slices.Contains(approval, in.Status) || slices.Contains(approval, old.Status)) && !p.Access.Can(authz.AIApprove) {
			return fmt.Errorf("%w: this needs the right to approve", ErrForbidden)
		}
		note := strings.TrimSpace(clean(in.Note, 2000))
		if note == "" && (in.Status == "restricted" || in.Status == "prohibited") {
			return fmt.Errorf("%w: say why, so that the people who use it understand", ErrInvalid)
		}
		now := s.now()
		if _, err := tx.Exec(ctx, "UPDATE ai_assets SET status = $1, status_note = $2, status_by = $3, status_at = $4, version = version + 1, updated_at = $4 WHERE id = $5",
			in.Status, note, p.ID.String(), now, id.String()); err != nil {
			return err
		}
		switch in.Status {
		case "approved", "restricted":
			if old.DefinitionsDigest != "" && in.Digest != old.DefinitionsDigest {
				return ErrChanged
			}
			if _, err := tx.Exec(ctx, "UPDATE ai_assets SET approved_tiers = COALESCE($1::text[], approved_tiers), approved_destinations = COALESCE($2::uuid[], approved_destinations) WHERE id = $3",
				in.Tiers, dests, id.String()); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE ai_assets SET approved_digest = digest WHERE (id = $1 OR parent_id = $1) AND gone_at IS NULL AND merged_into IS NULL", id.String()); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE ai_reviews SET state = 'accepted', decided_by = $1, decided_at = $2 WHERE state = 'open' AND kind IN ('definition_changed','new_tool','new_model_version')
				AND asset_id IN (SELECT id FROM ai_assets WHERE id = $3 OR parent_id = $3)`, p.ID.String(), now, id.String()); err != nil {
				return err
			}
		case "prohibited", "retired":
			if _, err := tx.Exec(ctx, "UPDATE ai_assets SET approved_digest = '' WHERE id = $1 OR parent_id = $1", id.String()); err != nil {
				return err
			}
		}
		if err := s.record(ctx, tx, p.Tenant, p.Actor(), "ai.status", "ai_asset", ids.Format("ais", id), map[string]any{"status": in.Status, "was": old.Status, "approved_tiers": in.Tiers, "approved_destinations": len(dests)}); err != nil {
			return err
		}
		if err := s.publish(ctx, tx, p.Tenant); err != nil {
			return err
		}
		if err := s.reconsider(ctx, tx, p.Tenant); err != nil {
			return err
		}
		out, err = s.detail(ctx, tx, id)
		return err
	})
	return out, err
}

// Review is a change that somebody has to look at.
type Review struct {
	ID        string     `json:"id"`
	Asset     string     `json:"asset_id"`
	AssetName string     `json:"asset_name"`
	AssetKind string     `json:"asset_kind"`
	Kind      string     `json:"kind" enum:"definition_changed,new_tool,wider_permission,new_model_version,new_destination,new_data_class"`
	State     string     `json:"state" enum:"open,accepted,rejected,superseded"`
	Detail    any        `json:"detail" doc:"What changed. Names, descriptions and schema texts are untrusted"`
	Digest    string     `json:"digest,omitempty"`
	OpenedAt  time.Time  `json:"opened_at"`
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	Note      string     `json:"note,omitempty"`
	Owner     string     `json:"owner_id,omitempty" doc:"Who has to look: the owner of the entry or of the server that offers it"`
	OwnerName string     `json:"owner_name,omitempty"`
	Until     string     `json:"until_then" doc:"What stays allowed until somebody decides"`
}

// Fact is the policy fact that tells whether a tool definition is approved.
const ToolFact = "tool.definition"

func reviews(ctx context.Context, tx db.Tx, where string, args ...any) ([]Review, error) {
	var pinned bool
	// Whether any deployed policy tests the fact decides what "until then" means.
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM gateway_groups g JOIN policy_revisions r ON r.set_id = g.set_id AND r.revision = g.revision WHERE position($1 IN r.canonical) > 0)`, `"`+ToolFact+`"`).Scan(&pinned); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT r.id::text, r.asset_id::text, a.name, a.kind, r.kind, r.state, r.detail, r.digest, r.opened_at, COALESCE(r.decided_by::text,''), r.decided_at, r.note,
		COALESCE((SELECT w.user_id::text || '|' || u.display_name FROM stewardships w JOIN users u ON u.id = w.user_id WHERE w.target_type = 'ai' AND w.target_id IN (a.id, a.parent_id) AND w.role = 'owner' AND w.status = 'accepted' AND u.status = 'active'
			ORDER BY (w.target_id = a.id) DESC LIMIT 1), '')
		FROM ai_reviews r JOIN ai_assets a ON a.id = r.asset_id `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Review{}
	for rows.Next() {
		var r Review
		var id, asset, by, owner string
		var detail []byte
		if err := rows.Scan(&id, &asset, &r.AssetName, &r.AssetKind, &r.Kind, &r.State, &detail, &r.Digest, &r.OpenedAt, &by, &r.DecidedAt, &r.Note, &owner); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		r.ID = ids.Format("air", u)
		if u, err = ids.ParseUUID(asset); err != nil {
			return nil, err
		}
		r.Asset = ids.Format("ais", u)
		if by != "" {
			if u, err = ids.ParseUUID(by); err != nil {
				return nil, err
			}
			r.DecidedBy = ids.Format("usr", u)
		}
		if user, name, ok := strings.Cut(owner, "|"); ok {
			if u, err = ids.ParseUUID(user); err != nil {
				return nil, err
			}
			r.Owner, r.OwnerName = ids.Format("usr", u), name
		}
		r.Detail = rawJSON(detail)
		switch {
		case r.State != "open":
		case r.AssetKind == "mcp_tool" && pinned:
			r.Until = "A deployed policy tests whether tool definitions are approved. What it says for an unapproved one applies to this tool."
		case r.AssetKind == "mcp_tool":
			r.Until = "Calls continue as before. No deployed policy tests " + ToolFact + "."
		default:
			r.Until = "Nothing is held by this review. Use stays as the policies say."
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReviewFilter narrows the list of reviews.
type ReviewFilter struct {
	State string
	Asset ids.UUID
	After ids.UUID
	Limit int
}

// Reviews lists changes, oldest first.
func (s *Service) Reviews(ctx context.Context, p *authn.Principal, f ReviewFilter) ([]Review, error) {
	var out []Review
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = reviews(ctx, tx, "WHERE ($1 = '' OR r.state = $1) AND ($2 = '' OR r.asset_id = $2::uuid) AND ($3 = '' OR r.id > $3::uuid) ORDER BY r.id LIMIT $4", f.State, text(f.Asset), text(f.After), f.Limit)
		return err
	})
	return out, err
}

// Decide accepts or rejects a change. Accepting a changed definition makes it
// the approved one.
func (s *Service) Decide(ctx context.Context, p *authn.Principal, id ids.UUID, accept bool, note string) (*Review, error) {
	var out *Review
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := s.lockTenant(ctx, tx, p.Tenant); err != nil {
			return err
		}
		list, err := reviews(ctx, tx, "WHERE r.id = $1", id.String())
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return ErrNotFound
		}
		r := list[0]
		if r.State != "open" {
			return fmt.Errorf("%w: it is %s", ErrState, r.State)
		}
		note = strings.TrimSpace(clean(note, 2000))
		state := "accepted"
		if !accept {
			state = "rejected"
			if note == "" {
				return fmt.Errorf("%w: say why", ErrInvalid)
			}
		}
		asset, err := ids.Parse("ais", r.Asset)
		if err != nil {
			return err
		}
		if accept && r.Digest != "" {
			tag, err := tx.Exec(ctx, "UPDATE ai_assets SET approved_digest = $1 WHERE id = $2 AND digest = $1", r.Digest, asset.String())
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ErrChanged
			}
			if err := s.publish(ctx, tx, p.Tenant); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE ai_reviews SET state = $1, decided_by = $2, decided_at = $3, note = $4 WHERE id = $5", state, p.ID.String(), s.now(), note, id.String()); err != nil {
			return err
		}
		if err := s.record(ctx, tx, p.Tenant, p.Actor(), "ai.review."+state, "ai_asset", r.Asset, map[string]any{"review": r.ID, "kind": r.Kind}); err != nil {
			return err
		}
		if err := s.reconsider(ctx, tx, p.Tenant); err != nil {
			return err
		}
		list, err = reviews(ctx, tx, "WHERE r.id = $1", id.String())
		if err == nil && len(list) == 1 {
			out = &list[0]
		}
		return err
	})
	return out, err
}

// Duplicate is a pair of entries that may be the same thing.
type Duplicate struct {
	First  Asset  `json:"first"`
	Second Asset  `json:"second"`
	Why    string `json:"why"`
}

// Reconciliation compares what runs with what was approved.
type Reconciliation struct {
	Unapproved []Asset     `json:"unapproved_in_use" doc:"Not approved, and a gateway reported a use in the last 30 days"`
	Unused     []Asset     `json:"approved_unused" doc:"Approved, and no gateway reported a use in the last 30 days"`
	Unowned    []Asset     `json:"without_owner" doc:"Nobody has accepted to be the owner"`
	Duplicates []Duplicate `json:"possible_duplicates"`
	Truncated  bool        `json:"truncated" doc:"A list is longer than what is shown"`
	Limits     []string    `json:"limits"`
}

const (
	shownReconciled = 200
	usedWithin      = 30 * 24 * time.Hour
)

var usable = []string{"application", "assistant", "agent", "model", "model_runtime", "model_gateway", "mcp_server"}

// Reconcile lists where the inventory and what was observed disagree.
func (s *Service) Reconcile(ctx context.Context, p *authn.Principal) (*Reconciliation, error) {
	out := &Reconciliation{Duplicates: []Duplicate{}, Limits: []string{"Use is known only where traffic passes a gateway of datactl."}}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		since := s.now().Add(-usedWithin)
		list := func(where string, args ...any) ([]Asset, error) {
			l, err := scanAssets(ctx, tx, "WHERE a.merged_into IS NULL AND a.parent_id IS NULL AND "+where+fmt.Sprintf(" ORDER BY a.id LIMIT %d", shownReconciled+1), args...)
			if len(l) > shownReconciled {
				l, out.Truncated = l[:shownReconciled], true
			}
			return l, err
		}
		var err error
		if out.Unapproved, err = list("a.status IN ('discovered','under_review','prohibited') AND a.used_at > $1", since); err != nil {
			return err
		}
		if out.Unused, err = list("a.status IN ('approved','restricted') AND a.kind = ANY($2) AND (a.used_at IS NULL OR a.used_at <= $1)", since, usable); err != nil {
			return err
		}
		if out.Unowned, err = list(`a.status <> 'retired' AND a.kind <> 'framework' AND NOT EXISTS (SELECT 1 FROM stewardships w JOIN users u ON u.id = w.user_id
			WHERE w.target_type = 'ai' AND w.target_id = a.id AND w.role = 'owner' AND w.status = 'accepted' AND u.status = 'active')`); err != nil {
			return err
		}
		var any bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM decisions WHERE at > $1)", since).Scan(&any); err != nil {
			return err
		}
		if !any {
			out.Limits = append(out.Limits, "No gateway reported anything in the last 30 days, so nobody can say what is in use.")
		}
		var failing int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM ai_discovery WHERE enabled AND last_state <> 'ok'").Scan(&failing); err != nil {
			return err
		}
		if failing > 0 {
			out.Limits = append(out.Limits, fmt.Sprintf("%d discovery sources did not answer completely. What they hold may be missing.", failing))
		}
		rows, err := tx.Query(ctx, `SELECT a.id::text, b.id::text FROM ai_assets a JOIN ai_assets b ON b.kind = a.kind AND b.name_key = a.name_key AND b.id > a.id
			WHERE a.merged_into IS NULL AND b.merged_into IS NULL AND a.parent_id IS NULL AND b.parent_id IS NULL AND a.status <> 'retired' AND b.status <> 'retired'
			AND NOT EXISTS (SELECT 1 FROM ai_distinct d WHERE d.first_id = a.id AND d.second_id = b.id) ORDER BY a.id, b.id LIMIT $1`, shownReconciled+1)
		if err != nil {
			return err
		}
		var pairs [][2]string
		for rows.Next() {
			var x [2]string
			if err := rows.Scan(&x[0], &x[1]); err != nil {
				rows.Close()
				return err
			}
			pairs = append(pairs, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(pairs) > shownReconciled {
			pairs, out.Truncated = pairs[:shownReconciled], true
		}
		for _, x := range pairs {
			two, err := scanAssets(ctx, tx, "WHERE a.id = ANY($1::uuid[]) ORDER BY a.id", x[:])
			if err != nil {
				return err
			}
			if len(two) == 2 {
				out.Duplicates = append(out.Duplicates, Duplicate{two[0], two[1], "Same kind and same name, recognised by different evidence."})
			}
		}
		return nil
	})
	return out, err
}

// Distinct records that two entries are two different things.
func (s *Service) Distinct(ctx context.Context, p *authn.Principal, a, b ids.UUID) error {
	if a == b {
		return fmt.Errorf("%w: these are one entry", ErrInvalid)
	}
	if b.String() < a.String() {
		a, b = b, a
	}
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM ai_assets WHERE id = ANY($1::uuid[]) AND merged_into IS NULL", []string{a.String(), b.String()}).Scan(&n); err != nil {
			return err
		}
		if n != 2 {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, "INSERT INTO ai_distinct (tenant_id, first_id, second_id, decided_by, decided_at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
			p.Tenant.String(), a.String(), b.String(), p.ID.String(), s.now()); err != nil {
			return err
		}
		return s.record(ctx, tx, p.Tenant, p.Actor(), "ai.distinct", "ai_asset", ids.Format("ais", a), map[string]any{"other": ids.Format("ais", b)})
	})
}

// Merge says that two entries are one. What was known of the first goes to the
// second, which stays.
func (s *Service) Merge(ctx context.Context, p *authn.Principal, from, into ids.UUID) (*Detail, error) {
	if from == into {
		return nil, fmt.Errorf("%w: these are one entry", ErrInvalid)
	}
	var out *Detail
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := s.lockTenant(ctx, tx, p.Tenant); err != nil {
			return err
		}
		a, err := s.detail(ctx, tx, from)
		if err != nil {
			return err
		}
		b, err := s.detail(ctx, tx, into)
		if err != nil {
			return err
		}
		var gone int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM ai_assets WHERE id = ANY($1::uuid[]) AND merged_into IS NOT NULL", []string{from.String(), into.String()}).Scan(&gone); err != nil {
			return err
		}
		switch {
		case gone > 0:
			return fmt.Errorf("%w: one of them was merged already", ErrState)
		case a.Kind != b.Kind || a.Parent != "" || b.Parent != "":
			return fmt.Errorf("%w: only two entries of one kind can be one", ErrInvalid)
		case a.Status == "prohibited" && b.Status != "prohibited":
			return fmt.Errorf("%w: a prohibition would be lost; merge the other way round", ErrState)
		}
		// Joining evidence to an approved entry approves what it stands for.
		if (b.Status == "approved" || b.Status == "restricted") && !p.Access.Can(authz.AIApprove) {
			return fmt.Errorf("%w: joining something to an approved entry needs the right to approve", ErrForbidden)
		}
		f, t := from.String(), into.String()
		for _, q := range []string{
			"UPDATE ai_assets SET merged_into = $2 WHERE id = $1",
			"UPDATE ai_identities SET asset_id = $2 WHERE asset_id = $1",
			`INSERT INTO ai_facts SELECT tenant_id, $2, attribute, value, basis, origin, first_seen_at, last_seen_at FROM ai_facts WHERE asset_id = $1 ON CONFLICT DO NOTHING`,
			"DELETE FROM ai_facts WHERE asset_id = $1 AND $2::uuid IS NOT NULL",
			"UPDATE ai_assets SET parent_id = $2 WHERE parent_id = $1",
			`INSERT INTO ai_links SELECT tenant_id, $2, to_id, kind, basis, first_seen_at, last_seen_at, uses FROM ai_links WHERE from_id = $1 AND to_id <> $2 ON CONFLICT DO NOTHING`,
			`INSERT INTO ai_links SELECT tenant_id, from_id, $2, kind, basis, first_seen_at, last_seen_at, uses FROM ai_links WHERE to_id = $1 AND from_id <> $2 ON CONFLICT DO NOTHING`,
			"DELETE FROM ai_links WHERE (from_id = $1 OR to_id = $1) AND $2::uuid IS NOT NULL",
			"UPDATE ai_reviews SET asset_id = $2 WHERE asset_id = $1",
			`UPDATE ai_assets t SET declared = t.declared OR f.declared, purpose = CASE WHEN t.purpose = '' THEN f.purpose ELSE t.purpose END, service_id = COALESCE(t.service_id, f.service_id),
				first_seen_at = LEAST(t.first_seen_at, f.first_seen_at), last_seen_at = GREATEST(t.last_seen_at, f.last_seen_at), used_at = GREATEST(t.used_at, f.used_at),
				digest = CASE WHEN f.last_seen_at IS NOT NULL AND f.digest <> '' THEN f.digest ELSE t.digest END, version = t.version + 1 FROM ai_assets f WHERE f.id = $1 AND t.id = $2`,
			"UPDATE stewardships SET status = 'ended', ended_at = now(), end_reason = 'withdrawn' WHERE target_type = 'ai' AND target_id = $1 AND status IN ('proposed','accepted') AND $2::uuid IS NOT NULL",
		} {
			if _, err := tx.Exec(ctx, q, f, t); err != nil {
				return err
			}
		}
		if err := s.record(ctx, tx, p.Tenant, p.Actor(), "ai.merge", "ai_asset", ids.Format("ais", into), map[string]any{"merged": ids.Format("ais", from)}); err != nil {
			return err
		}
		if err := s.publish(ctx, tx, p.Tenant); err != nil {
			return err
		}
		if err := s.reconsider(ctx, tx, p.Tenant); err != nil {
			return err
		}
		out, err = s.detail(ctx, tx, into)
		return err
	})
	return out, err
}
