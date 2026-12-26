// Package inventory stores what datactl observed: objects, access facts,
// inspection results and findings. Writers pass batches from one scan; every
// row keeps when it was first and last seen, so history can be reconstructed.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// ContentKinds are object kinds whose content can be inspected. Containers
// such as databases and buckets have no content of their own.
var ContentKinds = []string{"table", "view", "materialized_view", "external_table", "snapshot", "file", "message", "collection", "index", "data_stream", "topic", "keyspace", "document", "record_type"}

// HasContent reports whether an object kind is inspected.
func HasContent(kind string) bool { return slices.Contains(ContentKinds, kind) }

// Change counts what one batch did.
type Change struct {
	New     int64 `json:"new"`
	Changed int64 `json:"changed"`
	Same    int64 `json:"same"`
	Back    int64 `json:"back"` // seen again after being missing
}

// Add accumulates.
func (c *Change) Add(o Change) {
	c.New += o.New
	c.Changed += o.Changed
	c.Same += o.Same
	c.Back += o.Back
}

// UpsertObjects writes a page of discovered objects. The scan time marks what
// was seen, so that Finish can find what was not.
func UpsertObjects(ctx context.Context, tx db.Tx, tenant, source, scan ids.UUID, at time.Time, objs []connector.Object) (Change, error) {
	var ch Change
	if len(objs) == 0 {
		return ch, nil
	}
	// A provider can list one object twice on a page. Keep the last mention.
	seen := map[string]int{}
	var uniq []connector.Object
	for _, o := range objs {
		// PostgreSQL text cannot hold NUL, and providers do return it.
		for _, f := range []*string{&o.Ref.ID, &o.Ref.Account, &o.Ref.Region, &o.Ref.Namespace, &o.Ref.Revision, &o.Parent, &o.MediaType, &o.Kind} {
			*f = clean(*f, 2000)
		}
		o.Protection, o.Attributes = cleanMap(o.Protection), cleanMap(o.Attributes)
		for i := range o.Columns {
			c := &o.Columns[i]
			c.Name, c.Type, c.Comment = clean(c.Name, 500), clean(c.Type, 200), clean(c.Comment, 1000)
		}
		if o.Ref.ID == "" {
			o.Ref.ID = o.Ref.Namespace + "/" + o.Ref.Path
		}
		if i, ok := seen[o.Ref.ID]; ok {
			uniq[i] = o
			continue
		}
		seen[o.Ref.ID] = len(uniq)
		uniq = append(uniq, o)
	}
	parents := map[string]string{}
	var wanted []string
	for _, o := range uniq {
		if o.Parent != "" {
			wanted = append(wanted, o.Parent)
		}
	}
	if len(wanted) > 0 {
		rows, err := tx.Query(ctx, "SELECT provider_id, id::text FROM objects WHERE source_id = $1 AND provider_id = ANY($2)", source.String(), wanted)
		if err != nil {
			return ch, err
		}
		for rows.Next() {
			var p, id string
			if err := rows.Scan(&p, &id); err != nil {
				rows.Close()
				return ch, err
			}
			parents[p] = id
		}
		if err := rows.Err(); err != nil {
			return ch, err
		}
	}
	type row struct {
		ID             string             `json:"id"`
		ProviderID     string             `json:"provider_id"`
		Account        string             `json:"account"`
		Region         string             `json:"region"`
		Namespace      string             `json:"namespace"`
		ParentID       *string            `json:"parent_id"`
		Kind           string             `json:"kind"`
		Name           string             `json:"name"`
		Path           string             `json:"path"`
		Size           int64              `json:"size_bytes"`
		Rows           *int64             `json:"row_estimate"`
		Columns        []connector.Column `json:"columns"`
		Revision       string             `json:"revision"`
		MediaType      string             `json:"media_type"`
		OwnerRef       string             `json:"owner_ref"`
		State          string             `json:"state"`
		StateNote      string             `json:"state_note"`
		Protection     map[string]string  `json:"protection"`
		Attributes     map[string]string  `json:"attributes"`
		SourceCreated  *time.Time         `json:"source_created"`
		SourceModified *time.Time         `json:"source_modified"`
		ContentState   string             `json:"content_state"`
	}
	batch := make([]row, 0, len(uniq))
	local := map[string]string{} // provider ID to new ID within this batch, whatever its order
	for _, o := range uniq {
		local[o.Ref.ID] = ids.New().String()
	}
	for _, o := range uniq {
		r := row{ID: local[o.Ref.ID], ProviderID: o.Ref.ID, Account: o.Ref.Account, Region: o.Ref.Region, Namespace: o.Ref.Namespace,
			Kind: o.Kind, Name: clean(o.Name, 1000), Path: clean(o.Ref.Path, 4000), Size: o.Size, Columns: o.Columns, Revision: o.Ref.Revision, MediaType: o.MediaType,
			OwnerRef: clean(o.Owner, 500), State: string(o.State), StateNote: clean(o.StateNote, 500), Protection: o.Protection, Attributes: o.Attributes, ContentState: "not_inspected"}
		if r.State == "" {
			r.State = string(connector.StatePresent)
		}
		if o.Rows > 0 {
			r.Rows = &o.Rows
		}
		if !o.Created.IsZero() {
			r.SourceCreated = &o.Created
		}
		if !o.Modified.IsZero() {
			r.SourceModified = &o.Modified
		}
		if r.Protection == nil {
			r.Protection = map[string]string{}
		}
		if r.Attributes == nil {
			r.Attributes = map[string]string{}
		}
		switch {
		case !HasContent(o.Kind):
			r.ContentState = "not_applicable"
		case o.State == connector.StateDenied:
			r.ContentState = "denied"
		case o.State == connector.StateEncrypted:
			r.ContentState = "encrypted"
		case o.State == connector.StateUnsupported:
			r.ContentState = "unsupported"
		}
		if id, ok := parents[o.Parent]; ok && o.Parent != "" {
			r.ParentID = &id
		} else if id, ok := local[o.Parent]; ok && o.Parent != "" {
			r.ParentID = &id
		}
		batch = append(batch, r)
	}
	doc, err := json.Marshal(batch)
	if err != nil {
		return ch, err
	}
	// The row's own state wins over an old inspection only when it became
	// unreadable. A changed revision keeps the old result until the new
	// inspection finishes, marked by content_revision <> revision.
	rows, err := tx.Query(ctx, `
		WITH incoming AS (
			SELECT * FROM jsonb_to_recordset($1::jsonb) AS x(id uuid, provider_id text, account text, region text, namespace text, parent_id uuid,
				kind text, name text, path text, size_bytes bigint, row_estimate bigint, columns jsonb, revision text, media_type text, owner_ref text,
				state text, state_note text, protection jsonb, attributes jsonb, source_created timestamptz, source_modified timestamptz, content_state text)
		), before AS (
			SELECT o.provider_id, o.revision, o.missing_since, o.removed_at FROM objects o JOIN incoming i ON i.provider_id = o.provider_id WHERE o.source_id = $2
		), written AS (
			INSERT INTO objects AS o (tenant_id, id, source_id, provider_id, account, region, namespace, parent_id, kind, name, path, size_bytes, row_estimate,
				columns, revision, media_type, owner_ref, state, state_note, protection, attributes, source_created, source_modified, content_state,
				first_seen_at, last_seen_at, last_scan_id)
			SELECT $3, i.id, $2, i.provider_id, i.account, i.region, i.namespace, i.parent_id, i.kind, i.name, i.path, i.size_bytes, i.row_estimate,
				i.columns, i.revision, i.media_type, i.owner_ref, i.state, i.state_note, i.protection, i.attributes, i.source_created, i.source_modified, i.content_state,
				$4, $4, $5 FROM incoming i
			ON CONFLICT (tenant_id, source_id, provider_id) DO UPDATE SET
				account = EXCLUDED.account, region = EXCLUDED.region, namespace = EXCLUDED.namespace, parent_id = COALESCE(EXCLUDED.parent_id, o.parent_id),
				kind = EXCLUDED.kind, name = EXCLUDED.name, path = EXCLUDED.path, size_bytes = EXCLUDED.size_bytes, row_estimate = EXCLUDED.row_estimate,
				columns = EXCLUDED.columns, revision = EXCLUDED.revision, media_type = EXCLUDED.media_type, owner_ref = EXCLUDED.owner_ref,
				state = EXCLUDED.state, state_note = EXCLUDED.state_note, protection = EXCLUDED.protection, attributes = EXCLUDED.attributes,
				source_created = EXCLUDED.source_created, source_modified = EXCLUDED.source_modified,
				content_state = CASE WHEN EXCLUDED.content_state IN ('denied','encrypted','unsupported','not_applicable') THEN EXCLUDED.content_state
					WHEN o.content_state IN ('denied','encrypted') THEN 'not_inspected' ELSE o.content_state END,
				last_seen_at = EXCLUDED.last_seen_at, last_scan_id = EXCLUDED.last_scan_id, missing_since = NULL, removed_at = NULL, removed_reason = ''
			RETURNING o.provider_id, o.revision, o.first_seen_at
		)
		SELECT count(*) FILTER (WHERE b.provider_id IS NULL),
		       count(*) FILTER (WHERE b.provider_id IS NOT NULL AND b.revision <> w.revision),
		       count(*) FILTER (WHERE b.provider_id IS NOT NULL AND b.revision = w.revision),
		       count(*) FILTER (WHERE b.missing_since IS NOT NULL OR b.removed_at IS NOT NULL)
		FROM written w LEFT JOIN before b ON b.provider_id = w.provider_id`,
		doc, source.String(), tenant.String(), at, nilText(scan))
	if err != nil {
		return ch, fmt.Errorf("store objects: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		if err := rows.Scan(&ch.New, &ch.Changed, &ch.Same, &ch.Back); err != nil {
			return ch, err
		}
	}
	return ch, rows.Err()
}

// Disappeared is what a complete listing no longer contains.
type Disappeared struct {
	Missing int64 `json:"missing"` // first time not seen
	Removed int64 `json:"removed"` // confirmed gone
	Held    int64 `json:"held"`    // too many at once; waits for a person
}

// massLimit guards against treating a lost permission as a clean-up. When more
// than half of a source of some size vanishes at once, nothing is removed.
const massMinimum = 20

// outOfSight finds what lies under a container that this listing could not look
// into. That is not gone. It is as unknown as the container, and it keeps what
// was known. andInSight leaves it out of a statement on objects.
const (
	outOfSight = `WITH RECURSIVE shut AS (
			SELECT id, false AS below FROM objects WHERE source_id = $1 AND removed_at IS NULL AND last_seen_at >= $2 AND state IN ('denied', 'throttled', 'unreadable', 'off')
			UNION
			SELECT o.id, true FROM objects o JOIN shut s ON o.parent_id = s.id WHERE o.source_id = $1 AND o.removed_at IS NULL)
		`
	andInSight = ` AND NOT EXISTS (SELECT 1 FROM shut WHERE shut.below AND shut.id = objects.id)`
)

// FinishListing marks objects that a complete listing did not contain. An
// object is removed only after two complete listings missed it. A mass
// disappearance changes nothing and returns Held.
func FinishListing(ctx context.Context, tx db.Tx, source ids.UUID, started time.Time) (Disappeared, error) {
	var d Disappeared
	var live, unseen int64
	if err := tx.QueryRow(ctx, outOfSight+`SELECT count(*) FILTER (WHERE last_seen_at >= $2 OR missing_since IS NULL), count(*) FILTER (WHERE last_seen_at < $2 AND missing_since IS NULL)
		FROM objects WHERE source_id = $1 AND removed_at IS NULL`+andInSight, source.String(), started).Scan(&live, &unseen); err != nil {
		return d, err
	}
	if unseen >= massMinimum && unseen*2 > live {
		d.Held = unseen
		return d, nil
	}
	tag, err := tx.Exec(ctx, outOfSight+`UPDATE objects SET removed_at = $2, removed_reason = 'missing_from_two_listings'
		WHERE source_id = $1 AND removed_at IS NULL AND missing_since IS NOT NULL AND last_seen_at < $2 AND missing_since < $2`+andInSight, source.String(), started)
	if err != nil {
		return d, err
	}
	d.Removed = tag.RowsAffected()
	tag, err = tx.Exec(ctx, outOfSight+`UPDATE objects SET missing_since = $2 WHERE source_id = $1 AND removed_at IS NULL AND missing_since IS NULL AND last_seen_at < $2`+andInSight, source.String(), started)
	if err != nil {
		return d, err
	}
	d.Missing = tag.RowsAffected()
	if err := SpreadOwners(ctx, tx, source); err != nil { // to what is new
		return d, err
	}
	return d, resolveRemoved(ctx, tx, source)
}

// Unowned is the condition for an object of the given alias that nobody has
// accepted responsibility for, neither itself nor through a container or its
// source.
func Unowned(alias string) string {
	return alias + `.owner_steward IS NULL AND NOT EXISTS (SELECT 1 FROM stewardships w WHERE w.target_type = 'source' AND w.target_id = ` + alias + `.source_id AND w.role = 'owner' AND w.status = 'accepted')`
}

// SpreadOwners writes the accepted owners of objects down to everything inside
// them. The nearest one counts. Owners of a whole source are looked up when
// they are needed, so accepting one does not touch every object.
func SpreadOwners(ctx context.Context, tx db.Tx, source ids.UUID) error {
	_, err := tx.Exec(ctx, `
		WITH RECURSIVE own AS (
			SELECT w.target_id AS id, w.id AS steward FROM stewardships w JOIN objects o ON o.id = w.target_id
			WHERE o.source_id = $1 AND w.target_type = 'object' AND w.role = 'owner' AND w.status = 'accepted'
		), down AS (
			SELECT id, steward FROM own
			UNION
			SELECT c.id, d.steward FROM objects c JOIN down d ON c.parent_id = d.id WHERE NOT EXISTS (SELECT 1 FROM own WHERE own.id = c.id)
		), want AS (
			SELECT o.id, d.steward FROM objects o LEFT JOIN down d ON d.id = o.id WHERE o.source_id = $1 AND (d.id IS NOT NULL OR o.owner_steward IS NOT NULL)
		)
		UPDATE objects o SET owner_steward = w.steward FROM want w WHERE o.id = w.id AND o.owner_steward IS DISTINCT FROM w.steward`, source.String())
	return err
}

// Relink puts objects under the containers that a feed of changes named for
// them. A feed may report a file before the folder that it is in, so this is
// done when everything that the feed named is stored.
func Relink(ctx context.Context, tx db.Tx, source ids.UUID, children, parents []string) error {
	_, err := tx.Exec(ctx, `UPDATE objects c SET parent_id = p.id FROM unnest($2::text[], $3::text[]) AS x(child, parent) JOIN objects p ON p.source_id = $1 AND p.provider_id = x.parent
		WHERE c.source_id = $1 AND c.provider_id = x.child AND c.id <> p.id AND c.parent_id IS DISTINCT FROM p.id`, source.String(), children, parents)
	return err
}

// Deleted records deletions that the provider reported in a change feed. What
// was inside a deleted container is missing until a listing confirms it,
// because a feed may name the container alone, and something may have been moved
// out of it. So is what the provider stopped showing without calling it
// deleted. When the feed takes away most of a source of some size, nothing
// changes and Held tells how much it was.
func Deleted(ctx context.Context, tx db.Tx, source ids.UUID, deleted, unseen []string, at time.Time) (Disappeared, error) {
	var d Disappeared
	if all := slices.Concat(deleted, unseen); len(all) > 0 {
		var live, gone int64
		if err := tx.QueryRow(ctx, "SELECT count(*), count(*) FILTER (WHERE provider_id = ANY($2)) FROM objects WHERE source_id = $1 AND removed_at IS NULL", source.String(), all).Scan(&live, &gone); err != nil {
			return d, err
		}
		if gone >= massMinimum && gone*2 > live {
			d.Held = gone
			return d, nil
		}
		tag, err := tx.Exec(ctx, `
			WITH RECURSIVE down AS (
				SELECT id FROM objects WHERE source_id = $1 AND provider_id = ANY($2)
				UNION
				SELECT c.id FROM objects c JOIN down d ON c.parent_id = d.id
			)
			UPDATE objects o SET missing_since = $3 FROM down WHERE o.id = down.id AND o.removed_at IS NULL AND o.missing_since IS NULL AND o.last_seen_at < $3 AND NOT o.provider_id = ANY($4)`,
			source.String(), all, at, orNone(deleted))
		if err != nil {
			return d, err
		}
		d.Missing = tag.RowsAffected()
		if tag, err = tx.Exec(ctx, `UPDATE objects SET removed_at = $3, removed_reason = 'provider_deleted' WHERE source_id = $1 AND provider_id = ANY($2) AND removed_at IS NULL`,
			source.String(), orNone(deleted), at); err != nil {
			return d, err
		}
		d.Removed = tag.RowsAffected()
	}
	if err := SpreadOwners(ctx, tx, source); err != nil { // to what is new
		return d, err
	}
	return d, resolveRemoved(ctx, tx, source)
}

// orNone makes an empty list of a missing one: NULL matches nothing, not even
// when it is negated.
func orNone(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// ConfirmRemoval applies a held mass disappearance after a person confirmed it.
func ConfirmRemoval(ctx context.Context, tx db.Tx, source ids.UUID, before time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE objects SET removed_at = now(), removed_reason = 'confirmed_by_operator' WHERE source_id = $1 AND removed_at IS NULL AND last_seen_at < $2`,
		source.String(), before)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), resolveRemoved(ctx, tx, source)
}

func resolveRemoved(ctx context.Context, tx db.Tx, source ids.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE findings f SET status = 'resolved', status_reason = 'object_removed', resolved_at = now()
		FROM objects o WHERE o.id = f.object_id AND o.source_id = $1 AND o.removed_at IS NOT NULL AND f.status IN ('open','confirmed')`, source.String())
	return err
}

// UpsertAccess writes a batch of access facts. Principals must arrive before
// the memberships and grants that name them; unknown references are counted
// and returned so that the scan reports them as a coverage gap.
func UpsertAccess(ctx context.Context, tx db.Tx, tenant, source ids.UUID, at time.Time, facts []connector.AccessFact) (dangling int64, err error) {
	// Two collections can overlap, for example a scan and the check after a
	// change. What an older one still holds in its hands may be gone already.
	var superseded bool
	if err := tx.QueryRow(ctx, "SELECT COALESCE(access_at > $2, false) FROM sources WHERE id = $1 FOR SHARE", source.String(), at).Scan(&superseded); err != nil {
		return 0, err
	}
	if superseded {
		return 0, ErrSuperseded
	}
	type prow struct {
		ID         string            `json:"id"`
		ProviderID string            `json:"provider_id"`
		Kind       string            `json:"kind"`
		Name       string            `json:"name"`
		Email      string            `json:"email"`
		Enabled    *bool             `json:"enabled"`
		Attributes map[string]string `json:"attributes"`
	}
	principals := map[string]prow{}
	var members []connector.Membership
	var grants []connector.Grant
	refs := map[string]bool{}
	objRefs := map[string]bool{}
	var gaps []connector.Gap
	for _, f := range facts {
		switch {
		case f.Principal != nil:
			p := f.Principal
			attrs := cleanMap(p.Attributes)
			principals[p.Ref.ID] = prow{ID: ids.New().String(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: clean(p.Name, 500), Email: clean(strings.ToLower(p.Email), 320), Enabled: p.Enabled, Attributes: attrs}
		case f.Gap != nil:
			gaps = append(gaps, *f.Gap)
		case f.Membership != nil:
			members = append(members, *f.Membership)
			refs[f.Membership.Member], refs[f.Membership.Group] = true, true
		case f.Grant != nil:
			grants = append(grants, *f.Grant)
			refs[f.Grant.Principal] = true
			objRefs[f.Grant.Resource] = true
			if f.Grant.Inherited != "" {
				objRefs[f.Grant.Inherited] = true
			}
		}
	}
	if len(principals) > 0 {
		list := make([]prow, 0, len(principals))
		for _, p := range principals {
			list = append(list, p)
		}
		doc, err := json.Marshal(list)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO principals AS p (tenant_id, id, source_id, provider_id, kind, name, email, enabled, attributes, first_seen_at, last_seen_at)
			SELECT $1, i.id, $2, i.provider_id, i.kind, i.name, i.email, i.enabled, i.attributes, $4, $4
			FROM jsonb_to_recordset($3::jsonb) AS i(id uuid, provider_id text, kind text, name text, email text, enabled boolean, attributes jsonb)
			ON CONFLICT (tenant_id, source_id, provider_id) DO UPDATE SET kind = EXCLUDED.kind, name = EXCLUDED.name, email = EXCLUDED.email,
				enabled = EXCLUDED.enabled, attributes = EXCLUDED.attributes, last_seen_at = GREATEST(p.last_seen_at, EXCLUDED.last_seen_at), ended_at = NULL`,
			tenant.String(), source.String(), doc, at); err != nil {
			return 0, fmt.Errorf("store principals: %w", err)
		}
	}
	pid, err := idMap(ctx, tx, "principals", source, refs)
	if err != nil {
		return 0, err
	}
	oid, err := idMap(ctx, tx, "objects", source, objRefs)
	if err != nil {
		return 0, err
	}
	type mrow struct {
		ID         string            `json:"id"`
		MemberID   string            `json:"member_id"`
		GroupID    string            `json:"group_id"`
		Inherits   bool              `json:"inherits"`
		Condition  string            `json:"condition"`
		ExpiresAt  *time.Time        `json:"expires_at"`
		ChangeRef  string            `json:"change_ref"`
		Attributes map[string]string `json:"attributes"`
	}
	edges := map[[2]string]mrow{}
	for _, m := range members {
		mid, gid := pid[m.Member], pid[m.Group]
		if mid == "" || gid == "" {
			dangling++
			continue
		}
		r := mrow{ID: ids.New().String(), MemberID: mid, GroupID: gid, Inherits: m.Inherits, Condition: clean(m.Condition, 1000), ChangeRef: clean(m.ChangeRef, 4000), Attributes: cleanMap(m.Attributes)}
		if r.Attributes == nil {
			r.Attributes = map[string]string{}
		}
		if !m.ExpiresAt.IsZero() {
			end := m.ExpiresAt.UTC().Truncate(time.Microsecond)
			r.ExpiresAt = &end
		}
		edges[[2]string{mid, gid}] = r
	}
	if len(edges) > 0 {
		doc, err := json.Marshal(slices.Collect(maps.Values(edges)))
		if err != nil {
			return dangling, err
		}
		const from = ` FROM jsonb_to_recordset($3::jsonb) AS i(id uuid, member_id uuid, group_id uuid, inherits boolean, condition text, expires_at timestamptz, change_ref text, attributes jsonb)`
		// A membership with other options is another membership. The earlier one
		// ends and stays as history, because questions about the past depend on
		// the options of that time.
		if _, err := tx.Exec(ctx, `UPDATE memberships m SET ended_at = $4`+from+`
			WHERE m.tenant_id = $1 AND m.source_id = $2 AND m.member_id = i.member_id AND m.group_id = i.group_id AND m.ended_at IS NULL AND m.last_seen_at <= $4
			AND (m.inherits, m.condition, m.expires_at, m.change_ref, m.attributes) IS DISTINCT FROM (i.inherits, i.condition, i.expires_at, i.change_ref, i.attributes)`,
			tenant.String(), source.String(), doc, at); err != nil {
			return dangling, fmt.Errorf("end changed memberships: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships AS m (tenant_id, id, source_id, member_id, group_id, inherits, condition, expires_at, change_ref, attributes, first_seen_at, last_seen_at)
			SELECT $1, i.id, $2, i.member_id, i.group_id, i.inherits, i.condition, i.expires_at, i.change_ref, i.attributes, $4, $4`+from+`
			ON CONFLICT (tenant_id, source_id, member_id, group_id) WHERE ended_at IS NULL DO UPDATE SET last_seen_at = GREATEST(m.last_seen_at, EXCLUDED.last_seen_at)`,
			tenant.String(), source.String(), doc, at); err != nil {
			return dangling, fmt.Errorf("store memberships: %w", err)
		}
	}
	type grow struct {
		ID          string            `json:"id"`
		ObjectID    string            `json:"object_id"`
		PrincipalID string            `json:"principal_id"`
		Actions     []string          `json:"actions"`
		Native      string            `json:"native"`
		Effect      string            `json:"effect"`
		Columns     []string          `json:"columns"`
		Condition   string            `json:"condition"`
		Inherited   *string           `json:"inherited_from"`
		GrantedBy   string            `json:"granted_by"`
		ExpiresAt   *time.Time        `json:"expires_at"`
		ChangeRef   string            `json:"change_ref"`
		Attributes  map[string]string `json:"attributes"`
		Fingerprint string            `json:"fingerprint"`
	}
	var list []grow
	dupes := map[string]bool{}
	for _, g := range grants {
		o, p := oid[g.Resource], pid[g.Principal]
		if o == "" || p == "" {
			dangling++
			continue
		}
		cols := slices.Sorted(slices.Values(g.Columns))
		if cols == nil {
			cols = []string{}
		}
		acts := slices.Sorted(slices.Values(g.Actions))
		if g.Effect == "" {
			g.Effect = "allow"
		}
		fp, err := canon.Marshal([]any{g.Resource, g.Principal, acts, g.Native, g.Effect, cols, g.Condition, g.Inherited, g.ChangeRef})
		if err != nil {
			return dangling, err
		}
		key := crypto.Digest(fp)
		if dupes[key] {
			continue
		}
		dupes[key] = true
		r := grow{ID: ids.New().String(), ObjectID: o, PrincipalID: p, Actions: acts, Native: g.Native, Effect: g.Effect, Columns: cols, Condition: clean(g.Condition, 2000),
			GrantedBy: g.GrantedBy, ChangeRef: g.ChangeRef, Attributes: g.Attributes, Fingerprint: strings.TrimPrefix(key, "sha256:")}
		r.Attributes = cleanMap(r.Attributes)
		if !g.ExpiresAt.IsZero() {
			r.ExpiresAt = &g.ExpiresAt
		}
		if in, ok := oid[g.Inherited]; ok && in != "" {
			r.Inherited = &in
		}
		list = append(list, r)
	}
	if len(list) > 0 {
		doc, err := json.Marshal(list)
		if err != nil {
			return dangling, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO grants AS g (tenant_id, id, source_id, object_id, principal_id, actions, native, effect, columns, condition, inherited_from, granted_by, expires_at, change_ref, attributes, fingerprint, first_seen_at, last_seen_at)
			SELECT $1, i.id, $2, i.object_id, i.principal_id, i.actions, i.native, i.effect, i.columns, i.condition, i.inherited_from, i.granted_by, i.expires_at, i.change_ref, i.attributes, decode(i.fingerprint,'hex'), $4, $4
			FROM jsonb_to_recordset($3::jsonb) AS i(id uuid, object_id uuid, principal_id uuid, actions text[], native text, effect text, columns text[], condition text, inherited_from uuid, granted_by text, expires_at timestamptz, change_ref text, attributes jsonb, fingerprint text)
			ON CONFLICT (tenant_id, source_id, fingerprint) WHERE ended_at IS NULL DO UPDATE SET last_seen_at = GREATEST(g.last_seen_at, EXCLUDED.last_seen_at), granted_by = EXCLUDED.granted_by, expires_at = EXCLUDED.expires_at, attributes = EXCLUDED.attributes`,
			tenant.String(), source.String(), doc, at); err != nil {
			return dangling, fmt.Errorf("store grants: %w", err)
		}
	}
	unplaced, err := upsertGaps(ctx, tx, tenant, source, at, gaps)
	if err != nil {
		return dangling, err
	}
	return dangling + unplaced, nil
}

func idMap(ctx context.Context, tx db.Tx, table string, source ids.UUID, refs map[string]bool) (map[string]string, error) {
	out := map[string]string{}
	if len(refs) == 0 {
		return out, nil
	}
	list := make([]string, 0, len(refs))
	for r := range refs {
		list = append(list, r)
	}
	rows, err := tx.Query(ctx, "SELECT provider_id, id::text FROM "+table+" WHERE source_id = $1 AND provider_id = ANY($2)", source.String(), list)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p, id string
		if err := rows.Scan(&p, &id); err != nil {
			return nil, err
		}
		out[p] = id
	}
	return out, rows.Err()
}

// ErrSuperseded means that a collection which began later has already finished.
// The older one has nothing to add.
var ErrSuperseded = errors.New("inventory: newer permissions of this source are already stored")

// FinishAccess ends facts that a complete collection did not see and records
// its time. History stays, so a past question can still be answered.
func FinishAccess(ctx context.Context, tx db.Tx, source ids.UUID, started time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, "UPDATE sources SET access_at = $2 WHERE id = $1 AND (access_at IS NULL OR access_at <= $2)", source.String(), started)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		return 0, ErrSuperseded
	}
	// A gap that this read did not report is read again.
	if _, err := tx.Exec(ctx, "UPDATE access_gaps SET ended_at = $2 WHERE source_id = $1 AND ended_at IS NULL AND last_seen_at < $2", source.String(), started); err != nil {
		return 0, err
	}
	var n int64
	for _, q := range []string{
		`UPDATE grants SET ended_at = $2 WHERE source_id = $1 AND ended_at IS NULL AND last_seen_at < $2
			AND NOT EXISTS (SELECT 1 FROM under WHERE under.id = grants.object_id)`,
		`UPDATE memberships SET ended_at = $2 WHERE source_id = $1 AND ended_at IS NULL AND last_seen_at < $2
			AND NOT EXISTS (SELECT 1 FROM held WHERE held.id = memberships.group_id AND (held.id IN (SELECT id FROM gapped)
				OR EXISTS (SELECT 1 FROM principals p WHERE p.id = held.id AND p.last_seen_at < $2)))`,
		`UPDATE principals SET ended_at = $2 WHERE source_id = $1 AND ended_at IS NULL AND last_seen_at < $2
			AND NOT EXISTS (SELECT 1 FROM held WHERE held.id = principals.id)`,
	} {
		tag, err := tx.Exec(ctx, keptByGaps+q, source.String(), started)
		if err != nil {
			return n, err
		}
		n += tag.RowsAffected()
	}
	return n, nil
}

// keptByGaps finds what a read could not speak for, in the database, however
// large the source is. under are the objects with a gap and everything inside
// them. held are the principals that facts which stay still need: groups with
// a gap, whoever has a grant under an object gap, and the members of each of
// these that the read did not report again. $1 is the source and $2 the time of
// the read.
const keptByGaps = `WITH RECURSIVE under AS (
		SELECT target_id AS id FROM access_gaps WHERE source_id = $1 AND ended_at IS NULL AND target_type = 'object'
		UNION
		SELECT o.id FROM objects o JOIN under u ON o.parent_id = u.id
	), gapped AS (
		SELECT target_id AS id FROM access_gaps WHERE source_id = $1 AND ended_at IS NULL AND target_type = 'group'
	), held AS (
		(SELECT id FROM gapped
		 UNION
		 SELECT g.principal_id FROM grants g JOIN under u ON g.object_id = u.id WHERE g.source_id = $1 AND g.ended_at IS NULL)
		UNION
		SELECT m.member_id FROM held h
		JOIN principals p ON p.id = h.id
		JOIN memberships m ON m.group_id = h.id AND m.source_id = $1 AND m.ended_at IS NULL
		WHERE p.last_seen_at < $2 OR h.id IN (SELECT id FROM gapped)
	)
`

// upsertGaps records what a read could not look into. A gap keeps the time it
// was first met.
func upsertGaps(ctx context.Context, tx db.Tx, tenant, source ids.UUID, at time.Time, gaps []connector.Gap) (dangling int64, err error) {
	type gap struct {
		reason string
		off    bool
	}
	objects, groups := map[string]gap{}, map[string]gap{} // by provider ID
	for _, g := range gaps {
		list, id := objects, g.Object
		if id == "" {
			list, id = groups, g.Group
		}
		if id == "" {
			dangling++
			continue
		}
		id = clean(id, 2000)
		// A refusal is not forgotten because the same thing is also off.
		if old, ok := list[id]; !ok || old.off {
			list[id] = gap{clean(g.Reason, 500), g.Off}
		}
	}
	for _, x := range []struct {
		table, kind string
		list        map[string]gap
	}{{"objects", "object", objects}, {"principals", "group", groups}} {
		if len(x.list) == 0 {
			continue
		}
		var names, reasons, rows []string
		var off []bool
		for name, g := range x.list {
			names, reasons, rows, off = append(names, name), append(reasons, g.reason), append(rows, ids.New().String()), append(off, g.off)
		}
		tag, err := tx.Exec(ctx, `INSERT INTO access_gaps AS a (tenant_id, id, source_id, target_type, target_id, reason, off, first_seen_at, last_seen_at)
			SELECT $1, i.id, $2, $7, t.id, i.reason, i.off, $6, $6 FROM unnest($3::text[], $4::text[], $5::uuid[], $8::boolean[]) AS i(name, reason, id, off)
			JOIN `+x.table+` t ON t.source_id = $2 AND t.provider_id = i.name
			ON CONFLICT (tenant_id, source_id, target_type, target_id) WHERE ended_at IS NULL
			DO UPDATE SET last_seen_at = GREATEST(a.last_seen_at, EXCLUDED.last_seen_at), reason = EXCLUDED.reason, off = EXCLUDED.off`,
			tenant.String(), source.String(), names, reasons, rows, at, x.kind, off)
		if err != nil {
			return dangling, fmt.Errorf("store access gaps: %w", err)
		}
		dangling += int64(len(x.list)) - tag.RowsAffected()
	}
	return dangling, nil
}

// SettleOffGaps turns the gap of a service that is off into an ordinary gap
// where something was seen below it before: then there is something that
// nobody can see any more. containers are the kinds of object that only hold
// other objects and so are not something that was seen. It returns how many
// gaps now count.
func SettleOffGaps(ctx context.Context, tx db.Tx, source ids.UUID, containers []string) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE access_gaps a SET off = false WHERE a.source_id = $1 AND a.ended_at IS NULL AND a.off AND a.target_type = 'object' AND EXISTS (
		WITH RECURSIVE below AS (
			SELECT id, kind FROM objects WHERE source_id = $1 AND parent_id = a.target_id AND removed_at IS NULL
			UNION
			SELECT o.id, o.kind FROM objects o JOIN below b ON o.parent_id = b.id WHERE o.source_id = $1 AND o.removed_at IS NULL)
		SELECT 1 FROM below WHERE NOT kind = ANY($2))`, source.String(), containers)
	if err != nil {
		return 0, fmt.Errorf("settle the gaps of services that are off: %w", err)
	}
	return tag.RowsAffected(), nil
}

// FinishObjectAccess ends the permissions on some objects that a fresh look at
// these objects did not see. What is known about everything else stays, and so
// does what is under an object that this look reported a gap for. A gap on an
// object with nothing inside is closed by reading it; one on a container waits
// for a complete read, which alone speaks for what is inside.
func FinishObjectAccess(ctx context.Context, tx db.Tx, source ids.UUID, objects []connector.Ref, started time.Time) error {
	list := make([]string, len(objects))
	for i, o := range objects {
		list[i] = o.ID
	}
	if _, err := tx.Exec(ctx, `UPDATE access_gaps a SET ended_at = $3 FROM objects o WHERE a.target_type = 'object' AND o.id = a.target_id AND o.source_id = $1 AND o.provider_id = ANY($2)
		AND a.source_id = $1 AND a.ended_at IS NULL AND a.last_seen_at < $3 AND NOT EXISTS (SELECT 1 FROM objects c WHERE c.parent_id = o.id)`, source.String(), list, started); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `WITH RECURSIVE under AS (
			SELECT target_id AS id FROM access_gaps WHERE source_id = $1 AND ended_at IS NULL AND target_type = 'object' AND last_seen_at >= $3
			UNION
			SELECT o.id FROM objects o JOIN under u ON o.parent_id = u.id
		)
		UPDATE grants g SET ended_at = $3 FROM objects o WHERE o.id = g.object_id AND o.source_id = $1 AND o.provider_id = ANY($2)
		AND g.source_id = $1 AND g.ended_at IS NULL AND g.last_seen_at < $3 AND NOT EXISTS (SELECT 1 FROM under WHERE under.id = o.id)`, source.String(), list, started)
	return err
}

// Inspection is the stored outcome of looking at one object.
type Inspection struct {
	Object        ids.UUID
	Revision      string // revision that was inspected
	State         string // complete, sampled, partial, unsupported, encrypted, corrupt, denied, throttled, failed or empty
	Reason        string
	Detail        map[string]any
	Report        classify.Report
	Exact         []byte   // keyed content digest, only for a complete read
	Similar       [][]byte // similarity bands
	EngineVersion string
}

// RecordInspection stores findings for an object. After a complete inspection,
// findings that were not seen again are resolved. After a sample or a failure
// they stay open, because absence from a sample proves nothing.
func RecordInspection(ctx context.Context, tx db.Tx, tenant, source, scan ids.UUID, at time.Time, in Inspection) (added int64, err error) {
	in.Revision, in.Reason = clean(in.Revision, 2000), clean(in.Reason, 200)
	if in.Detail == nil {
		in.Detail = map[string]any{}
	}
	if len(in.Report.Possible) > 0 {
		in.Detail["possible"] = in.Report.Possible
	}
	detail, err := json.Marshal(in.Detail)
	if err != nil {
		return 0, err
	}
	readable := slices.Contains([]string{"complete", "sampled", "partial", "masked", "empty"}, in.State)
	if _, err := tx.Exec(ctx, `UPDATE objects SET content_state = $1, content_reason = $2, content_detail = $3, content_at = $4,
		content_revision = $5, engine_version = $6 WHERE id = $7`, in.State, in.Reason, detail, at, in.Revision, in.EngineVersion, in.Object.String()); err != nil {
		return 0, err
	}
	if !readable {
		return 0, nil
	}
	for _, f := range in.Report.Findings {
		signals, contrary, dets, locs := js(f.Signals), js(f.Contrary), js(f.Detectors), js(f.Locations)
		var inserted bool
		err := tx.QueryRow(ctx, `
			INSERT INTO findings AS f (tenant_id, id, source_id, object_id, field, class_id, tier, confidence, occurrences, distinct_count, distinct_exact, examined,
				data_state, signals, contrary, detectors, locations, first_seen_at, last_seen_at, last_scan_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$18,$19)
			ON CONFLICT (tenant_id, object_id, field, class_id) DO UPDATE SET tier = EXCLUDED.tier, confidence = EXCLUDED.confidence, occurrences = EXCLUDED.occurrences,
				distinct_count = EXCLUDED.distinct_count, distinct_exact = EXCLUDED.distinct_exact, examined = EXCLUDED.examined, data_state = EXCLUDED.data_state,
				signals = EXCLUDED.signals, contrary = EXCLUDED.contrary, detectors = EXCLUDED.detectors, locations = EXCLUDED.locations,
				last_seen_at = EXCLUDED.last_seen_at, last_scan_id = EXCLUDED.last_scan_id,
				status = CASE WHEN f.status = 'resolved' THEN 'open' ELSE f.status END,
				status_reason = CASE WHEN f.status = 'resolved' THEN 'seen_again' ELSE f.status_reason END,
				resolved_at = NULL
			RETURNING (xmax = 0)`,
			tenant.String(), ids.New().String(), source.String(), in.Object.String(), f.Field, f.Class, string(f.Tier), f.Confidence, f.Occurrences,
			f.Distinct, f.DistinctExact, f.Examined, string(f.State), signals, contrary, dets, locs, at, nilText(scan)).Scan(&inserted)
		if err != nil {
			return added, fmt.Errorf("store finding: %w", err)
		}
		if inserted {
			added++
		}
	}
	if in.State == "complete" || in.State == "empty" {
		if _, err := tx.Exec(ctx, `UPDATE findings SET status = 'resolved', status_reason = 'not_found_in_complete_inspection', resolved_at = $2
			WHERE object_id = $1 AND status IN ('open','confirmed') AND last_seen_at < $2`, in.Object.String(), at); err != nil {
			return added, err
		}
	}
	if _, err := tx.Exec(ctx, "DELETE FROM object_fingerprints WHERE object_id = $1", in.Object.String()); err != nil {
		return added, err
	}
	if in.Exact != nil {
		if _, err := tx.Exec(ctx, "INSERT INTO object_fingerprints (tenant_id, object_id, kind, value) VALUES ($1,$2,'exact',$3)", tenant.String(), in.Object.String(), in.Exact); err != nil {
			return added, err
		}
	}
	for _, b := range in.Similar {
		if _, err := tx.Exec(ctx, "INSERT INTO object_fingerprints (tenant_id, object_id, kind, value) VALUES ($1,$2,'similar',$3) ON CONFLICT DO NOTHING", tenant.String(), in.Object.String(), b); err != nil {
			return added, err
		}
	}
	return added, RefreshTier(ctx, tx, in.Object)
}

// RefreshTier recomputes the most sensitive tier of an object from its active
// findings.
func RefreshTier(ctx context.Context, tx db.Tx, object ids.UUID) error {
	// Masked, tokenised, anonymised and test values do not expose anybody. They
	// make an object internal, not restricted.
	harmless := make([]string, len(classify.Harmless))
	for i, s := range classify.Harmless {
		harmless[i] = string(s)
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT CASE WHEN data_state = ANY($2) AND tier <> 'public' THEN 'internal' ELSE tier END
		FROM findings WHERE object_id = $1 AND status IN ('open','confirmed')`, object.String(), harmless)
	if err != nil {
		return err
	}
	best := taxonomy.Tier("")
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return err
		}
		if best == "" {
			best = taxonomy.Tier(t)
		}
		best = taxonomy.MaxTier(best, taxonomy.Tier(t))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "UPDATE objects SET max_tier = $1 WHERE id = $2 AND max_tier <> $1", string(best), object.String())
	return err
}

// Totals is what one scan did, counted from the stored rows. A scan that was
// interrupted and resumed counts the same as one that ran through, because
// every row carries the start time of its scan.
type Totals struct {
	Listed     int64
	New        int64
	Unreadable map[string]int64 // listed objects with content that cannot be opened, by state
	Inspected  map[string]int64 // inspected objects by result
	Rows       int64
	Bytes      int64
	Findings   int64 // findings seen for the first time
	// Open counts objects whose content somebody could still make readable:
	// refused, throttled or failed, no matter which scan met them.
	Open int64
}

// ScanTotals counts the rows of the scan that started at the given time.
func ScanTotals(ctx context.Context, tx db.Tx, source ids.UUID, started time.Time) (Totals, error) {
	t := Totals{Unreadable: map[string]int64{}, Inspected: map[string]int64{}}
	rows, err := tx.Query(ctx, `
		SELECT state, content_state, kind = ANY($3), last_seen_at = $2, first_seen_at = $2, content_at IS NOT DISTINCT FROM $2, count(*),
			COALESCE(sum((content_detail ->> 'rows')::numeric) FILTER (WHERE content_at = $2), 0)::bigint,
			COALESCE(sum((content_detail ->> 'bytes')::numeric) FILTER (WHERE content_at = $2), 0)::bigint
		FROM objects WHERE source_id = $1 AND removed_at IS NULL GROUP BY 1, 2, 3, 4, 5, 6`, source.String(), started, ContentKinds)
	if err != nil {
		return t, err
	}
	defer rows.Close()
	for rows.Next() {
		var state, content string
		var has, listed, isNew, inspected bool
		var n, read, size int64
		if err := rows.Scan(&state, &content, &has, &listed, &isNew, &inspected, &n, &read, &size); err != nil {
			return t, err
		}
		if listed {
			t.Listed += n
			if state != string(connector.StatePresent) && has {
				t.Unreadable[state] += n
			}
		}
		if isNew {
			t.New += n
		}
		if inspected {
			t.Inspected[content] += n
		}
		t.Rows += read
		t.Bytes += size
		if has && slices.Contains([]string{"denied", "throttled", "failed"}, content) {
			t.Open += n
		}
	}
	if err := rows.Err(); err != nil {
		return t, err
	}
	return t, tx.QueryRow(ctx, "SELECT count(*) FROM findings WHERE source_id = $1 AND first_seen_at = $2", source.String(), started).Scan(&t.Findings)
}

// Pending is an object that needs inspection.
type Pending struct {
	ID       ids.UUID
	Ref      connector.Ref
	Kind     string
	Name     string
	Size     int64
	Rows     int64
	Columns  []connector.Column
	Revision string
}

// ContentCursor is the place of a scan among the objects that it still has to
// inspect. The zero value is the beginning.
type ContentCursor struct {
	pass int
	path string
	id   string
}

// What needs inspection, in the order in which it is read. content_at < $3
// leaves out what this scan has read already. These are never conditions of the
// statement: see walkPage.
var contentPasses = []string{
	"content_at IS NULL", // never inspected
	"content_at < $3 AND content_revision <> revision", // changed since
	"content_at < $3 AND content_revision = revision AND (engine_version <> $2 OR content_state IN ('failed','throttled','denied'))",
}

// NextContent returns objects that were never inspected, changed since, or were
// inspected by an older engine, in that order, and the place to go on from.
// Each of the three is one walk over the source in the order of the paths, so
// that asking again does not read what was passed before. No objects means that
// nothing is left.
func NextContent(ctx context.Context, tx db.Tx, source ids.UUID, engine string, started time.Time, after ContentCursor, limit int) ([]Pending, ContentCursor, error) {
	// The page grows while nothing in it is wanted, so that a source with little
	// to read is walked in few statements.
	for window := limit; after.pass < len(contentPasses); window = min(2*window, 50*limit) {
		out, next, end, err := walkPage(ctx, tx, source, engine, started, after, limit, window)
		if err != nil {
			return nil, after, err
		}
		after = next
		if end {
			after = ContentCursor{pass: after.pass + 1}
		}
		if len(out) > 0 {
			return out, after, nil
		}
	}
	return nil, after, nil
}

// walkPage looks at the next objects of the source and returns those that the
// pass wants, at most limit of them, the place after the last one looked at and
// whether the walk has ended.
//
// The database is asked for the next objects by path and nothing else, and says
// for each whether it is wanted. With the wish among the conditions, it chooses
// its plan by how many objects it believes to need reading. A scan changes that
// faster than the statistics follow, and a plan that expects a handful reads
// and sorts the whole source for every page.
func walkPage(ctx context.Context, tx db.Tx, source ids.UUID, engine string, started time.Time, after ContentCursor, limit, window int) ([]Pending, ContentCursor, bool, error) {
	if after.id == "" {
		after.id = ids.Nil.String()
	}
	rows, err := tx.Query(ctx, `
		SELECT id::text, path, wanted, provider_id, account, region, namespace, kind, name, size_bytes, COALESCE(row_estimate, 0), CASE WHEN wanted THEN columns END, revision
		FROM (SELECT *, state = 'present' AND content_state NOT IN ('not_applicable','unsupported') AND `+contentPasses[after.pass]+`
				AND $2::text IS NOT NULL AND $3::timestamptz IS NOT NULL AS wanted
			FROM objects WHERE source_id = $1 AND removed_at IS NULL AND (path, id) > ($4, $5::uuid)
			ORDER BY path, id LIMIT $6) AS next
		ORDER BY path, id`, source.String(), engine, started, after.path, after.id, window)
	if err != nil {
		return nil, after, false, err
	}
	defer rows.Close()
	var out []Pending
	next, seen, full := after, 0, false
	for rows.Next() {
		var p Pending
		var id, path string
		var wanted bool
		var cols []byte
		if err := rows.Scan(&id, &path, &wanted, &p.Ref.ID, &p.Ref.Account, &p.Ref.Region, &p.Ref.Namespace, &p.Kind, &p.Name, &p.Size, &p.Rows, &cols, &p.Revision); err != nil {
			return nil, after, false, err
		}
		seen++
		if full {
			continue // looked at again by the next page
		}
		next.path, next.id = path, id
		if !wanted {
			continue
		}
		if p.ID, err = ids.ParseUUID(id); err != nil {
			return nil, after, false, err
		}
		if len(cols) > 0 {
			if err := json.Unmarshal(cols, &p.Columns); err != nil {
				return nil, after, false, err
			}
		}
		p.Ref.Path, p.Ref.Revision = path, p.Revision
		out = append(out, p)
		full = len(out) == limit
	}
	// A page that was cut short has not reached the end, even when the database
	// had no more to give.
	return out, next, seen < window && !full, rows.Err()
}

func js(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return []byte("[]")
	}
	return b
}

func nilText(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	s := u.String()
	return &s
}

func cleanMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[clean(k, 200)] = clean(v, 2000)
	}
	return out
}

// clean makes provider text safe for PostgreSQL text columns and bounded.
func clean(s string, limit int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "�")
	if len(s) <= limit {
		return s
	}
	for limit > 0 && s[limit]&0xC0 == 0x80 {
		limit--
	}
	return s[:limit]
}
