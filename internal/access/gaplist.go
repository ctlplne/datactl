package access

import (
	"context"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// GapInfo is something of a source that datactl was not let read.
type GapInfo struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind" enum:"object,group" doc:"An object with everything inside it, or the members of a group"`
	Object string    `json:"object_id,omitempty"`
	Group  string    `json:"principal_id,omitempty"`
	Name   string    `json:"name" doc:"The path of the object, or the name of the group"`
	Type   string    `json:"type" doc:"The kind of the object or principal, such as site, bucket or group"`
	Since  time.Time `json:"since" doc:"When a permission read first could not look into it"`
	Reason string    `json:"reason"`
	State  string    `json:"state" enum:"unread,off" doc:"unread: datactl was not let look. off: the source says the service is turned off and nothing was seen there"`
	// Objects is how much is affected: for an object, itself and what is
	// inside; for a group, the objects that are granted to it, directly or
	// through the groups it is in.
	Objects int64 `json:"objects" doc:"Objects under the closed one, itself included; for a group, the objects that are granted to it or to a group it is in"`
}

// Gaps lists what of a source is closed to permission reads now, oldest first
// by the order in which it was recorded.
func (s *Service) Gaps(ctx context.Context, p *authn.Principal, source, after ids.UUID, limit int) ([]GapInfo, error) {
	out := []GapInfo{}
	all, sources, sites := p.Access.Filter(authz.AccessRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var seen bool
		err := tx.QueryRow(ctx, `SELECT true FROM sources WHERE id = $1 AND ($2 OR id = ANY($3::uuid[]) OR site_id = ANY($4::uuid[]))`,
			source.String(), all, sources, sites).Scan(&seen)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.id::text, a.target_type, a.target_id::text, COALESCE(o.path, p.name, ''), COALESCE(o.kind, p.kind, ''), a.first_seen_at, a.reason, CASE WHEN a.off THEN 'off' ELSE 'unread' END,
				CASE WHEN a.target_type = 'object' THEN (
					WITH RECURSIVE under AS (
						SELECT a.target_id AS id
						UNION
						SELECT c.id FROM objects c JOIN under u ON c.parent_id = u.id WHERE c.removed_at IS NULL)
					SELECT count(*) FROM under)
				ELSE (
					-- A grant often names a group that the group belongs to.
					WITH RECURSIVE up AS (
						SELECT a.target_id AS id
						UNION
						SELECT m.group_id FROM memberships m JOIN up ON m.member_id = up.id WHERE m.source_id = a.source_id AND m.ended_at IS NULL)
					SELECT count(DISTINCT g.object_id) FROM grants g JOIN up ON g.principal_id = up.id WHERE g.ended_at IS NULL) END
			FROM access_gaps a
			LEFT JOIN objects o ON a.target_type = 'object' AND o.id = a.target_id
			LEFT JOIN principals p ON a.target_type = 'group' AND p.id = a.target_id
			WHERE a.source_id = $1 AND a.ended_at IS NULL AND ($2 = '' OR a.id > $2::uuid)
			ORDER BY a.id LIMIT $3`, source.String(), text(after), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g GapInfo
			var id, target string
			if err := rows.Scan(&id, &g.Kind, &target, &g.Name, &g.Type, &g.Since, &g.Reason, &g.State, &g.Objects); err != nil {
				return err
			}
			gid, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			tid, err := ids.ParseUUID(target)
			if err != nil {
				return err
			}
			g.ID, g.Since = ids.Format("gap", gid), g.Since.UTC()
			if g.Kind == "object" {
				g.Object = ids.Format("obj", tid)
			} else {
				g.Group = ids.Format("prn", tid)
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}
