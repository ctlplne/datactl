package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
)

// excessRoles are roles whose membership gives power well beyond reading.
var excessRoles = []string{
	"pg_write_all_data", "pg_execute_server_program", "pg_read_server_files", "pg_write_server_files",
	"pg_signal_backend", "pg_checkpoint", "pg_create_subscription",
	"rds_superuser", "rds_replication", "azure_pg_admin", "cloudsqlsuperuser",
}

// catalogReads are the catalogs and views the connector reads, with what is
// lost when one cannot be read.
var catalogReads = []struct{ rel, effect string }{
	{"pg_catalog.pg_class", "no relations can be listed"},
	{"pg_catalog.pg_attribute", "no columns can be listed"},
	{"pg_catalog.pg_namespace", "no schemas can be listed"},
	{"pg_catalog.pg_database", "databases cannot be listed"},
	{"pg_catalog.pg_roles", "principals cannot be listed"},
	{"pg_catalog.pg_auth_members", "role memberships cannot be listed"},
	{"pg_catalog.pg_policy", "row level security policies cannot be listed"},
	{"pg_catalog.pg_default_acl", "default privileges cannot be listed"},
	{"pg_catalog.pg_stat_all_tables", "revisions fall back to structure only"},
	{"pg_catalog.pg_inherits", "partition parents cannot be linked"},
}

// Check proves the read path works and states what the role may do beyond it.
func (s *session) Check(ctx context.Context) (rep connector.CheckReport, err error) {
	if w := s.st.sslWarning(); w != "" {
		rep.Warnings = append(rep.Warnings, w)
	}
	rep.Properties = map[string]string{"sslmode": s.st.sslmode, "application_name": s.st.appName}
	var id struct {
		user, session, db, version                string
		num                                       int
		super, createRole, createDB, repl, bypass bool
		inRecovery                                bool
		trackCounts                               string
	}
	err = s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, pc *pconn) error {
		err := tx.QueryRow(ctx, `SELECT current_user::text, session_user::text, current_database()::text, pg_catalog.version(),
			current_setting('server_version_num')::int, pg_catalog.pg_is_in_recovery(), current_setting('track_counts'),
			r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls
			FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`).Scan(&id.user, &id.session, &id.db, &id.version, &id.num, &id.inRecovery,
			&id.trackCounts, &id.super, &id.createRole, &id.createDB, &id.repl, &id.bypass)
		if err != nil {
			return wrapQuery(err)
		}
		rep.Reachable = true
		return nil
	})
	if err != nil {
		if errors.Is(err, connector.ErrDenied) {
			// The server answered and refused the identity: reachable, but unusable.
			rep.Reachable = true
			rep.Missing = append(rep.Missing, "login or connect refused: "+err.Error())
		} else {
			rep.Missing = append(rep.Missing, "the server could not be reached: "+err.Error())
		}
		return rep, err
	}
	rep.Identity = id.user
	if id.session != id.user {
		rep.Identity = id.user + " (session " + id.session + ")"
	}
	rep.Product = strings.TrimSpace(strings.SplitN(id.version, " on ", 2)[0])
	rep.Properties["database"] = id.db
	rep.Properties["server_version_num"] = strconv.Itoa(id.num)
	rep.Properties["in_recovery"] = strconv.FormatBool(id.inRecovery)
	rep.Properties["track_counts"] = id.trackCounts
	rep.Properties["session_read_only"] = "on (default_transaction_read_only, and every transaction is BEGIN ... READ ONLY)"
	s.mu.Lock()
	info := s.lastInfo
	s.mu.Unlock()
	rep.Properties["product_family"] = info.product
	if info.product != "postgresql" {
		rep.Warnings = append(rep.Warnings, info.product+" speaks the PostgreSQL protocol but is not a supported server: catalog reads may be incomplete and results are not verified")
	}
	if id.num < 130000 && info.product == "postgresql" {
		rep.Warnings = append(rep.Warnings, "PostgreSQL before 13 is not supported")
	}
	if id.trackCounts == "off" {
		rep.Warnings = append(rep.Warnings, "track_counts is off: revisions rely on relfilenode and structure only and miss in-place changes")
	}

	// TLS state of this very connection.
	if err := s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, _ *pconn) error {
		var ssl bool
		var ver, cipher *string
		if err := tx.QueryRow(ctx, "SELECT ssl, version, cipher FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()").Scan(&ssl, &ver, &cipher); err != nil {
			return err
		}
		if ssl {
			rep.Properties["tls"] = "on " + deref3(ver) + " " + deref3(cipher)
		} else {
			rep.Properties["tls"] = "off"
			rep.Warnings = append(rep.Warnings, "this connection is not encrypted")
		}
		return nil
	}); err != nil {
		rep.Properties["tls"] = "unknown: " + safeErr(err)
	}

	// Privileges beyond reading.
	if id.super {
		rep.Excess = append(rep.Excess, "superuser: the role bypasses every privilege check and can read and change anything")
	}
	if id.bypass {
		rep.Excess = append(rep.Excess, "BYPASSRLS: the role is not subject to row level security, so samples include rows other roles cannot see")
	}
	if id.createRole {
		rep.Excess = append(rep.Excess, "CREATEROLE: the role can create roles and, before PostgreSQL 16, grant itself any role")
	}
	if id.createDB {
		rep.Excess = append(rep.Excess, "CREATEDB: the role can create databases")
	}
	if id.repl {
		rep.Excess = append(rep.Excess, "REPLICATION: the role can stream the whole cluster, including data it has no SELECT on")
	}
	var tables, readable, schemasNoUsage int
	var readProofTable string
	if err := s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, _ *pconn) error {
		var roles []string
		if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(r.rolname::text ORDER BY r.rolname), '{}') FROM pg_catalog.pg_roles r
			WHERE r.rolname <> current_user AND pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER') AND (r.rolsuper OR r.rolname = ANY($1::text[]))`, excessRoles).Scan(&roles); err != nil {
			return err
		}
		for _, r := range roles {
			rep.Excess = append(rep.Excess, "member of role "+r+", which grants more than read access")
		}
		var dbCreate bool
		if err := tx.QueryRow(ctx, "SELECT pg_catalog.has_database_privilege(current_database(), 'CREATE')").Scan(&dbCreate); err != nil {
			return err
		}
		if dbCreate {
			rep.Excess = append(rep.Excess, "CREATE on database "+id.db+": the role can create schemas")
		}
		rows, err := tx.Query(ctx, `SELECT n.nspname::text, pg_catalog.has_schema_privilege(n.oid, 'CREATE'), pg_catalog.has_schema_privilege(n.oid, 'USAGE')
			FROM pg_catalog.pg_namespace n WHERE `+userSchemaFilter+` ORDER BY n.nspname`)
		if err != nil {
			return err
		}
		var noUse []string
		for rows.Next() {
			var name string
			var create, usage bool
			if err := rows.Scan(&name, &create, &usage); err != nil {
				rows.Close()
				return err
			}
			if create {
				rep.Excess = append(rep.Excess, "CREATE on schema "+name+": the role can create objects there")
			}
			if !usage {
				noUse = append(noUse, name)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		schemasNoUsage = len(noUse)
		for i, n := range noUse {
			if i == 10 {
				rep.Missing = append(rep.Missing, fmt.Sprintf("USAGE on %d more schemas", len(noUse)-10))
				break
			}
			rep.Missing = append(rep.Missing, "USAGE on schema "+n+": its tables cannot be read even where SELECT is granted")
		}
		// Write privileges on relations, table or column level.
		wr, err := tx.Query(ctx, `SELECT n.nspname::text || '.' || c.relname::text,
			array_to_string(ARRAY(SELECT p FROM unnest(ARRAY['INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p
				WHERE pg_catalog.has_table_privilege(c.oid, p) OR (p IN ('INSERT','UPDATE','REFERENCES') AND pg_catalog.has_any_column_privilege(c.oid, p))), ', ')
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relkind IN ('r','p','v','m','f') AND `+userSchemaFilter+`
			ORDER BY c.oid`)
		if err != nil {
			return err
		}
		more := 0
		shown := 0
		for wr.Next() {
			var name, privs string
			if err := wr.Scan(&name, &privs); err != nil {
				wr.Close()
				return err
			}
			if privs == "" {
				continue
			}
			if shown < 5 {
				rep.Excess = append(rep.Excess, privs+" on "+name)
				shown++
			} else {
				more++
			}
		}
		wr.Close()
		if err := wr.Err(); err != nil {
			return err
		}
		if more > 0 {
			rep.Excess = append(rep.Excess, fmt.Sprintf("write privileges on %d more relations", more))
		}
		// Read reach.
		rr, err := tx.Query(ctx, `SELECT n.nspname::text, c.relname::text, c.relkind::text,
			pg_catalog.has_schema_privilege(n.oid, 'USAGE') AND (pg_catalog.has_table_privilege(c.oid, 'SELECT') OR pg_catalog.has_any_column_privilege(c.oid, 'SELECT'))
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relkind IN ('r','p','v','m') AND `+userSchemaFilter+` ORDER BY c.oid`)
		if err != nil {
			return err
		}
		var unreadable []string
		for rr.Next() {
			var sn, rn, kind string
			var ok bool
			if err := rr.Scan(&sn, &rn, &kind, &ok); err != nil {
				rr.Close()
				return err
			}
			tables++
			if ok {
				readable++
				if readProofTable == "" && kind != "p" {
					readProofTable = pgx.Identifier{sn, rn}.Sanitize()
				}
			} else if len(unreadable) < 5 {
				unreadable = append(unreadable, sn+"."+rn)
			}
		}
		rr.Close()
		if err := rr.Err(); err != nil {
			return err
		}
		if tables > readable {
			rep.Missing = append(rep.Missing, fmt.Sprintf("SELECT on %d of %d relations, for example %s", tables-readable, tables, strings.Join(unreadable, ", ")))
		}
		return nil
	}); err != nil {
		rep.Missing = append(rep.Missing, "privilege inspection failed: "+safeErr(err))
	}
	rep.Properties["relations_visible"] = strconv.Itoa(tables)
	rep.Properties["relations_readable"] = strconv.Itoa(readable)
	rep.Properties["schemas_without_usage"] = strconv.Itoa(schemasNoUsage)
	switch {
	case tables == 0 && schemasNoUsage == 0:
		rep.Properties["database_state"] = "empty: the database has no user tables or views"
	case tables == 0:
		rep.Properties["database_state"] = "no relations are visible; schemas without USAGE may be hiding them"
	case readable == 0:
		rep.Properties["database_state"] = "relations exist but none can be read with this role"
	default:
		rep.Properties["database_state"] = "ok"
	}

	// Catalog access and identity of the cluster.
	_ = s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, _ *pconn) error {
		for _, c := range catalogReads {
			var ok bool
			if err := tx.QueryRow(ctx, "SELECT pg_catalog.has_table_privilege($1::text, 'SELECT')", c.rel).Scan(&ok); err != nil || !ok {
				rep.Missing = append(rep.Missing, "SELECT on "+c.rel+": "+c.effect)
			}
		}
		var sys string
		if sid, err := s.systemID(ctx, tx); err == nil {
			sys = sid
		}
		rep.Properties["system_identifier"] = sys
		if strings.HasPrefix(sys, "h-") {
			rep.Properties["system_identifier_note"] = "pg_control_system() is not available, so object IDs use the host name and survive a failover only within the same address"
		}
		var hints []string
		hr, err := tx.Query(ctx, `SELECT rolname::text FROM pg_catalog.pg_roles WHERE rolname IN ('rds_superuser','azure_pg_admin','cloudsqlsuperuser','rdsadmin','azuresu','cloudsqladmin')`)
		if err == nil {
			for hr.Next() {
				var n string
				if hr.Scan(&n) == nil {
					hints = append(hints, n)
				}
			}
			hr.Close()
		}
		if len(hints) > 0 {
			rep.Properties["managed_service_roles"] = strings.Join(hints, ",")
		}
		var ext bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_extension WHERE extname = 'pg_stat_statements')").Scan(&ext); err == nil {
			rep.Properties["pg_stat_statements"] = strconv.FormatBool(ext)
		}
		return nil
	})
	if s.st.all {
		_, dbs, err := s.listDatabases(ctx)
		if err != nil {
			rep.Missing = append(rep.Missing, "databases cannot be listed: "+safeErr(err))
		} else {
			var denied []string
			for _, d := range dbs {
				if !d.canOpen || !d.allowConn {
					denied = append(denied, d.name)
				}
			}
			rep.Properties["databases"] = strconv.Itoa(len(dbs))
			if len(denied) > 0 {
				rep.Missing = append(rep.Missing, fmt.Sprintf("CONNECT on %d of %d databases: %s", len(denied), len(dbs), strings.Join(denied[:min(5, len(denied))], ", ")))
			}
		}
	}

	// The proof: one bounded read of the first readable relation, or the
	// catalog statement when there is none.
	if readProofTable != "" {
		stmt := "SELECT 1 FROM " + readProofTable + " LIMIT 1"
		err := s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, _ *pconn) error {
			rows, err := tx.Query(ctx, stmt) //nolint:gosec // identifier quoted by pgx.Identifier
			if err != nil {
				return err
			}
			defer rows.Close()
			got := rows.Next()
			if err := rows.Err(); err != nil {
				return err
			}
			if got {
				rep.ReadProof = stmt + " returned a row"
			} else {
				rep.ReadProof = stmt + " returned no rows (the table is empty or row level security hides every row from this role)"
			}
			return nil
		})
		if err != nil {
			rep.ReadProof = stmt + " failed: " + safeErr(err)
			rep.Missing = append(rep.Missing, "reading rows failed: "+safeErr(err))
		}
	} else {
		rep.ReadProof = "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p','v','m') (no readable relation to read rows from)"
		if tables > 0 {
			rep.Missing = append(rep.Missing, "no relation can be read with SELECT, so sampling will not work")
		}
	}
	return rep, nil
}

func deref3(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// safeErr keeps a database error short and free of row data.
func safeErr(err error) string { return clip(strings.Join(strings.Fields(err.Error()), " "), 300) }
