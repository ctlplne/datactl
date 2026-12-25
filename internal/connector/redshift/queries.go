package redshift

// The statements that read the catalogue. Values are bound, never written into
// the text.
const (
	qSelf         = "SELECT current_user AS u, current_database() AS d, version() AS v"
	qSelfInfo     = "SELECT superuser, syslog_access FROM svv_user_info WHERE user_name = current_user"
	qSelfRoles    = "SELECT role_name FROM svv_user_grants WHERE user_name = current_user"
	qRoleParents  = "SELECT role_name, granted_role_name FROM svv_role_grants"
	qAccessSystem = "SELECT identity_name, identity_type FROM svv_system_privileges WHERE system_privilege = 'ACCESS SYSTEM TABLE'"

	qSchemas        = "SELECT schema_name, schema_type, source_database FROM svv_all_schemas WHERE database_name = current_database() ORDER BY schema_name"
	qNamespaces     = "SELECT oid, nspname, nspowner FROM pg_namespace"
	qTables         = "SELECT table_name, table_type, remarks FROM svv_all_tables WHERE database_name = current_database() AND schema_name = :p1 ORDER BY table_name"
	qClasses        = "SELECT c.oid, c.relname, c.relowner FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = :p1"
	qColumns        = "SELECT table_name, column_name, data_type, is_nullable, remarks FROM svv_all_columns WHERE database_name = current_database() AND schema_name = :p1 ORDER BY table_name, ordinal_position"
	qColumnsOfTable = "SELECT column_name, data_type FROM svv_all_columns WHERE database_name = current_database() AND schema_name = :p1 AND table_name = :p2 ORDER BY ordinal_position"
	qTableInfo      = `SELECT "table" AS table_name, tbl_rows, size FROM svv_table_info WHERE "schema" = :p1`
	qViews          = "SELECT viewname, definition FROM pg_views WHERE schemaname = :p1"
	qLateColumns    = "SELECT viewname, columnname, columntype FROM pg_get_late_binding_view_cols() cols(schemaname name, viewname name, columnname name, columntype varchar, columnnum int) WHERE schemaname = :p1 ORDER BY viewname, columnnum"

	qDatashares     = "SELECT share_name, share_type, source_database, consumer_database, producer_account, producer_namespace FROM svv_datashares ORDER BY share_name"
	qShareObjects   = "SELECT share_name, object_type, object_name FROM svv_datashare_objects WHERE share_type = 'OUTBOUND'"
	qShareConsumers = "SELECT share_name, consumer_account, consumer_namespace FROM svv_datashare_consumers"

	qUsers         = "SELECT usesysid, usename, usesuper, valuntil FROM pg_user"
	qGroups        = "SELECT grosysid, groname, grolist FROM pg_group"
	qRoles         = "SELECT role_id, role_name FROM svv_roles"
	qUserGrants    = "SELECT user_name, role_name FROM svv_user_grants"
	qRelationPriv  = "SELECT namespace_name, relation_name, privilege_type, identity_name, identity_type, admin_option FROM svv_relation_privileges"
	qSchemaPriv    = "SELECT namespace_name, privilege_type, identity_name, identity_type, admin_option, privilege_scope FROM svv_schema_privileges"
	qDatabasePriv  = "SELECT privilege_type, identity_name, identity_type, privilege_scope FROM svv_database_privileges WHERE database_name = current_database()"
	qColumnPriv    = "SELECT namespace_name, relation_name, column_name, privilege_type, identity_name, identity_type FROM svv_column_privileges"
	qDefaultPriv   = "SELECT schema_name, object_type, owner_name, privilege_type, grantee_name, grantee_type FROM svv_default_privileges"
	qRLSOn         = "SELECT relschema, relname, is_rls_on FROM svv_rls_relation WHERE datname = current_database()"
	qRLSAttached   = "SELECT relschema, relname, polname, is_pol_on, is_rls_on FROM svv_rls_attached_policy"
	qMasksAttached = "SELECT policy_name, schema_name, table_name, input_columns, output_columns FROM svv_attached_masking_policy"

	// One row for each query and table that it scanned. SYS views show a user
	// its own queries, unless it is a superuser or has unrestricted access.
	qActivity = "SELECT d.query_id, h.username, TRIM(d.table_name) AS table_name, TO_CHAR(h.start_time, 'YYYY-MM-DD HH24:MI:SS.US') AS started " +
		"FROM sys_query_detail d JOIN sys_query_history h ON h.query_id = d.query_id " +
		"WHERE TRIM(d.step_name) = 'scan' AND TRIM(h.status) = 'success' AND h.start_time > CAST(:p1 AS timestamp) AND h.start_time <= CAST(:p2 AS timestamp) " +
		"GROUP BY 1, 2, 3, 4 ORDER BY 4, 1, 3 LIMIT 100000"
)
