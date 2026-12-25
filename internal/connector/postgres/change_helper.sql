-- datactl change helper for PostgreSQL 16 and later.
--
-- Run this once as a superuser in the database that datactl connects to. It
-- creates an account that can do exactly two things: take away memberships and
-- grants that you list below, and put back what it took away itself. It cannot
-- read your data, add new permissions or change roles that are not listed.
--
-- Remove everything again with: DROP SCHEMA datactl_change CASCADE; DROP ROLE datactl_change;

CREATE ROLE datactl_change LOGIN PASSWORD :'change_password' NOINHERIT NOCREATEDB NOCREATEROLE;

CREATE SCHEMA datactl_change;
REVOKE ALL ON SCHEMA datactl_change FROM PUBLIC;
GRANT USAGE ON SCHEMA datactl_change TO datactl_change;

-- What datactl may change. Add a row for each group role or schema.
CREATE TABLE datactl_change.allowed (
  kind text NOT NULL CHECK (kind IN ('role', 'schema')),
  name name NOT NULL,
  PRIMARY KEY (kind, name)
);

-- What datactl took away, so that it can put back that and nothing else.
CREATE TABLE datactl_change.removed (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind       text NOT NULL,
  target     jsonb NOT NULL,
  removed_at timestamptz NOT NULL DEFAULT now(),
  restored_at timestamptz
);

CREATE FUNCTION datactl_change.remove_membership(p_role name, p_member name, p_grantor name) RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE m record;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM datactl_change.allowed WHERE kind = 'role' AND name = p_role) THEN
    RAISE EXCEPTION 'datactl may not change the members of role %', p_role USING ERRCODE = '42501';
  END IF;
  SELECT a.* INTO m FROM pg_auth_members a WHERE a.roleid = p_role::text::regrole AND a.member = p_member::text::regrole AND a.grantor = p_grantor::text::regrole;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'this membership does not exist' USING ERRCODE = 'P0002';
  END IF;
  EXECUTE format('REVOKE %I FROM %I GRANTED BY %I', p_role, p_member, p_grantor);
  INSERT INTO datactl_change.removed (kind, target) VALUES ('membership',
    jsonb_build_object('role', m.roleid::bigint, 'member', m.member::bigint, 'grantor', m.grantor::bigint, 'admin', m.admin_option, 'inherit', m.inherit_option, 'set', m.set_option));
END $$;

CREATE FUNCTION datactl_change.restore_membership(p_role name, p_member name, p_grantor name) RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE r record;
BEGIN
  SELECT x.* INTO r FROM datactl_change.removed x WHERE x.kind = 'membership' AND x.restored_at IS NULL AND (x.target ->> 'role')::bigint = p_role::text::regrole::oid::bigint
    AND (x.target ->> 'member')::bigint = p_member::text::regrole::oid::bigint AND (x.target ->> 'grantor')::bigint = p_grantor::text::regrole::oid::bigint ORDER BY x.id DESC LIMIT 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'datactl did not remove this membership, so it may not add it' USING ERRCODE = '42501';
  END IF;
  EXECUTE format('GRANT %I TO %I WITH ADMIN %s, INHERIT %s, SET %s GRANTED BY %I', p_role, p_member, r.target ->> 'admin', r.target ->> 'inherit', r.target ->> 'set', p_grantor);
  UPDATE datactl_change.removed SET restored_at = now() WHERE id = r.id;
END $$;

-- Grants on tables, columns and schemas. A superuser's REVOKE counts as one by
-- the owner, so grants that somebody else passed on are refused.
CREATE FUNCTION datactl_change.object_grant(p_action text, p_kind text, p_schema name, p_table name, p_columns name[], p_privileges text[], p_grantee name, p_grantable boolean) RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  what text;
  target text;
  whom text := CASE WHEN p_grantee = 'PUBLIC' THEN 'PUBLIC' ELSE quote_ident(p_grantee) END;
  keep text[];
  again text;
  key jsonb := jsonb_build_object('kind', p_kind, 'schema', p_schema, 'table', p_table, 'columns', to_jsonb(p_columns), 'privileges', to_jsonb(p_privileges), 'grantee', p_grantee, 'grantable', p_grantable);
  r record;
BEGIN
  IF p_kind NOT IN ('table', 'column', 'schema') OR p_action NOT IN ('remove', 'restore') THEN
    RAISE EXCEPTION 'unknown change' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM datactl_change.allowed WHERE kind = 'schema' AND name = p_schema) THEN
    RAISE EXCEPTION 'datactl may not change grants in schema %', p_schema USING ERRCODE = '42501';
  END IF;
  IF EXISTS (SELECT 1 FROM unnest(p_privileges) x WHERE x NOT IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN', 'USAGE', 'CREATE')) THEN
    RAISE EXCEPTION 'unknown privilege' USING ERRCODE = '22023';
  END IF;
  target := CASE WHEN p_kind = 'schema' THEN format('SCHEMA %I', p_schema) ELSE format('TABLE %I.%I', p_schema, p_table) END;
  SELECT string_agg(x || CASE WHEN p_kind = 'column' THEN ' (' || (SELECT string_agg(quote_ident(c), ', ') FROM unnest(p_columns) c) || ')' ELSE '' END, ', ') INTO what FROM unnest(p_privileges) x;
  IF p_action = 'remove' THEN
    -- A revoke on a table also takes the grants on its columns. Those are not
    -- what was reviewed, so they are given back at once.
    SELECT COALESCE(array_agg(format('GRANT %s (%s) ON %s TO %s%s', k.priv, k.cols, target, whom, CASE WHEN k.opt THEN ' WITH GRANT OPTION' ELSE '' END)), '{}') INTO keep
      FROM (SELECT x.privilege_type AS priv, x.is_grantable AS opt, string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum) AS cols
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid AND NOT a.attisdropped CROSS JOIN LATERAL aclexplode(a.attacl) x
            WHERE p_kind = 'table' AND n.nspname = p_schema AND c.relname = p_table AND x.grantor = c.relowner AND x.privilege_type = ANY (p_privileges)
              AND x.grantee = CASE WHEN p_grantee = 'PUBLIC' THEN 0::oid ELSE (SELECT oid FROM pg_roles WHERE rolname = p_grantee) END GROUP BY 1, 2) k;
    EXECUTE format('REVOKE %s ON %s FROM %s', what, target, whom);
    FOREACH again IN ARRAY keep LOOP
      EXECUTE again;
    END LOOP;
    INSERT INTO datactl_change.removed (kind, target) VALUES ('grant', key);
    RETURN;
  END IF;
  SELECT x.* INTO r FROM datactl_change.removed x WHERE x.kind = 'grant' AND x.restored_at IS NULL AND x.target = key ORDER BY x.id DESC LIMIT 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'datactl did not remove this grant, so it may not add it' USING ERRCODE = '42501';
  END IF;
  EXECUTE format('GRANT %s ON %s TO %s%s', what, target, whom, CASE WHEN p_grantable THEN ' WITH GRANT OPTION' ELSE '' END);
  UPDATE datactl_change.removed SET restored_at = now() WHERE id = r.id;
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA datactl_change FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA datactl_change TO datactl_change;

-- Example: let datactl change who belongs to the group role "finance" and
-- grants on tables in the schema "public".
-- INSERT INTO datactl_change.allowed VALUES ('role', 'finance'), ('schema', 'public');
