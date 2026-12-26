-- Tenancy, identities, sessions, audit chain, keys, jobs and outbox.
-- See docs/architecture/tenancy.md for the rules this file implements.

DO $$ BEGIN
  CREATE ROLE datactl_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;

DO $$ BEGIN
  CREATE ROLE datactl_lookup NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;

-- Backups are read by a role of their own. It sees every tenant and can change
-- nothing. The server never connects with it. An operator turns its sign-in on
-- for the host that writes backups.
DO $$ BEGIN
  CREATE ROLE datactl_backup NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;

-- The owner hands functions to the lookup role and reads what it reads. Since
-- PostgreSQL 16 whoever creates a role may administer it but neither act as it
-- nor use its rights, so an owner that is no superuser has to say so.
DO $$ BEGIN
  IF current_setting('server_version_num')::int >= 160000 THEN
    IF NOT (pg_has_role(current_user, 'datactl_lookup', 'USAGE') AND pg_has_role(current_user, 'datactl_lookup', 'SET')) THEN
      EXECUTE format('GRANT datactl_lookup TO %I WITH INHERIT TRUE, SET TRUE', current_user);
    END IF;
  ELSIF NOT pg_has_role(current_user, 'datactl_lookup', 'MEMBER') THEN
    EXECUTE format('GRANT datactl_lookup TO %I', current_user);
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE EXCEPTION 'the role datactl_lookup exists in this PostgreSQL cluster and % may not administer it', current_user
    USING HINT = 'Another installation of datactl uses this cluster. Install with the same owner, or as an administrator run: GRANT datactl_lookup TO ' || quote_ident(current_user) || ' WITH ADMIN OPTION';
END $$;

GRANT USAGE ON SCHEMA datactl TO datactl_app, datactl_lookup, datactl_backup;
GRANT SELECT ON datactl.schema_migrations TO datactl_backup;

CREATE FUNCTION datactl.current_tenant() RETURNS uuid
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT NULLIF(current_setting('datactl.tenant_id', true), '')::uuid $$;

-- protect turns on forced row security for a tenant table. The owner sees rows
-- only while the maintenance setting is on, so a migration has to say so.
CREATE PROCEDURE datactl.protect(t regclass, tenant_column name DEFAULT 'tenant_id', grants text DEFAULT 'SELECT, INSERT, UPDATE, DELETE')
  LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY tenant_isolation ON %s FOR ALL TO datactl_app USING (%I = datactl.current_tenant()) WITH CHECK (%I = datactl.current_tenant())', t, tenant_column, tenant_column);
  EXECUTE format('CREATE POLICY owner_maintenance ON %s FOR ALL TO %I USING (current_setting(''datactl.maintenance'', true) = ''on'') WITH CHECK (current_setting(''datactl.maintenance'', true) = ''on'')', t, current_user);
  EXECUTE format('CREATE POLICY backup_read ON %s FOR SELECT TO datactl_backup USING (true)', t);
  EXECUTE format('GRANT %s ON %s TO datactl_app', grants, t);
  EXECUTE format('GRANT SELECT ON %s TO datactl_backup', t);
END $$;

-- lookup_function hands a SECURITY DEFINER function to the lookup role, which
-- has column-level access to exactly the tables these functions read.
CREATE PROCEDURE datactl.lookup_function(fn regprocedure)
  LANGUAGE plpgsql AS $$
BEGIN
  GRANT CREATE ON SCHEMA datactl TO datactl_lookup;
  EXECUTE format('ALTER FUNCTION %s OWNER TO datactl_lookup', fn);
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', fn);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO datactl_app', fn);
  REVOKE CREATE ON SCHEMA datactl FROM datactl_lookup;
END $$;

-- Installation ---------------------------------------------------------------

CREATE TABLE datactl.installation (
  singleton    boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  instance_id  uuid NOT NULL DEFAULT gen_random_uuid(),
  created_at   timestamptz NOT NULL DEFAULT now(),
  claim_hash   bytea,
  claim_until  timestamptz,
  claimed_at   timestamptz,
  -- After a restore nothing leaves datactl until an administrator has looked at
  -- what the backup does not know. See docs/architecture/decisions/0011.
  held            boolean NOT NULL DEFAULT false,
  restored_at     timestamptz,
  restored_from   timestamptz,             -- everything after this moment is missing
  restore_detail  jsonb NOT NULL DEFAULT '{}',
  released_at     timestamptz
);
INSERT INTO datactl.installation DEFAULT VALUES;
ALTER TABLE datactl.installation ENABLE ROW LEVEL SECURITY;
ALTER TABLE datactl.installation FORCE ROW LEVEL SECURITY;
CREATE POLICY lookup_installation ON datactl.installation FOR ALL TO datactl_lookup USING (true) WITH CHECK (true);
GRANT SELECT, UPDATE ON datactl.installation TO datactl_lookup;
CREATE POLICY backup_read ON datactl.installation FOR SELECT TO datactl_backup USING (true);
GRANT SELECT ON datactl.installation TO datactl_backup;

CREATE TABLE datactl.tenants (
  id          uuid PRIMARY KEY,
  slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','deleting')),
  settings    jsonb NOT NULL DEFAULT '{}',
  is_platform boolean NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now()
);
-- Exactly one tenant holds the platform administrators.
CREATE UNIQUE INDEX tenants_platform ON datactl.tenants (is_platform) WHERE is_platform;
CALL datactl.protect('datactl.tenants', 'id', 'SELECT, UPDATE (name, settings, status)');
CREATE POLICY lookup_tenants ON datactl.tenants FOR ALL TO datactl_lookup USING (true) WITH CHECK (true);
GRANT SELECT, INSERT ON datactl.tenants TO datactl_lookup;

-- Identities -------------------------------------------------------------------

CREATE TABLE datactl.users (
  tenant_id            uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id                   uuid NOT NULL,
  email                text NOT NULL CHECK (length(email) BETWEEN 3 AND 320),
  email_norm           text GENERATED ALWAYS AS (lower(email)) STORED,
  display_name         text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  status               text NOT NULL DEFAULT 'active' CHECK (status IN ('invited','active','suspended','departed')),
  password_hash        text,
  password_changed_at  timestamptz,
  external_id          text,
  source               text NOT NULL DEFAULT 'local' CHECK (source IN ('local','oidc','saml','scim')),
  time_zone            text NOT NULL DEFAULT 'UTC',
  away_until           timestamptz,           -- set by the person; deputies answer until then
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  last_sign_in_at      timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, email_norm)
);
CREATE UNIQUE INDEX users_external ON datactl.users (tenant_id, source, external_id) WHERE external_id IS NOT NULL;
CREATE INDEX users_email_all ON datactl.users (email_norm);
CALL datactl.protect('datactl.users');
CREATE POLICY lookup_users ON datactl.users FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, email_norm, status, source) ON datactl.users TO datactl_lookup;

CREATE TABLE datactl.user_totp (
  tenant_id     uuid NOT NULL,
  user_id       uuid NOT NULL,
  secret        bytea NOT NULL,
  confirmed_at  timestamptz,
  last_step     bigint NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CALL datactl.protect('datactl.user_totp');

CREATE TABLE datactl.user_totp_pending (
  tenant_id   uuid NOT NULL,
  user_id     uuid NOT NULL,
  secret      bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CALL datactl.protect('datactl.user_totp_pending');

CREATE TABLE datactl.recovery_codes (
  tenant_id   uuid NOT NULL,
  user_id     uuid NOT NULL,
  code_hash   bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  used_at     timestamptz,
  PRIMARY KEY (tenant_id, user_id, code_hash),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CALL datactl.protect('datactl.recovery_codes');

CREATE TABLE datactl.sessions (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  user_id        uuid NOT NULL,
  token_hash     bytea NOT NULL UNIQUE,
  method         text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  idle_until     timestamptz NOT NULL,
  mfa_at         timestamptz,
  ip             text,
  user_agent     text,
  revoked_at     timestamptz,
  revoke_reason  text,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CREATE INDEX sessions_user ON datactl.sessions (tenant_id, user_id) WHERE revoked_at IS NULL;
CALL datactl.protect('datactl.sessions');
CREATE POLICY lookup_sessions ON datactl.sessions FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, token_hash, revoked_at, expires_at) ON datactl.sessions TO datactl_lookup;

CREATE TABLE datactl.sites (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id          uuid NOT NULL,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  region      text NOT NULL DEFAULT '',
  -- Who reads the sources of the site: the servers themselves, or workers that
  -- run there and connect to the server.
  read_by     text NOT NULL DEFAULT 'server' CHECK (read_by IN ('server','workers')),
  -- What workers tell about names of objects, fields and accounts.
  detail      text NOT NULL DEFAULT 'full' CHECK (detail IN ('full','opaque_names')),
  -- Which key its workers seal names with: an identifier that says nothing about
  -- the key. The first worker sets it, because another key would give everything
  -- a second name.
  names_key   text NOT NULL DEFAULT '' CHECK (length(names_key) <= 64),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
CALL datactl.protect('datactl.sites');

CREATE TABLE datactl.service_identities (
  tenant_id      uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id             uuid NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('worker','gateway','agent','application','integration','endpoint')),
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','revoked')),
  site_id        uuid,
  owner_user_id  uuid,
  token_hash     bytea UNIQUE,
  public_key     text,
  attributes     jsonb NOT NULL DEFAULT '{}',
  created_by     uuid,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz,
  last_seen_at   timestamptz,
  revoked_at     timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, kind, name)
);
CALL datactl.protect('datactl.service_identities');
CREATE POLICY lookup_services ON datactl.service_identities FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, token_hash, status, expires_at) ON datactl.service_identities TO datactl_lookup;

CREATE TABLE datactl.api_tokens (
  tenant_id     uuid NOT NULL,
  id            uuid NOT NULL,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  token_hash    bytea NOT NULL UNIQUE,
  user_id       uuid NOT NULL,
  permissions   text[] NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  last_used_at  timestamptz,
  revoked_at    timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CALL datactl.protect('datactl.api_tokens');
CREATE POLICY lookup_tokens ON datactl.api_tokens FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, token_hash, revoked_at, expires_at) ON datactl.api_tokens TO datactl_lookup;

CREATE TABLE datactl.groups (
  tenant_id    uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id           uuid NOT NULL,
  name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  external_id  text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
CALL datactl.protect('datactl.groups');

CREATE TABLE datactl.group_members (
  tenant_id  uuid NOT NULL,
  group_id   uuid NOT NULL,
  user_id    uuid NOT NULL,
  PRIMARY KEY (tenant_id, group_id, user_id),
  FOREIGN KEY (tenant_id, group_id) REFERENCES datactl.groups ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CALL datactl.protect('datactl.group_members');

CREATE TABLE datactl.role_bindings (
  tenant_id       uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id              uuid NOT NULL,
  principal_type  text NOT NULL CHECK (principal_type IN ('user','service','group')),
  principal_id    uuid NOT NULL,
  role            text NOT NULL,
  scope_type      text NOT NULL DEFAULT 'tenant' CHECK (scope_type IN ('tenant','site','source')),
  scope_id        uuid,
  granted_by      uuid,
  granted_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz,
  reason          text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  CHECK ((scope_type = 'tenant') = (scope_id IS NULL))
);
CREATE UNIQUE INDEX role_bindings_once ON datactl.role_bindings
  (tenant_id, principal_type, principal_id, role, scope_type, COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'));
CALL datactl.protect('datactl.role_bindings');

CREATE TABLE datactl.invites (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL,
  user_id      uuid NOT NULL,
  token_hash   bytea NOT NULL UNIQUE,
  created_by   uuid NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  accepted_at  timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CALL datactl.protect('datactl.invites');
CREATE POLICY lookup_invites ON datactl.invites FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, token_hash, expires_at, accepted_at) ON datactl.invites TO datactl_lookup;

-- Keys -------------------------------------------------------------------------

CREATE TABLE datactl.tenant_keys (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id          uuid NOT NULL,
  purpose     text NOT NULL,
  wrapped     bytea NOT NULL,
  root_key    text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  retired_at  timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX tenant_keys_active ON datactl.tenant_keys (tenant_id, purpose) WHERE retired_at IS NULL;
CALL datactl.protect('datactl.tenant_keys');

CREATE TABLE datactl.signing_keys (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  key_id      text NOT NULL,
  purpose     text NOT NULL,
  public_key  text NOT NULL,
  sealed      bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  starts_at   timestamptz NOT NULL DEFAULT now(),  -- it signs from then on; published before, so that everybody knows it in time
  retired_at  timestamptz,                         -- it signs until then; what it signed stays valid
  revoked_at  timestamptz,                         -- nothing that it signed is trusted any more
  reason      text NOT NULL DEFAULT '',            -- why it was replaced or revoked
  PRIMARY KEY (tenant_id, key_id)
);
CREATE UNIQUE INDEX signing_keys_active ON datactl.signing_keys (tenant_id, purpose) WHERE retired_at IS NULL;
CALL datactl.protect('datactl.signing_keys');

-- Audit ------------------------------------------------------------------------

CREATE TABLE datactl.audit_heads (
  tenant_id  uuid PRIMARY KEY REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  seq        bigint NOT NULL,
  hash       bytea NOT NULL
);
CALL datactl.protect('datactl.audit_heads', 'tenant_id', 'SELECT, INSERT, UPDATE');

CREATE TABLE datactl.audit_events (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  seq           bigint NOT NULL,
  id            uuid NOT NULL,
  at            timestamptz NOT NULL,
  actor_type    text NOT NULL,
  actor_id      text NOT NULL,
  on_behalf_of  text NOT NULL DEFAULT '',
  action        text NOT NULL,
  target_type   text NOT NULL DEFAULT '',
  target_id     text NOT NULL DEFAULT '',
  outcome       text NOT NULL CHECK (outcome IN ('success','denied','failed','pending')),
  reason        text NOT NULL DEFAULT '',
  request_id    text NOT NULL DEFAULT '',
  detail        jsonb NOT NULL DEFAULT '{}',
  canonical     text NOT NULL,
  prev_hash     bytea NOT NULL,
  hash          bytea NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);
CREATE UNIQUE INDEX audit_events_id ON datactl.audit_events (tenant_id, id);
CREATE INDEX audit_events_target ON datactl.audit_events (tenant_id, target_type, target_id, seq DESC);
CREATE INDEX audit_events_actor ON datactl.audit_events (tenant_id, actor_id, seq DESC);
CREATE INDEX audit_events_action ON datactl.audit_events (tenant_id, action, seq DESC);
CALL datactl.protect('datactl.audit_events', 'tenant_id', 'SELECT, INSERT');

CREATE FUNCTION datactl.refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit records are append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON datactl.audit_events
  FOR EACH ROW EXECUTE FUNCTION datactl.refuse_change();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON datactl.audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION datactl.refuse_change();

CREATE TABLE datactl.audit_checkpoints (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  seq         bigint NOT NULL,
  hash        bytea NOT NULL,
  at          timestamptz NOT NULL,
  key_id      text NOT NULL,
  signature   bytea NOT NULL,
  statement   text NOT NULL,
  exported_at timestamptz,
  PRIMARY KEY (tenant_id, seq)
);
CALL datactl.protect('datactl.audit_checkpoints', 'tenant_id', 'SELECT, INSERT, UPDATE');

-- Commands, jobs and outbox -------------------------------------------------------

CREATE TABLE datactl.idempotency (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  principal     text NOT NULL,
  key           text NOT NULL,
  request_hash  bytea NOT NULL,
  response_code integer,
  response      jsonb,
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, principal, key)
);
CALL datactl.protect('datactl.idempotency');

CREATE TABLE datactl.jobs (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  kind          text NOT NULL,
  queue         text NOT NULL DEFAULT 'default',
  site_id       uuid,
  priority      smallint NOT NULL DEFAULT 100,
  payload       jsonb NOT NULL DEFAULT '{}',
  state         text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','leased','succeeded','failed','dead','cancelled')),
  dedupe_key    text,
  run_at        timestamptz NOT NULL DEFAULT now(),
  attempts      integer NOT NULL DEFAULT 0,
  max_attempts  integer NOT NULL DEFAULT 5,
  lease_owner   text,
  lease_until   timestamptz,
  fence         bigint NOT NULL DEFAULT 0,
  progress      jsonb NOT NULL DEFAULT '{}',
  result        jsonb,
  error_code    text,
  error_detail  text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  started_at    timestamptz,
  finished_at   timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX jobs_ready ON datactl.jobs (queue, run_at) WHERE state = 'queued';
CREATE INDEX jobs_leased ON datactl.jobs (lease_until) WHERE state = 'leased';
CREATE UNIQUE INDEX jobs_dedupe ON datactl.jobs (tenant_id, kind, dedupe_key) WHERE dedupe_key IS NOT NULL AND state IN ('queued','leased');
CALL datactl.protect('datactl.jobs');
CREATE POLICY lookup_jobs ON datactl.jobs FOR ALL TO datactl_lookup USING (true) WITH CHECK (true);
GRANT SELECT, UPDATE (state, attempts, lease_owner, lease_until, fence, started_at, run_at) ON datactl.jobs TO datactl_lookup;

-- Events that wait for export to another system. Triggers write one in the
-- transaction of the change, only while some stream wants its class (see
-- 0017_export.sql). Events are ordered by the transaction that wrote them, then
-- by number. A reader takes only transactions older than the oldest one still
-- running, so nothing can appear behind its position and no writer waits.
CREATE TABLE datactl.outbox (
  tenant_id  uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  seq        bigint GENERATED ALWAYS AS IDENTITY,
  xid        xid8 NOT NULL DEFAULT pg_current_xact_id(),
  at         timestamptz NOT NULL DEFAULT clock_timestamp(),
  class      text NOT NULL CHECK (class IN ('audit','decision','case','change','finding')),
  payload    jsonb NOT NULL,   -- identifiers, codes and counts; never names or values
  PRIMARY KEY (tenant_id, xid, seq)
);
CREATE INDEX outbox_age ON datactl.outbox (tenant_id, at);
CALL datactl.protect('datactl.outbox', 'tenant_id', 'SELECT, INSERT, UPDATE (xid), DELETE');

CREATE TABLE datactl.auth_throttle (
  key           bytea PRIMARY KEY,
  failures      integer NOT NULL DEFAULT 0,
  locked_until  timestamptz,
  updated_at    timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE datactl.auth_throttle ENABLE ROW LEVEL SECURITY;
ALTER TABLE datactl.auth_throttle FORCE ROW LEVEL SECURITY;
CREATE POLICY lookup_throttle ON datactl.auth_throttle FOR ALL TO datactl_lookup USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON datactl.auth_throttle TO datactl_lookup;

-- Functions that run before a tenant is known --------------------------------------

CREATE FUNCTION datactl.installation_state(OUT instance_id uuid, OUT claimed boolean, OUT claim_open boolean, OUT held boolean, OUT restored_at timestamptz, OUT restored_from timestamptz, OUT restore_detail jsonb)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT i.instance_id, i.claimed_at IS NOT NULL, i.claim_hash IS NOT NULL AND i.claimed_at IS NULL AND i.claim_until > now(), i.held, i.restored_at, i.restored_from, i.restore_detail FROM datactl.installation i $$;
CALL datactl.lookup_function('datactl.installation_state()');

CREATE FUNCTION datactl.installation_release() RETURNS boolean
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ WITH u AS (UPDATE datactl.installation SET held = false, released_at = now() WHERE held RETURNING 1) SELECT EXISTS (SELECT 1 FROM u) $$;
CALL datactl.lookup_function('datactl.installation_release()');

CREATE FUNCTION datactl.installation_open_claim(p_hash bytea, p_until timestamptz) RETURNS boolean
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ WITH u AS (UPDATE datactl.installation SET claim_hash = p_hash, claim_until = p_until WHERE claimed_at IS NULL RETURNING 1) SELECT EXISTS (SELECT 1 FROM u) $$;
CALL datactl.lookup_function('datactl.installation_open_claim(bytea, timestamptz)');

-- installation_claim creates the first tenant only when the one-time code is
-- right and unused. It returns false otherwise.
CREATE FUNCTION datactl.installation_claim(p_hash bytea, p_tenant uuid, p_slug text, p_name text) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
BEGIN
  UPDATE datactl.installation SET claimed_at = now(), claim_hash = NULL, claim_until = NULL
    WHERE claimed_at IS NULL AND claim_hash = p_hash AND claim_until > now();
  IF NOT FOUND THEN RETURN false; END IF;
  INSERT INTO datactl.tenants (id, slug, name, is_platform) VALUES (p_tenant, p_slug, p_name, true);
  RETURN true;
END $$;
CALL datactl.lookup_function('datactl.installation_claim(bytea, uuid, text, text)');

CREATE FUNCTION datactl.tenant_create(p_tenant uuid, p_slug text, p_name text) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ INSERT INTO datactl.tenants (id, slug, name) VALUES (p_tenant, p_slug, p_name) $$;
CALL datactl.lookup_function('datactl.tenant_create(uuid, text, text)');

CREATE FUNCTION datactl.tenant_list() RETURNS TABLE (id uuid, slug text, name text, status text, created_at timestamptz)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT id, slug, name, status, created_at FROM datactl.tenants ORDER BY created_at, id $$;
CALL datactl.lookup_function('datactl.tenant_list()');

CREATE FUNCTION datactl.find_sign_in(p_email text, p_slug text) RETURNS TABLE (tenant_id uuid, tenant_slug text, tenant_name text, user_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
    SELECT t.id, t.slug, t.name, u.id FROM datactl.users u JOIN datactl.tenants t ON t.id = u.tenant_id
    WHERE u.email_norm = lower(p_email) AND u.status = 'active' AND t.status = 'active' AND (p_slug = '' OR t.slug = p_slug)
    ORDER BY t.slug LIMIT 20
  $$;
CALL datactl.lookup_function('datactl.find_sign_in(text, text)');

CREATE FUNCTION datactl.find_session(p_hash bytea) RETURNS TABLE (tenant_id uuid, session_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT s.tenant_id, s.id FROM datactl.sessions s JOIN datactl.tenants t ON t.id = s.tenant_id
        WHERE s.token_hash = p_hash AND s.revoked_at IS NULL AND s.expires_at > now() AND t.status = 'active' $$;
CALL datactl.lookup_function('datactl.find_session(bytea)');

CREATE FUNCTION datactl.find_api_token(p_hash bytea) RETURNS TABLE (tenant_id uuid, token_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT a.tenant_id, a.id FROM datactl.api_tokens a JOIN datactl.tenants t ON t.id = a.tenant_id
        WHERE a.token_hash = p_hash AND a.revoked_at IS NULL AND a.expires_at > now() AND t.status = 'active' $$;
CALL datactl.lookup_function('datactl.find_api_token(bytea)');

CREATE FUNCTION datactl.find_service(p_hash bytea) RETURNS TABLE (tenant_id uuid, service_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT s.tenant_id, s.id FROM datactl.service_identities s JOIN datactl.tenants t ON t.id = s.tenant_id
        WHERE s.token_hash = p_hash AND s.status = 'active' AND (s.expires_at IS NULL OR s.expires_at > now()) AND t.status = 'active' $$;
CALL datactl.lookup_function('datactl.find_service(bytea)');

CREATE FUNCTION datactl.find_invite(p_hash bytea) RETURNS TABLE (tenant_id uuid, invite_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT i.tenant_id, i.id FROM datactl.invites i JOIN datactl.tenants t ON t.id = i.tenant_id
        WHERE i.token_hash = p_hash AND i.accepted_at IS NULL AND i.expires_at > now() AND t.status = 'active' $$;
CALL datactl.lookup_function('datactl.find_invite(bytea)');

-- throttle_record counts a failure and returns the time until which the key is
-- locked. The delay doubles after the fifth failure up to one hour.
CREATE FUNCTION datactl.throttle_record(p_key bytea, p_failure boolean) RETURNS timestamptz
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
DECLARE v datactl.auth_throttle%ROWTYPE;
BEGIN
  IF NOT p_failure THEN
    DELETE FROM datactl.auth_throttle WHERE key = p_key;
    RETURN NULL;
  END IF;
  INSERT INTO datactl.auth_throttle AS a (key, failures) VALUES (p_key, 1)
    ON CONFLICT (key) DO UPDATE SET
      failures = CASE WHEN a.updated_at < now() - interval '1 day' THEN 1 ELSE a.failures + 1 END,
      updated_at = now()
    RETURNING * INTO v;
  IF v.failures >= 5 THEN
    UPDATE datactl.auth_throttle SET locked_until = now() + least(interval '1 hour', interval '30 seconds' * power(2, least(v.failures - 5, 12)))
      WHERE key = p_key RETURNING locked_until INTO v.locked_until;
  END IF;
  RETURN v.locked_until;
END $$;
CALL datactl.lookup_function('datactl.throttle_record(bytea, boolean)');

CREATE FUNCTION datactl.throttle_check(p_key bytea) RETURNS timestamptz
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT locked_until FROM datactl.auth_throttle WHERE key = p_key AND locked_until > now() $$;
CALL datactl.lookup_function('datactl.throttle_check(bytea)');

-- jobs_claim leases ready jobs. Tenants with fewer running jobs go first so
-- that one large tenant cannot starve the others. The fence increases with
-- every lease; results that carry an older fence are refused.
CREATE FUNCTION datactl.jobs_claim(p_owner text, p_queues text[], p_site uuid, p_limit integer, p_lease interval)
  RETURNS TABLE (tenant_id uuid, job_id uuid, fence bigint)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
BEGIN
  RETURN QUERY
  WITH running AS (
    SELECT j.tenant_id, count(*) AS n FROM datactl.jobs j WHERE j.state = 'leased' AND j.lease_until > now() GROUP BY j.tenant_id
  ), ready AS (
    SELECT j.tenant_id, j.id,
           row_number() OVER (PARTITION BY j.tenant_id ORDER BY j.priority, j.run_at, j.id) AS place
    FROM datactl.jobs j
    WHERE j.state = 'queued' AND j.queue = ANY (p_queues) AND j.run_at <= now()
      AND (p_site IS NULL OR j.site_id = p_site)
  ), chosen AS (
    SELECT r.tenant_id, r.id FROM ready r LEFT JOIN running x ON x.tenant_id = r.tenant_id
    ORDER BY COALESCE(x.n, 0) + r.place, r.place LIMIT least(greatest(p_limit, 0), 100)
  ), locked AS (
    SELECT j.tenant_id, j.id FROM datactl.jobs j JOIN chosen c ON c.tenant_id = j.tenant_id AND c.id = j.id
    WHERE j.state = 'queued' FOR UPDATE OF j SKIP LOCKED
  )
  UPDATE datactl.jobs j SET state = 'leased', attempts = j.attempts + 1, lease_owner = p_owner,
      lease_until = now() + p_lease, fence = j.fence + 1, started_at = COALESCE(j.started_at, now())
    FROM locked l WHERE j.tenant_id = l.tenant_id AND j.id = l.id
    RETURNING j.tenant_id, j.id, j.fence;
END $$;
CALL datactl.lookup_function('datactl.jobs_claim(text, text[], uuid, integer, interval)');

-- jobs_expire returns jobs whose lease ran out to the queue, or marks them dead
-- after their last attempt.
CREATE FUNCTION datactl.jobs_expire() RETURNS integer
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
    WITH e AS (
      UPDATE datactl.jobs SET state = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END,
        lease_owner = NULL, lease_until = NULL,
        run_at = now() + least(interval '10 minutes', interval '5 seconds' * power(2, least(attempts, 10)))
      WHERE state = 'leased' AND lease_until < now() RETURNING 1)
    SELECT count(*)::integer FROM e
  $$;
CALL datactl.lookup_function('datactl.jobs_expire()');

-- jobs_resume returns the jobs that a node held when it was killed. The node
-- calls it once at start, while it alone holds its data directory, so nothing
-- of it can still be running. A job that keeps killing its node waits longer
-- each time and ends as dead after its last attempt.
CREATE FUNCTION datactl.jobs_resume(p_node text) RETURNS integer
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
    WITH e AS (
      UPDATE datactl.jobs SET state = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END,
        lease_owner = NULL, lease_until = NULL,
        run_at = CASE WHEN attempts <= 1 THEN now() ELSE now() + least(interval '10 minutes', interval '5 seconds' * power(2, least(attempts, 10))) END
      WHERE state = 'leased' AND length(p_node) >= 16 AND starts_with(lease_owner, p_node || '/') RETURNING 1)
    SELECT count(*)::integer FROM e
  $$;
CALL datactl.lookup_function('datactl.jobs_resume(text)');
