-- Single sign-on, provisioning and the records that tie a person to an
-- identity provider. See docs/architecture/decisions/0012-enterprise-identity.md.

ALTER TABLE datactl.users
  ADD COLUMN emergency_access boolean NOT NULL DEFAULT false,   -- may sign in with a password while single sign-on is enforced
  ADD COLUMN scim_rev         integer NOT NULL DEFAULT 1,       -- the version behind the ETag of the SCIM resource
  ADD COLUMN idp_departed     boolean NOT NULL DEFAULT false,   -- left through provisioning, so provisioning may reopen it
  ADD COLUMN idp_departed_at  timestamptz;

ALTER TABLE datactl.sessions
  ADD COLUMN provider_id uuid,       -- set for sessions that came from an identity provider
  ADD COLUMN idp_sid     text;       -- the provider's own session identifier, for back-channel logout
CREATE INDEX sessions_provider ON datactl.sessions (tenant_id, provider_id) WHERE provider_id IS NOT NULL AND revoked_at IS NULL;

CREATE TABLE datactl.identity_providers (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('oidc','saml')),
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  status        text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','disabled')),
  config        jsonb NOT NULL,            -- settings without secrets
  secret        bytea,                     -- sealed: client secret, or the private key of this side
  enforce       boolean NOT NULL DEFAULT true,   -- people of its domains sign in only through the provider, except emergency accounts
  jit_enabled   boolean NOT NULL DEFAULT false,  -- create accounts at first sign-in
  groups_from   text NOT NULL DEFAULT 'claims' CHECK (groups_from IN ('claims','scim')),
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  activated_at  timestamptz,
  tested_at     timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
CALL datactl.protect('datactl.identity_providers');
CREATE POLICY lookup_identity_providers ON datactl.identity_providers FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, kind, name, status) ON datactl.identity_providers TO datactl_lookup;

CREATE TABLE datactl.identity_domains (
  tenant_id    uuid NOT NULL,
  provider_id  uuid NOT NULL,
  domain       text NOT NULL CHECK (domain = lower(domain) AND length(domain) BETWEEN 3 AND 253 AND domain !~ '[@ ]'),
  verified_at  timestamptz,                -- only a verified claim routes sign-in
  verified_by  text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, provider_id, domain),
  FOREIGN KEY (tenant_id, provider_id) REFERENCES datactl.identity_providers ON DELETE CASCADE
);
-- One tenant at a time holds a verified domain, whichever provider carries it.
CREATE UNIQUE INDEX identity_domain_verified ON datactl.identity_domains (domain) WHERE verified_at IS NOT NULL;
CALL datactl.protect('datactl.identity_domains');
CREATE POLICY lookup_identity_domains ON datactl.identity_domains FOR SELECT TO datactl_lookup USING (true);
CREATE POLICY lookup_identity_domains_verify ON datactl.identity_domains FOR UPDATE TO datactl_lookup USING (true) WITH CHECK (true);
GRANT SELECT (tenant_id, provider_id, domain, verified_at) ON datactl.identity_domains TO datactl_lookup;
GRANT UPDATE (verified_at, verified_by) ON datactl.identity_domains TO datactl_lookup;

-- A person is known to a provider by issuer and subject, never by address.
CREATE TABLE datactl.external_identities (
  tenant_id     uuid NOT NULL,
  issuer        text NOT NULL,
  subject       text NOT NULL,
  provider_id   uuid NOT NULL,
  user_id       uuid NOT NULL,
  groups        text[] NOT NULL DEFAULT '{}',   -- as the provider sent them at the last sign-in
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, issuer, subject),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CREATE INDEX external_identities_user ON datactl.external_identities (tenant_id, user_id);
CALL datactl.protect('datactl.external_identities');

-- An administrator's explicit permission for the next sign-in at a provider to
-- take over an existing local account that has the same verified address.
CREATE TABLE datactl.identity_link_offers (
  tenant_id    uuid NOT NULL,
  user_id      uuid NOT NULL,
  provider_id  uuid NOT NULL,
  created_by   uuid NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, user_id, provider_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, provider_id) REFERENCES datactl.identity_providers ON DELETE CASCADE
);
CALL datactl.protect('datactl.identity_link_offers');

-- Nothing is kept for a sign-in that has not ended: the state of a flow travels
-- in a sealed cookie of the browser. Only a flow that ended is remembered, in
-- sso_seen below, until its cookie would have expired.

-- Identifiers that were used: assertions, logout tokens and sign-in flows, so that none works twice.
CREATE TABLE datactl.sso_seen (
  tenant_id    uuid NOT NULL,
  provider_id  uuid NOT NULL,
  key_hash     bytea NOT NULL,
  seen_until   timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, provider_id, key_hash)
);
CALL datactl.protect('datactl.sso_seen');

-- Which role a group of a provider (or of provisioning, provider_id null) means.
CREATE TABLE datactl.idp_role_mappings (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL,
  provider_id  uuid,
  group_value  text NOT NULL CHECK (length(group_value) BETWEEN 1 AND 256),
  role         text NOT NULL CHECK (role !~ '^platform_'),
  created_by   uuid NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, provider_id) REFERENCES datactl.identity_providers ON DELETE CASCADE
);
CREATE UNIQUE INDEX idp_role_mappings_once ON datactl.idp_role_mappings
  (tenant_id, COALESCE(provider_id, '00000000-0000-0000-0000-000000000000'), group_value, role);
CALL datactl.protect('datactl.idp_role_mappings');

-- The roles a person holds because of their groups. They are recomputed from
-- the mapping at every sign-in and every provisioning change, and they count in
-- every access decision next to the roles that an administrator gave.
CREATE TABLE datactl.idp_role_grants (
  tenant_id  uuid NOT NULL,
  user_id    uuid NOT NULL,
  role       text NOT NULL CHECK (role !~ '^platform_'),
  origin     text NOT NULL,                -- a provider id, or scim
  PRIMARY KEY (tenant_id, user_id, role, origin),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CALL datactl.protect('datactl.idp_role_grants');

CREATE TABLE datactl.scim_credentials (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  token_hash    bytea NOT NULL UNIQUE,
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz,
  last_used_at  timestamptz,
  can_reactivate boolean NOT NULL DEFAULT true,   -- false: a person that provisioning removed stays closed
  PRIMARY KEY (tenant_id, id)
);
CALL datactl.protect('datactl.scim_credentials');
CREATE POLICY lookup_scim_credentials ON datactl.scim_credentials FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, token_hash, revoked_at, expires_at) ON datactl.scim_credentials TO datactl_lookup;

CREATE TABLE datactl.scim_groups (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  display_name  text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 256),
  external_id   text,
  rev           integer NOT NULL DEFAULT 1,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, display_name)
);
CREATE UNIQUE INDEX scim_groups_external ON datactl.scim_groups (tenant_id, external_id) WHERE external_id IS NOT NULL;
CALL datactl.protect('datactl.scim_groups');

CREATE TABLE datactl.scim_group_members (
  tenant_id  uuid NOT NULL,
  group_id   uuid NOT NULL,
  user_id    uuid NOT NULL,
  PRIMARY KEY (tenant_id, group_id, user_id),
  FOREIGN KEY (tenant_id, group_id) REFERENCES datactl.scim_groups ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE
);
CALL datactl.protect('datactl.scim_group_members');

-- A request identifier that was applied, so that a replay does nothing.
CREATE TABLE datactl.scim_requests (
  tenant_id    uuid NOT NULL,
  request_key  bytea NOT NULL,
  at           timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, request_key)
);
CALL datactl.protect('datactl.scim_requests', 'tenant_id', 'SELECT, INSERT, DELETE');

-- Lookups before the tenant is known -----------------------------------------

CREATE FUNCTION datactl.find_identity_providers(p_domain text) RETURNS TABLE (tenant_id uuid, provider_id uuid, kind text, name text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
    SELECT p.tenant_id, p.id, p.kind, p.name FROM datactl.identity_domains d
      JOIN datactl.identity_providers p ON p.tenant_id = d.tenant_id AND p.id = d.provider_id
      JOIN datactl.tenants t ON t.id = p.tenant_id
    WHERE d.domain = lower(p_domain) AND d.verified_at IS NOT NULL AND p.status = 'active' AND t.status = 'active'
    ORDER BY p.name LIMIT 10
  $$;
CALL datactl.lookup_function('datactl.find_identity_providers(text)');

CREATE FUNCTION datactl.find_identity_provider(p_id uuid) RETURNS TABLE (tenant_id uuid, kind text, status text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT p.tenant_id, p.kind, p.status FROM datactl.identity_providers p JOIN datactl.tenants t ON t.id = p.tenant_id
        WHERE p.id = p_id AND t.status = 'active' $$;
CALL datactl.lookup_function('datactl.find_identity_provider(uuid)');

CREATE FUNCTION datactl.find_scim_credential(p_hash bytea) RETURNS TABLE (tenant_id uuid, credential_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT c.tenant_id, c.id FROM datactl.scim_credentials c JOIN datactl.tenants t ON t.id = c.tenant_id
        WHERE c.token_hash = p_hash AND c.revoked_at IS NULL AND c.expires_at > now() AND t.status = 'active' $$;
CALL datactl.lookup_function('datactl.find_scim_credential(bytea)');

-- A platform administrator confirms that a tenant controls a mail domain.
CREATE FUNCTION datactl.identity_domain_verify(p_tenant uuid, p_domain text, p_by text) RETURNS integer
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
  DECLARE n integer;
  BEGIN
    UPDATE datactl.identity_domains SET verified_at = now(), verified_by = p_by
      WHERE tenant_id = p_tenant AND domain = lower(p_domain) AND verified_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
  END $$;
CALL datactl.lookup_function('datactl.identity_domain_verify(uuid, text, text)');
