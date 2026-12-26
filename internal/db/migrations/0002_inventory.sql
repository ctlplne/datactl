-- Sources, scans, objects, findings, classifier rules, stewardship and the
-- access graph. Every row keeps when it was first and last observed, so past
-- states can be reconstructed.

-- new_id returns a time-ordered UUIDv7 for rows created inside SQL, so that
-- they sort with the identifiers the server creates.
CREATE FUNCTION datactl.new_id() RETURNS uuid LANGUAGE sql VOLATILE PARALLEL SAFE AS $$
  SELECT encode(set_bit(set_bit(overlay(uuid_send(gen_random_uuid())
    PLACING substring(int8send(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint) FROM 3) FROM 1 FOR 6), 52, 1), 53, 1), 'hex')::uuid
$$;

-- id_from_text decodes a prefixed identifier such as src_… to its UUID, or NULL
-- when the text is not one. It mirrors internal/ids.
CREATE FUNCTION datactl.id_from_text(t text) RETURNS uuid LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE body text; hi bigint := 0; lo bigint := 0; v integer; i integer; carry bigint;
BEGIN
  body := split_part(t, '_', 2);
  IF length(body) <> 26 OR split_part(t, '_', 3) <> '' THEN RETURN NULL; END IF;
  FOR i IN 1..26 LOOP
    v := strpos('0123456789abcdefghjkmnpqrstvwxyz', substr(body, i, 1)) - 1;
    IF v < 0 THEN RETURN NULL; END IF;
    carry := (lo >> 59) & 31;
    hi := (hi << 5) | carry;
    lo := (lo << 5) | v;
  END LOOP;
  RETURN encode(int8send(hi) || int8send(lo), 'hex')::uuid;
END $$;

CREATE TABLE datactl.sources (
  tenant_id      uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id             uuid NOT NULL,
  kind           text NOT NULL,
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description    text NOT NULL DEFAULT '',
  site_id        uuid,
  environment    text NOT NULL DEFAULT 'unknown' CHECK (environment IN ('production','test','development','unknown')),
  status         text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','paused','retired')),
  settings       jsonb NOT NULL DEFAULT '{}',
  scope          jsonb NOT NULL DEFAULT '{}',
  budget         jsonb NOT NULL DEFAULT '{}',
  read_mode      text NOT NULL DEFAULT 'sample' CHECK (read_mode IN ('metadata','sample','full')),
  schedule       text NOT NULL DEFAULT 'daily' CHECK (schedule IN ('manual','hourly','daily','weekly')),
  quiet_hours    jsonb NOT NULL DEFAULT '[]',
  check_report   jsonb,
  check_ok       boolean,
  checked_at     timestamptz,
  discovered_at  timestamptz,   -- last complete listing
  content_at     timestamptz,   -- last content scan
  access_at      timestamptz,   -- last permission collection
  activity_at    timestamptz,   -- activity known through this time
  alert          text NOT NULL DEFAULT '',  -- for example 'access_lost' or 'mass_disappearance'
  alert_detail   text NOT NULL DEFAULT '',
  delta_cursor   text NOT NULL DEFAULT '',  -- place in the provider's change feed; the next scan of changes goes on from it
  changes_at     timestamptz,   -- the feed was read to its end
  version        integer NOT NULL DEFAULT 1,
  created_by     uuid,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  retired_at     timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name),
  FOREIGN KEY (tenant_id, site_id) REFERENCES datactl.sites (tenant_id, id)
);
CALL datactl.protect('datactl.sources');

CREATE TABLE datactl.source_secrets (
  tenant_id   uuid NOT NULL,
  source_id   uuid NOT NULL,
  key         text NOT NULL,
  sealed      bytea,           -- value sealed with the tenant key, or
  reference   text,            -- env:NAME or file:/path resolved by the worker
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, source_id, key),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE,
  CHECK ((sealed IS NULL) <> (reference IS NULL))
);
CALL datactl.protect('datactl.source_secrets');

CREATE TABLE datactl.scans (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  source_id        uuid NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('discovery','content','access','full','changes')),
  trigger          text NOT NULL CHECK (trigger IN ('manual','schedule','delta','cli')),
  status           text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','succeeded','partial','failed','cancelled')),
  scope            jsonb NOT NULL DEFAULT '{}',
  plan             jsonb NOT NULL DEFAULT '{}',
  requested_by     uuid,
  worker           text NOT NULL DEFAULT '',
  cursor           text NOT NULL DEFAULT '',
  feed_position    text NOT NULL DEFAULT '',  -- place in the change feed before this listing began
  counts           jsonb NOT NULL DEFAULT '{}',
  error_code       text NOT NULL DEFAULT '',
  error_detail     text NOT NULL DEFAULT '',
  created_at       timestamptz NOT NULL DEFAULT now(),
  started_at       timestamptz,
  heartbeat_at     timestamptz,
  finished_at      timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CREATE INDEX scans_source ON datactl.scans (tenant_id, source_id, created_at DESC);
CREATE UNIQUE INDEX scans_one_active ON datactl.scans (tenant_id, source_id) WHERE status IN ('queued','running');
CALL datactl.protect('datactl.scans');

CREATE TABLE datactl.objects (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  source_id        uuid NOT NULL,
  provider_id      text NOT NULL,
  account          text NOT NULL DEFAULT '',
  region           text NOT NULL DEFAULT '',
  namespace        text NOT NULL DEFAULT '',
  parent_id        uuid,
  kind             text NOT NULL,
  name             text NOT NULL,
  path             text NOT NULL,
  size_bytes       bigint NOT NULL DEFAULT 0,
  row_estimate     bigint,
  columns          jsonb,
  revision         text NOT NULL DEFAULT '',
  media_type       text NOT NULL DEFAULT '',
  owner_ref        text NOT NULL DEFAULT '',
  state            text NOT NULL DEFAULT 'present',
  state_note       text NOT NULL DEFAULT '',
  protection       jsonb NOT NULL DEFAULT '{}',
  attributes       jsonb NOT NULL DEFAULT '{}',
  source_created   timestamptz,
  source_modified  timestamptz,
  content_state    text NOT NULL DEFAULT 'not_inspected' CHECK (content_state IN
    ('not_inspected','complete','sampled','partial','masked','unsupported','encrypted','corrupt','denied','throttled','failed','empty','not_applicable')),
  content_reason   text NOT NULL DEFAULT '',
  content_detail   jsonb NOT NULL DEFAULT '{}',
  content_at       timestamptz,
  content_revision text NOT NULL DEFAULT '',
  engine_version   text NOT NULL DEFAULT '',
  max_tier         text NOT NULL DEFAULT '',
  owner_steward    uuid,   -- accepted owner of this object or of the nearest container that has one
  first_seen_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz NOT NULL DEFAULT now(),
  missing_since    timestamptz,
  removed_at       timestamptz,
  removed_reason   text NOT NULL DEFAULT '',
  last_scan_id     uuid,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, source_id, provider_id),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CREATE INDEX objects_parent ON datactl.objects (tenant_id, parent_id);
CREATE INDEX objects_listing ON datactl.objects (tenant_id, source_id, path) WHERE removed_at IS NULL;
CREATE INDEX objects_tier ON datactl.objects (tenant_id, max_tier, id) WHERE removed_at IS NULL;
-- Ranking walks the objects of one source in the order of their IDs.
CREATE INDEX objects_walk ON datactl.objects (tenant_id, source_id, id) WHERE removed_at IS NULL;
CREATE INDEX objects_coverage ON datactl.objects (tenant_id, content_state) WHERE removed_at IS NULL;
CALL datactl.protect('datactl.objects');

-- Finding objects by a part of their path. Under row security the database may
-- apply only operators that are marked leakproof before the tenant condition,
-- and neither LIKE nor the trigram operators are. An index on the path would
-- never be used by the runtime role, and every search would read all objects of
-- the organisation. The search goes through one function that looks in an index
-- of its own and returns only the identifiers of the current organisation.
--
-- search_keys are the pieces of three characters of a text, each hashed with
-- the organisation as the seed. Two organisations share no key, so what a
-- search visits in the index does not depend on the names that others have
-- stored. It is written in PL/pgSQL without settings of its own, because it
-- runs for every row that is written: an SQL function that is not inlined costs
-- several times as much. A path is at most 4,000 characters.
CREATE FUNCTION datactl.search_keys(tenant uuid, t text) RETURNS bigint[]
  LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
  AS $$
DECLARE
  folded text := pg_catalog.lower(t);
  seed bigint := pg_catalog.hashtextextended(tenant::pg_catalog.text, 0);
  keys bigint[] := '{}';
BEGIN
  FOR i IN 1 .. pg_catalog.length(folded) - 2 LOOP
    keys := keys || pg_catalog.hashtextextended(pg_catalog.substr(folded, i, 3), seed);
  END LOOP;
  RETURN keys;
END $$;

-- New entries wait in a list that every search reads through, whoever they
-- belong to. It is kept small, so that what a search reads varies little with
-- what others have just written; which names they wrote makes no difference,
-- because no key of theirs is a key of this organisation.
CREATE INDEX objects_search ON datactl.objects USING gin (datactl.search_keys(tenant_id, path)) WITH (gin_pending_list_limit = 256);

CREATE POLICY lookup_search ON datactl.objects FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, path) ON datactl.objects TO datactl_lookup;

-- search_objects returns at most p_most objects of the current organisation
-- whose path holds p_text, whatever its case. A text of less than three
-- characters has no key and finds nothing here. The keys are tried first, then
-- the organisation and the text itself; OFFSET 0 and the setting keep the
-- planner from reading the table in any other way, which would read the rows of
-- every organisation.
CREATE FUNCTION datactl.search_objects(p_text text, p_most integer) RETURNS SETOF uuid
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl SET enable_seqscan = off
  AS $$
    SELECT c.id FROM (
      SELECT o.tenant_id, o.id, o.path FROM datactl.objects o
      WHERE length(p_text) >= 3 AND datactl.current_tenant() IS NOT NULL
        AND datactl.search_keys(o.tenant_id, o.path) @> datactl.search_keys(datactl.current_tenant(), p_text)
      OFFSET 0
    ) AS c
    WHERE c.tenant_id = datactl.current_tenant() AND strpos(lower(c.path), lower(p_text)) > 0
    LIMIT least(greatest(p_most, 0), 10001)
  $$;
CALL datactl.lookup_function('datactl.search_objects(text, integer)');

CREATE TABLE datactl.object_fingerprints (
  tenant_id  uuid NOT NULL,
  object_id  uuid NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('exact','similar')),
  value      bytea NOT NULL,   -- keyed hash of the content digest, or one similarity band
  PRIMARY KEY (tenant_id, object_id, kind, value),
  FOREIGN KEY (tenant_id, object_id) REFERENCES datactl.objects ON DELETE CASCADE
);
CREATE INDEX object_fingerprints_value ON datactl.object_fingerprints (tenant_id, kind, value);
CALL datactl.protect('datactl.object_fingerprints');

CREATE TABLE datactl.custom_classes (
  tenant_id    uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  class_id     text NOT NULL CHECK (class_id LIKE 'custom.%'),
  name         text NOT NULL,
  tier         text NOT NULL CHECK (tier IN ('public','internal','confidential','restricted')),
  description  text NOT NULL DEFAULT '',
  created_by   uuid,
  created_at   timestamptz NOT NULL DEFAULT now(),
  retired_at   timestamptz,
  PRIMARY KEY (tenant_id, class_id)
);
CALL datactl.protect('datactl.custom_classes');

CREATE TABLE datactl.classifier_rules (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('term','exact','suppress','reclassify','tier')),
  class_id      text NOT NULL,
  name          text NOT NULL,
  definition    jsonb NOT NULL,
  sealed        bytea,          -- keyed hashes for exact-data rules
  status        text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','retired')),
  version       integer NOT NULL DEFAULT 1,
  impact        jsonb,
  created_by    uuid,
  created_at    timestamptz NOT NULL DEFAULT now(),
  activated_by  uuid,
  activated_at  timestamptz,
  retired_at    timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CALL datactl.protect('datactl.classifier_rules');

CREATE TABLE datactl.findings (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  source_id      uuid NOT NULL,
  object_id      uuid NOT NULL,
  field          text NOT NULL DEFAULT '',
  class_id       text NOT NULL,
  tier           text NOT NULL,
  confidence     double precision NOT NULL,
  occurrences    bigint NOT NULL,
  distinct_count bigint,
  distinct_exact boolean NOT NULL DEFAULT false,
  examined       bigint NOT NULL DEFAULT 0,
  data_state     text NOT NULL DEFAULT 'unknown',
  signals        jsonb NOT NULL DEFAULT '[]',
  contrary       jsonb NOT NULL DEFAULT '[]',
  detectors      jsonb NOT NULL DEFAULT '[]',
  locations      jsonb NOT NULL DEFAULT '[]',
  status         text NOT NULL DEFAULT 'open' CHECK (status IN ('open','confirmed','dismissed','corrected','resolved')),
  status_reason  text NOT NULL DEFAULT '',
  rule_id        uuid,
  first_seen_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  last_scan_id   uuid,
  resolved_at    timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, object_id, field, class_id),
  FOREIGN KEY (tenant_id, object_id) REFERENCES datactl.objects ON DELETE CASCADE
);
CREATE INDEX findings_source ON datactl.findings (tenant_id, source_id, class_id) WHERE status IN ('open','confirmed');
CREATE INDEX findings_class ON datactl.findings (tenant_id, class_id, confidence DESC) WHERE status IN ('open','confirmed');
CALL datactl.protect('datactl.findings');

CREATE TABLE datactl.finding_reviews (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL,
  finding_id  uuid NOT NULL,
  actor_id    uuid NOT NULL,
  action      text NOT NULL CHECK (action IN ('confirm','dismiss','correct','appeal','reopen')),
  to_class    text NOT NULL DEFAULT '',
  apply_to    text NOT NULL DEFAULT 'finding' CHECK (apply_to IN ('finding','field_name','source_field')),
  reason      text NOT NULL DEFAULT '',
  rule_id     uuid,
  at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, finding_id) REFERENCES datactl.findings ON DELETE CASCADE
);
CREATE INDEX finding_reviews_finding ON datactl.finding_reviews (tenant_id, finding_id, at);
CALL datactl.protect('datactl.finding_reviews');

CREATE TABLE datactl.stewardships (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  target_type   text NOT NULL CHECK (target_type IN ('source','object','agent','destination')),
  target_id     uuid NOT NULL,
  role          text NOT NULL CHECK (role IN ('owner','deputy','custodian','responder')),
  user_id       uuid NOT NULL,
  status        text NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed','accepted','declined','ended')),
  evidence      text NOT NULL DEFAULT '',
  proposed_by   uuid,
  proposed_at   timestamptz NOT NULL DEFAULT now(),
  respond_by    timestamptz,
  responded_at  timestamptz,
  attest_by     timestamptz,
  attested_at   timestamptz,
  ended_at      timestamptz,
  ended_by      uuid,
  end_reason    text NOT NULL DEFAULT '' CHECK (end_reason IN ('','resigned','replaced','withdrawn','departed')),
  note          text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users
);
-- While somebody new has not answered yet, the present person stays in charge.
CREATE UNIQUE INDEX stewardships_current ON datactl.stewardships (tenant_id, target_type, target_id, role, status) WHERE status IN ('proposed','accepted');
CREATE INDEX stewardships_user ON datactl.stewardships (tenant_id, user_id) WHERE status IN ('proposed','accepted');
CALL datactl.protect('datactl.stewardships');

-- Access graph -----------------------------------------------------------------

-- One person, service or agent can have accounts in many sources.
CREATE TABLE datactl.identities (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id          uuid NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('person','service','agent','shared')),
  name        text NOT NULL,
  email       text NOT NULL DEFAULT '',
  user_id     uuid,
  service_id  uuid,
  created_by  uuid,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX identities_email ON datactl.identities (tenant_id, email) WHERE email <> '';
CREATE UNIQUE INDEX identities_service ON datactl.identities (tenant_id, service_id) WHERE service_id IS NOT NULL;
CREATE INDEX identities_name ON datactl.identities (tenant_id, lower(name));
CALL datactl.protect('datactl.identities');

CREATE TABLE datactl.principals (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  source_id      uuid NOT NULL,
  provider_id    text NOT NULL,
  kind           text NOT NULL,
  name           text NOT NULL,
  email          text NOT NULL DEFAULT '',
  enabled        boolean,
  attributes     jsonb NOT NULL DEFAULT '{}',
  identity_id    uuid,             -- the person, service or agent behind the account
  identity_basis text NOT NULL DEFAULT '' CHECK (identity_basis IN ('','email','login','confirmed')),
  identity_by    uuid,
  identity_at    timestamptz,
  first_seen_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  ended_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, source_id, provider_id),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CREATE INDEX principals_name ON datactl.principals (tenant_id, lower(name));
CREATE INDEX principals_identity ON datactl.principals (tenant_id, identity_id) WHERE identity_id IS NOT NULL;
CALL datactl.protect('datactl.principals');

CREATE TABLE datactl.memberships (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  source_id      uuid NOT NULL,
  member_id      uuid NOT NULL,
  group_id       uuid NOT NULL,
  inherits       boolean NOT NULL DEFAULT true,
  condition      text NOT NULL DEFAULT '',
  expires_at     timestamptz,
  change_ref     text NOT NULL DEFAULT '',  -- provider handle that removes exactly this membership
  attributes     jsonb NOT NULL DEFAULT '{}',
  first_seen_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  ended_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, member_id) REFERENCES datactl.principals ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, group_id) REFERENCES datactl.principals ON DELETE CASCADE
);
CREATE UNIQUE INDEX memberships_current ON datactl.memberships (tenant_id, source_id, member_id, group_id) WHERE ended_at IS NULL;
CREATE INDEX memberships_group ON datactl.memberships (tenant_id, group_id);
CREATE INDEX memberships_member ON datactl.memberships (tenant_id, member_id);
CALL datactl.protect('datactl.memberships');

CREATE TABLE datactl.grants (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  source_id      uuid NOT NULL,
  object_id      uuid NOT NULL,
  principal_id   uuid NOT NULL,
  actions        text[] NOT NULL,
  native         text NOT NULL,
  effect         text NOT NULL CHECK (effect IN ('allow','deny')),
  columns        text[] NOT NULL DEFAULT '{}',
  condition      text NOT NULL DEFAULT '',
  inherited_from uuid,
  granted_by     text NOT NULL DEFAULT '',
  expires_at     timestamptz,
  change_ref     text NOT NULL DEFAULT '',
  attributes     jsonb NOT NULL DEFAULT '{}',
  fingerprint    bytea NOT NULL,   -- identity of the grant for change detection
  first_seen_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  ended_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, object_id) REFERENCES datactl.objects ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, principal_id) REFERENCES datactl.principals ON DELETE CASCADE
);
CREATE UNIQUE INDEX grants_current ON datactl.grants (tenant_id, source_id, fingerprint) WHERE ended_at IS NULL;
CREATE INDEX grants_object ON datactl.grants (tenant_id, object_id);
CREATE INDEX grants_principal ON datactl.grants (tenant_id, principal_id);
CALL datactl.protect('datactl.grants');

-- What a permission read could not look into: one object with everything inside
-- it, or the members of one group. Facts under an open gap are not ended by a
-- read and are shown as unconfirmed since first_seen_at.
CREATE TABLE datactl.access_gaps (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  source_id      uuid NOT NULL,
  target_type    text NOT NULL CHECK (target_type IN ('object','group')),
  target_id      uuid NOT NULL,   -- an object, or the principal of a group; both go only with their source
  reason         text NOT NULL DEFAULT '',
  off            boolean NOT NULL DEFAULT false, -- the service is turned off and nothing was seen there
  first_seen_at  timestamptz NOT NULL,
  last_seen_at   timestamptz NOT NULL,
  ended_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CREATE UNIQUE INDEX access_gaps_current ON datactl.access_gaps (tenant_id, source_id, target_type, target_id) WHERE ended_at IS NULL;
CREATE INDEX access_gaps_target ON datactl.access_gaps (tenant_id, target_id);
CALL datactl.protect('datactl.access_gaps');

CREATE TABLE datactl.activity (
  tenant_id     uuid NOT NULL,
  id            uuid NOT NULL,
  source_id     uuid NOT NULL,
  at            timestamptz NOT NULL,
  received_at   timestamptz NOT NULL DEFAULT now(),
  principal_id  uuid,
  principal_ref text NOT NULL DEFAULT '',
  object_id     uuid,
  object_ref    text NOT NULL DEFAULT '',
  action        text NOT NULL,
  outcome       text NOT NULL,
  native        text NOT NULL DEFAULT '',
  client        text NOT NULL DEFAULT '',
  volume        bigint,
  attributes    jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id, at, id)
) PARTITION BY RANGE (at);
CREATE TABLE datactl.activity_default PARTITION OF datactl.activity DEFAULT;
CREATE INDEX activity_object ON datactl.activity (tenant_id, object_id, at DESC);
CREATE INDEX activity_principal ON datactl.activity (tenant_id, principal_id, at DESC);
CALL datactl.protect('datactl.activity', 'tenant_id', 'SELECT, INSERT, DELETE');
CALL datactl.protect('datactl.activity_default', 'tenant_id', 'SELECT, INSERT, DELETE');
