-- Individual requests, the search for a person's data, fulfilment tasks, legal
-- holds and export packages. See docs/architecture/decisions/0016.
--
-- What a requester told us is sealed with the organisation's key. What has to
-- be compared later is kept as keyed hashes. Values read from sources are never
-- stored; only the package that is handed over holds them, sealed with a key
-- that follows from the one-time link and its code.

CREATE TABLE datactl.privacy_settings (
  tenant_id         uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  time_zone         text NOT NULL DEFAULT 'UTC',
  holidays          text[] NOT NULL DEFAULT '{}',
  keep_days         integer NOT NULL DEFAULT 30,    -- what a requester told us goes this long after a request ended
  watch_days        integer NOT NULL DEFAULT 180,   -- how long datactl looks for deleted data to come back
  download_hours    integer NOT NULL DEFAULT 72,
  require_identity  boolean NOT NULL DEFAULT true,
  intake_enabled    boolean NOT NULL DEFAULT false,
  intake_key        text NOT NULL DEFAULT '',       -- the public part of the form's address
  intake_notice     text NOT NULL DEFAULT '',
  updated_by        uuid,
  updated_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id)
);
CREATE UNIQUE INDEX privacy_settings_intake ON datactl.privacy_settings (intake_key) WHERE intake_key <> '';
CALL datactl.protect('datactl.privacy_settings');

CREATE TABLE datactl.privacy_rules (
  tenant_id         uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  kind              text NOT NULL CHECK (kind IN ('access','correction','export','objection','restriction','deletion','appeal')),
  amount            integer NOT NULL,
  unit              text NOT NULL CHECK (unit IN ('days','business_days')),
  extension_amount  integer NOT NULL DEFAULT 0,
  updated_by        uuid,
  updated_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, kind)
);
CALL datactl.protect('datactl.privacy_rules');

CREATE TABLE datactl.privacy_requests (
  tenant_id         uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id                uuid NOT NULL,
  number            bigint NOT NULL,
  kind              text NOT NULL CHECK (kind IN ('access','correction','export','objection','restriction','deletion','appeal')),
  state             text NOT NULL CHECK (state IN ('received','open','awaiting_approval','fulfilling','verifying','completed','refused','withdrawn')),
  channel           text NOT NULL CHECK (channel IN ('staff','web')),
  appeals           uuid,
  received_at       timestamptz NOT NULL,
  created_by        uuid,
  rule              jsonb,           -- the deadline rule and calendar as they were on receipt
  due_at            timestamptz,     -- absent means that no rule is set, which is shown
  paused_at         timestamptz,
  extended_at       timestamptz,
  sealed            bytea,           -- what the requester wrote and reviewers noted
  submitted_digest  text NOT NULL DEFAULT '',
  submitted_by      uuid,
  submitted_at      timestamptz,
  approved_digest   text NOT NULL DEFAULT '',
  approved_by       uuid,
  approved_at       timestamptz,
  ended_at          timestamptz,
  ended_by          uuid,
  purge_after       timestamptz,
  purged_at         timestamptz,
  watch_until       timestamptz,
  reopened          integer NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, number),
  FOREIGN KEY (tenant_id, appeals) REFERENCES datactl.privacy_requests (tenant_id, id) ON DELETE SET NULL (appeals)
);
CREATE INDEX privacy_requests_open ON datactl.privacy_requests (tenant_id, due_at) WHERE ended_at IS NULL;
CREATE INDEX privacy_requests_purge ON datactl.privacy_requests (tenant_id, purge_after) WHERE purged_at IS NULL AND purge_after IS NOT NULL;
CREATE INDEX privacy_requests_watch ON datactl.privacy_requests (tenant_id, watch_until) WHERE watch_until IS NOT NULL;
CALL datactl.protect('datactl.privacy_requests');

CREATE TABLE datactl.privacy_identifiers (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL,
  request_id  uuid NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('name','former_name','email','phone','customer_number','birth_date')),
  sealed      bytea,            -- gone after the retention of the request
  hash        bytea NOT NULL,   -- keyed hash of the normalised value
  origin      text NOT NULL CHECK (origin IN ('requester','reviewer')),
  added_by    uuid,
  added_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, request_id, kind, hash),
  FOREIGN KEY (tenant_id, request_id) REFERENCES datactl.privacy_requests ON DELETE CASCADE
);
CREATE INDEX privacy_identifiers_hash ON datactl.privacy_identifiers (tenant_id, kind, hash);
CALL datactl.protect('datactl.privacy_identifiers');

-- Who worked on a request. None of them may approve it.
CREATE TABLE datactl.privacy_workers (
  tenant_id   uuid NOT NULL,
  request_id  uuid NOT NULL,
  user_id     uuid NOT NULL,
  PRIMARY KEY (tenant_id, request_id, user_id),
  FOREIGN KEY (tenant_id, request_id) REFERENCES datactl.privacy_requests ON DELETE CASCADE
);
CALL datactl.protect('datactl.privacy_workers');

CREATE TABLE datactl.privacy_events (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL,
  request_id  uuid NOT NULL,
  at          timestamptz NOT NULL,
  user_id     uuid,
  event       text NOT NULL,
  detail      jsonb NOT NULL DEFAULT '{}',   -- codes, counts and identifiers only
  note        bytea,                         -- sealed: people write names into notes
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, request_id) REFERENCES datactl.privacy_requests ON DELETE CASCADE
);
CREATE INDEX privacy_events_request ON datactl.privacy_events (tenant_id, request_id, id);
CALL datactl.protect('datactl.privacy_events');

CREATE TABLE datactl.privacy_checks (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  request_id       uuid NOT NULL,
  method           text NOT NULL CHECK (method IN ('contact_code','document_seen','representative')),
  state            text NOT NULL CHECK (state IN ('pending','passed','failed','expired')),
  detail           text NOT NULL DEFAULT '',  -- the kind of document or proof, or how the code went out
  record_id        uuid,                      -- the record whose contact address the code went to
  code_hash        bytea,
  code_expires_at  timestamptz,
  code_attempts    integer NOT NULL DEFAULT 0,
  checked_by       uuid NOT NULL,
  created_at       timestamptz NOT NULL,
  decided_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, request_id) REFERENCES datactl.privacy_requests ON DELETE CASCADE
);
CREATE INDEX privacy_checks_request ON datactl.privacy_checks (tenant_id, request_id);
CALL datactl.protect('datactl.privacy_checks');

-- What became of the look into each source. A source that was not looked into
-- has a row that says so.
CREATE TABLE datactl.privacy_searches (
  tenant_id    uuid NOT NULL,
  request_id   uuid NOT NULL,
  source_id    uuid NOT NULL,
  state        text NOT NULL CHECK (state IN ('pending','searched','partial','unavailable','denied','not_searched','by_hand')),
  reason       text NOT NULL DEFAULT '',
  objects      integer NOT NULL DEFAULT 0,
  unread       integer NOT NULL DEFAULT 0,
  units        bigint NOT NULL DEFAULT 0,
  listed_at    timestamptz,   -- how old the listing of the source was
  searched_at  timestamptz,
  next_try_at  timestamptz,
  PRIMARY KEY (tenant_id, request_id, source_id),
  FOREIGN KEY (tenant_id, request_id) REFERENCES datactl.privacy_requests ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CREATE INDEX privacy_searches_retry ON datactl.privacy_searches (tenant_id, next_try_at) WHERE next_try_at IS NOT NULL;
CALL datactl.protect('datactl.privacy_searches');

CREATE TABLE datactl.privacy_records (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  request_id       uuid NOT NULL,
  source_id        uuid NOT NULL,
  object_id        uuid NOT NULL,
  fingerprint      bytea NOT NULL,   -- keyed hash of what makes the record this record
  strength         text NOT NULL CHECK (strength IN ('strong','ambiguous')),
  state            text NOT NULL CHECK (state IN ('matched','undecided','confirmed','rejected')),
  evidence_for     text[] NOT NULL DEFAULT '{}',
  evidence_against text[] NOT NULL DEFAULT '{}',
  approved         boolean NOT NULL DEFAULT false,
  disposition      text NOT NULL DEFAULT '' CHECK (disposition IN ('','deleted','restricted','held','pending_expiry','reappeared','unverified','done')),
  expiry_at        timestamptz,
  verified_at      timestamptz,
  first_found_at   timestamptz NOT NULL,
  last_seen_at     timestamptz NOT NULL,
  decided_by       uuid,
  decided_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, request_id, object_id, fingerprint),
  FOREIGN KEY (tenant_id, request_id) REFERENCES datactl.privacy_requests ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CREATE INDEX privacy_records_source ON datactl.privacy_records (tenant_id, source_id);
CREATE INDEX privacy_records_print ON datactl.privacy_records (tenant_id, object_id, fingerprint);
CALL datactl.protect('datactl.privacy_records');

-- A reviewer's change to what is blacked out in a record. Positions only.
CREATE TABLE datactl.privacy_redactions (
  tenant_id   uuid NOT NULL,
  record_id   uuid NOT NULL,
  field       integer NOT NULL,
  from_byte   integer NOT NULL,
  to_byte     integer NOT NULL,
  hide        boolean NOT NULL,   -- false takes a proposed mark away
  by_user     uuid NOT NULL,
  at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, record_id, field, from_byte, to_byte),
  FOREIGN KEY (tenant_id, record_id) REFERENCES datactl.privacy_records (tenant_id, id) ON DELETE CASCADE
);
CALL datactl.protect('datactl.privacy_redactions');

CREATE TABLE datactl.privacy_tasks (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL,
  request_id   uuid NOT NULL,
  source_id    uuid NOT NULL,
  kind         text NOT NULL CHECK (kind IN ('search','disclose','delete','correct','restrict','stop_processing')),
  state        text NOT NULL CHECK (state IN ('open','done','blocked','cancelled')),
  reason       text NOT NULL DEFAULT '',   -- why it is open or blocked, as a code
  assignee     uuid,
  created_at   timestamptz NOT NULL,
  done_by      uuid,
  done_at      timestamptz,
  proof        bytea,                      -- sealed note or ticket reference
  reopened     integer NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, request_id, source_id, kind),
  FOREIGN KEY (tenant_id, request_id) REFERENCES datactl.privacy_requests ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CREATE INDEX privacy_tasks_open ON datactl.privacy_tasks (tenant_id, id) WHERE state IN ('open','blocked');
CALL datactl.protect('datactl.privacy_tasks');

CREATE TABLE datactl.privacy_holds (
  tenant_id    uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id           uuid NOT NULL,
  number       bigint NOT NULL,
  title        bytea NOT NULL,   -- sealed: people write names into titles
  reason       bytea NOT NULL,   -- sealed
  state        text NOT NULL CHECK (state IN ('proposed','active','ended')),
  created_by   uuid NOT NULL,
  created_at   timestamptz NOT NULL,
  approved_by  uuid,
  approved_at  timestamptz,
  begins_at    timestamptz NOT NULL,
  ends_at      timestamptz,
  ended_by     uuid,
  ended_at     timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, number),
  CHECK (approved_by IS NULL OR approved_by <> created_by)
);
CALL datactl.protect('datactl.privacy_holds');

CREATE TABLE datactl.privacy_hold_scopes (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  hold_id          uuid NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('source','object','identifier')),
  target_id        uuid,
  identifier_kind  text NOT NULL DEFAULT '',
  hash             bytea,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, hold_id) REFERENCES datactl.privacy_holds ON DELETE CASCADE
);
CREATE INDEX privacy_hold_scopes_hold ON datactl.privacy_hold_scopes (tenant_id, hold_id);
CALL datactl.protect('datactl.privacy_hold_scopes');

CREATE TABLE datactl.privacy_packages (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  request_id     uuid NOT NULL,
  state          text NOT NULL CHECK (state IN ('ready','downloaded','expired')),
  content        bytea,            -- sealed with a key from the link and the code
  content_digest text NOT NULL,
  size_bytes     integer NOT NULL,
  link_hash      bytea NOT NULL,
  code_hash      bytea NOT NULL,
  attempts       integer NOT NULL DEFAULT 0,
  expires_at     timestamptz NOT NULL,
  created_by     uuid NOT NULL,
  created_at     timestamptz NOT NULL,
  downloaded_at  timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, request_id) REFERENCES datactl.privacy_requests ON DELETE CASCADE
);
CREATE UNIQUE INDEX privacy_packages_link ON datactl.privacy_packages (link_hash);
CREATE INDEX privacy_packages_request ON datactl.privacy_packages (tenant_id, request_id);
CALL datactl.protect('datactl.privacy_packages');

-- The two public pages know a key or a link and no organisation.
CREATE FUNCTION datactl.find_privacy_form(p_key text) RETURNS uuid
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT s.tenant_id FROM datactl.privacy_settings s JOIN datactl.tenants t ON t.id = s.tenant_id
        WHERE s.intake_key = p_key AND p_key <> '' AND s.intake_enabled AND t.status = 'active' $$;
CREATE POLICY lookup_privacy_settings ON datactl.privacy_settings FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, intake_key, intake_enabled) ON datactl.privacy_settings TO datactl_lookup;
CALL datactl.lookup_function('datactl.find_privacy_form(text)');

CREATE FUNCTION datactl.find_privacy_package(p_hash bytea) RETURNS TABLE (tenant_id uuid, package_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT p.tenant_id, p.id FROM datactl.privacy_packages p JOIN datactl.tenants t ON t.id = p.tenant_id
        WHERE p.link_hash = p_hash AND p.state = 'ready' AND p.expires_at > now() AND t.status = 'active' $$;
CREATE POLICY lookup_privacy_packages ON datactl.privacy_packages FOR SELECT TO datactl_lookup USING (true);
GRANT SELECT (tenant_id, id, link_hash, state, expires_at) ON datactl.privacy_packages TO datactl_lookup;
CALL datactl.lookup_function('datactl.find_privacy_package(bytea)');
