-- Evidence bundles. A bundle is built in the background, stored here in chunks
-- and deleted when its retention ends. The exports table is the record that a
-- bundle was asked for, by whom, with what visibility and what became of it;
-- it stays after the content is gone.

CREATE TABLE datactl.evidence_exports (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  requested_by  uuid NOT NULL,             -- an opaque reference; no foreign key so that a person can be erased
  requested_at  timestamptz NOT NULL DEFAULT now(),
  scope         jsonb NOT NULL,            -- {"kind":"range","from":…,"to":…} or {"kind":"changes","changes":[…]}
  include_names boolean NOT NULL DEFAULT false,
  visibility    jsonb NOT NULL,            -- what the requester could see when asking: tenant-wide or by source and site
  state         text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','building','ready','failed','expired')),
  problem       text NOT NULL DEFAULT '',  -- why a build failed, without any data value
  built_at      timestamptz,
  expires_at    timestamptz NOT NULL,
  size_bytes    bigint NOT NULL DEFAULT 0,
  chunk_count   integer NOT NULL DEFAULT 0,
  digest        text NOT NULL DEFAULT '',  -- sha256 of the whole ZIP
  summary       jsonb,                     -- files, record counts and declared gaps
  downloads     integer NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX evidence_exports_recent ON datactl.evidence_exports (tenant_id, id DESC);
CREATE INDEX evidence_exports_expiry ON datactl.evidence_exports (tenant_id, expires_at) WHERE state = 'ready';
CALL datactl.protect('datactl.evidence_exports', 'tenant_id', 'SELECT, INSERT, UPDATE');

CREATE TABLE datactl.evidence_chunks (
  tenant_id  uuid NOT NULL,
  export_id  uuid NOT NULL,
  seq        integer NOT NULL,
  data       bytea NOT NULL,
  PRIMARY KEY (tenant_id, export_id, seq),
  FOREIGN KEY (tenant_id, export_id) REFERENCES datactl.evidence_exports (tenant_id, id) ON DELETE CASCADE
);
CALL datactl.protect('datactl.evidence_chunks', 'tenant_id', 'SELECT, INSERT, DELETE');
