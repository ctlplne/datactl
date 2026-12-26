-- A site can be read by workers that run there. What a worker is asked to do and
-- what it sends back passes through two tables for some seconds, because the
-- server that waits and the server that the worker talks to may be different
-- ones. They hold what the inventory is about to hold, never content and never a
-- credential. They are not written to the log of the database: after a crash the
-- steps that were under way count as lost, and their jobs begin them again.

-- workers are the running processes, each with the identity of a service.
CREATE TABLE datactl.workers (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL,
  service_id  uuid NOT NULL,
  site_id     uuid NOT NULL,
  host        text NOT NULL DEFAULT '' CHECK (length(host) <= 200),
  version     text NOT NULL DEFAULT '' CHECK (length(version) <= 100),
  kinds       text[] NOT NULL DEFAULT '{}', -- of sources that it can read
  changes     boolean NOT NULL DEFAULT false, -- its operator lets it make reviewed changes
  opaque      boolean NOT NULL DEFAULT false, -- its operator keeps names at the site
  names_key   text NOT NULL DEFAULT '' CHECK (length(names_key) <= 64), -- with which key
  slots       integer NOT NULL DEFAULT 1 CHECK (slots BETWEEN 1 AND 256),
  busy        integer NOT NULL DEFAULT 0 CHECK (busy >= 0),
  started_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
  seen_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  stopped_at  timestamptz, -- it said goodbye
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, service_id) REFERENCES datactl.service_identities (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, site_id) REFERENCES datactl.sites (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX workers_site ON datactl.workers (tenant_id, site_id, seen_at);
CALL datactl.protect('datactl.workers');

CREATE UNLOGGED TABLE datactl.worker_calls (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL,
  site_id     uuid NOT NULL,
  source_id   uuid NOT NULL,
  kind        text NOT NULL,    -- of the source
  method      text NOT NULL,
  changes     boolean NOT NULL, -- needs a worker that makes changes
  args        jsonb NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
  take_by     timestamptz NOT NULL, -- nobody begins it later
  worker_id   uuid,                 -- who has it; once given away it is never given again
  service_id  uuid,
  seen_at     timestamptz,          -- last sign of that worker
  read_seq    bigint NOT NULL DEFAULT 0, -- frames that arrived where they are waited for
  reader_at   timestamptz NOT NULL DEFAULT clock_timestamp(), -- last sign of who waits
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX worker_calls_waiting ON datactl.worker_calls (tenant_id, site_id, created_at) WHERE worker_id IS NULL;
CALL datactl.protect('datactl.worker_calls');

CREATE UNLOGGED TABLE datactl.worker_frames (
  tenant_id   uuid NOT NULL,
  call_id     uuid NOT NULL,
  seq         bigint NOT NULL CHECK (seq > 0),
  body        bytea NOT NULL,
  PRIMARY KEY (tenant_id, call_id, seq),
  FOREIGN KEY (tenant_id, call_id) REFERENCES datactl.worker_calls (tenant_id, id) ON DELETE CASCADE
);
CALL datactl.protect('datactl.worker_frames');
