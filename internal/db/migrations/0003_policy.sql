-- Policies, signed bundles, destinations, gateway routes, agents, task grants
-- and decision records.

CREATE TABLE datactl.destinations (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  kind          text NOT NULL CHECK (kind IN ('model','tool','partner','person','storage','device','application')),
  trust         text NOT NULL DEFAULT 'unapproved' CHECK (trust IN ('approved','approved_external','unapproved')),
  locality      text NOT NULL DEFAULT 'external' CHECK (locality IN ('local','external')),
  provider      text NOT NULL DEFAULT '',
  account       text NOT NULL DEFAULT '',
  account_type  text NOT NULL DEFAULT 'unknown' CHECK (account_type IN ('business','personal','unknown')),
  region        text NOT NULL DEFAULT '',
  hosts         jsonb NOT NULL DEFAULT '[]',   -- [{"host":"…","port":443}]
  notes         text NOT NULL DEFAULT '',
  version       integer NOT NULL DEFAULT 1,
  created_by    uuid,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  retired_at    timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
CALL datactl.protect('datactl.destinations');

CREATE TABLE datactl.gateway_routes (
  tenant_id      uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id             uuid NOT NULL,
  name           text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  kind           text NOT NULL CHECK (kind IN ('model','mcp','file')),
  protocol       text NOT NULL,
  upstream       text NOT NULL,
  destination_id uuid NOT NULL,
  credential     text NOT NULL DEFAULT '',   -- env:NAME or file:/path on the gateway host
  settings       jsonb NOT NULL DEFAULT '{}',
  enabled        boolean NOT NULL DEFAULT true,
  version        integer NOT NULL DEFAULT 1,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name),
  FOREIGN KEY (tenant_id, destination_id) REFERENCES datactl.destinations
);
CALL datactl.protect('datactl.gateway_routes');

CREATE TABLE datactl.agents (
  tenant_id     uuid NOT NULL,
  service_id    uuid NOT NULL,
  purpose       text NOT NULL DEFAULT '',
  description   text NOT NULL DEFAULT '',
  routes        text[] NOT NULL DEFAULT '{}',
  discovered    boolean NOT NULL DEFAULT false,
  reviewed_at   timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, service_id),
  FOREIGN KEY (tenant_id, service_id) REFERENCES datactl.service_identities ON DELETE CASCADE
);
CALL datactl.protect('datactl.agents');

CREATE TABLE datactl.task_grants (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  agent_id       uuid NOT NULL,
  on_behalf_of   uuid NOT NULL,
  purpose        text NOT NULL,
  resource_type  text NOT NULL,
  resource_id    text NOT NULL,
  case_ref       text NOT NULL DEFAULT '',
  actions        text[] NOT NULL,
  destinations   uuid[] NOT NULL,
  issued_by      uuid NOT NULL,
  issued_at      timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  revoked_at     timestamptz,
  revoked_by     uuid,
  revoke_reason  text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES datactl.service_identities ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, on_behalf_of) REFERENCES datactl.users
);
CREATE INDEX task_grants_agent ON datactl.task_grants (tenant_id, agent_id, expires_at DESC);
CALL datactl.protect('datactl.task_grants');

CREATE TABLE datactl.policy_sets (
  tenant_id    uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id           uuid NOT NULL,
  slug         text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  name         text NOT NULL,
  description  text NOT NULL DEFAULT '',
  owner_id     uuid,
  created_by   uuid,
  created_at   timestamptz NOT NULL DEFAULT now(),
  retired_at   timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, slug)
);
CALL datactl.protect('datactl.policy_sets');

CREATE TABLE datactl.policy_revisions (
  tenant_id    uuid NOT NULL,
  set_id       uuid NOT NULL,
  revision     bigint NOT NULL,
  source       text NOT NULL,
  canonical    text NOT NULL,
  digest       text NOT NULL,
  status       text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','proposed','approved','rejected')),
  lint         jsonb NOT NULL DEFAULT '[]',
  simulation   jsonb,
  note         text NOT NULL DEFAULT '',
  created_by   uuid NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  proposed_at  timestamptz,
  decided_by   uuid,
  decided_at   timestamptz,
  decision_note text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, set_id, revision),
  FOREIGN KEY (tenant_id, set_id) REFERENCES datactl.policy_sets ON DELETE CASCADE,
  CHECK (decided_by IS NULL OR decided_by <> created_by)   -- an author never approves their own revision
);
CALL datactl.protect('datactl.policy_revisions');

CREATE TABLE datactl.gateway_groups (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  name        text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  mode        text NOT NULL DEFAULT 'enforce' CHECK (mode IN ('enforce','coach','observe')),
  on_stale    text NOT NULL DEFAULT 'deny' CHECK (on_stale IN ('deny','continue')),
  stale_after interval NOT NULL DEFAULT '24 hours',
  set_id      uuid,
  revision    bigint,
  sequence    bigint NOT NULL DEFAULT 0,
  updated_by  uuid,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name),
  FOREIGN KEY (tenant_id, set_id, revision) REFERENCES datactl.policy_revisions
);
CALL datactl.protect('datactl.gateway_groups');

CREATE TABLE datactl.gateway_group_members (
  tenant_id   uuid NOT NULL,
  gateway_id  uuid NOT NULL,
  group_name  text NOT NULL,
  PRIMARY KEY (tenant_id, gateway_id),
  FOREIGN KEY (tenant_id, gateway_id) REFERENCES datactl.service_identities ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, group_name) REFERENCES datactl.gateway_groups
);
CALL datactl.protect('datactl.gateway_group_members');

CREATE TABLE datactl.policy_rollouts (
  tenant_id     uuid NOT NULL,
  id            uuid NOT NULL,
  group_name    text NOT NULL,
  set_id        uuid NOT NULL,
  revision      bigint NOT NULL,
  mode          text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('deploy','rollback','mode','emergency')),
  reason        text NOT NULL,
  started_by    uuid NOT NULL,
  started_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, group_name) REFERENCES datactl.gateway_groups
);
CALL datactl.protect('datactl.policy_rollouts');

CREATE TABLE datactl.gateway_bundles (
  tenant_id   uuid NOT NULL,
  group_name  text NOT NULL,
  sequence    bigint NOT NULL,
  digest      text NOT NULL,
  payload     text NOT NULL,
  key_id      text NOT NULL,
  signature   bytea NOT NULL,
  cause       text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, group_name, sequence),
  FOREIGN KEY (tenant_id, group_name) REFERENCES datactl.gateway_groups
);
CALL datactl.protect('datactl.gateway_bundles', 'tenant_id', 'SELECT, INSERT, DELETE');

-- One row per running copy of a gateway. Copies share an identity, a group and
-- a policy. Each has a record store of its own and numbers its records itself.
CREATE TABLE datactl.gateway_copies (
  tenant_id       uuid NOT NULL,
  gateway_id      uuid NOT NULL,
  id              uuid NOT NULL,                 -- made once for every state directory
  group_name      text NOT NULL DEFAULT '',
  sequence        bigint NOT NULL DEFAULT 0,
  applied_at      timestamptz,
  version         text NOT NULL DEFAULT '',
  address         text NOT NULL DEFAULT '',
  report          jsonb NOT NULL DEFAULT '{}',
  last_record     bigint NOT NULL DEFAULT 0,
  record_gap      boolean NOT NULL DEFAULT false,
  waiting         bigint NOT NULL DEFAULT 0,     -- records that it still held at its last report
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  heartbeat_at    timestamptz NOT NULL DEFAULT now(),
  stopped_at      timestamptz,                   -- it ended in order and had sent everything
  lost_at         timestamptz,                   -- it has been silent for so long that somebody was told
  PRIMARY KEY (tenant_id, gateway_id, id),
  FOREIGN KEY (tenant_id, gateway_id) REFERENCES datactl.service_identities ON DELETE CASCADE
);
CALL datactl.protect('datactl.gateway_copies');

-- Decision records are high volume. They are partitioned by time; a partition
-- is created ahead of use by the maintenance job and dropped when retention ends.
CREATE TABLE datactl.decisions (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  at             timestamptz NOT NULL,
  gateway_id     uuid,
  copy_id        uuid,           -- the copy of the gateway that numbered the record
  record_seq     bigint,
  channel        text NOT NULL,
  action         text NOT NULL,
  outcome        text NOT NULL,
  mode           text NOT NULL,
  subject_id     text NOT NULL,
  on_behalf_of   text NOT NULL DEFAULT '',
  grant_id       text NOT NULL DEFAULT '',
  purpose        text NOT NULL DEFAULT '',
  destination_id text NOT NULL DEFAULT '',
  rule_id        text NOT NULL DEFAULT '',
  code           text NOT NULL DEFAULT '',
  classes        text[] NOT NULL DEFAULT '{}',
  max_tier       text NOT NULL DEFAULT '',
  policy_set     text NOT NULL DEFAULT '',
  policy_revision bigint NOT NULL DEFAULT 0,
  bundle_sequence bigint NOT NULL DEFAULT 0,
  observed       text[] NOT NULL DEFAULT '{}',
  record         jsonb NOT NULL,
  received_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, at, id)
) PARTITION BY RANGE (at);
CREATE TABLE datactl.decisions_default PARTITION OF datactl.decisions DEFAULT;
CREATE INDEX decisions_recent ON datactl.decisions (tenant_id, at DESC, id DESC);
CREATE INDEX decisions_outcome ON datactl.decisions (tenant_id, outcome, at DESC);
CREATE INDEX decisions_subject ON datactl.decisions (tenant_id, subject_id, at DESC);
CREATE UNIQUE INDEX decisions_once ON datactl.decisions_default (tenant_id, gateway_id, copy_id, record_seq) WHERE gateway_id IS NOT NULL;
CALL datactl.protect('datactl.decisions', 'tenant_id', 'SELECT, INSERT, DELETE');
CALL datactl.protect('datactl.decisions_default', 'tenant_id', 'SELECT, INSERT, DELETE');
