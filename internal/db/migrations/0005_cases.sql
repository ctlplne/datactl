-- Cases: something is wrong, a named person has to deal with it in time, and
-- only a fresh look at the facts closes it.

CREATE TABLE datactl.cases (
  tenant_id       uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id              uuid NOT NULL,
  number          bigint NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('exposure','access_change','ownership','coverage','change','blocked','incident','other')),
  severity        text NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  title           text NOT NULL CHECK (length(title) BETWEEN 3 AND 300),
  summary         text NOT NULL DEFAULT '',
  state           text NOT NULL DEFAULT 'open' CHECK (state IN ('open','taken','fixed','verified','accepted','closed')),
  -- What found it. A rule reports the same problem under the same key.
  rule            text NOT NULL DEFAULT '',
  signal_key      text NOT NULL DEFAULT '',
  facts           jsonb NOT NULL DEFAULT '{}',
  source_id       uuid,
  target_type     text NOT NULL DEFAULT '',
  target_id       uuid,
  goal            jsonb,                   -- an access that has to end: {"principal_id","object_id","action"}
  -- Whether the problem is still there, according to the last look.
  present         boolean NOT NULL DEFAULT true,
  first_seen_at   timestamptz NOT NULL,
  last_seen_at    timestamptz NOT NULL,
  checked_at      timestamptz,
  -- Who deals with it.
  assignee        uuid,
  asked_role      text NOT NULL DEFAULT '',
  plan            jsonb NOT NULL,          -- the escalation plan as it was when the case opened
  step            integer NOT NULL DEFAULT -1,
  next_at         timestamptz,             -- the next escalation or reminder
  answer_by       timestamptz,
  fix_by          timestamptz,
  taken_by        uuid,
  taken_at        timestamptz,
  fixed_by        uuid,
  fixed_at        timestamptz,
  -- A timed exception needs a second person.
  exception_until  timestamptz,
  exception_reason text NOT NULL DEFAULT '',
  exception_asked  uuid,
  exception_by     uuid,
  opened_by       uuid,
  opened_at       timestamptz NOT NULL,
  reopened        integer NOT NULL DEFAULT 0,
  closed_by       uuid,
  closed_at       timestamptz,
  close_note      text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, number),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE,
  CHECK (exception_by IS NULL OR exception_by <> exception_asked)
);
CREATE UNIQUE INDEX cases_signal ON datactl.cases (tenant_id, signal_key) WHERE signal_key <> '';
CREATE INDEX cases_open ON datactl.cases (tenant_id, id) WHERE closed_at IS NULL;
CREATE INDEX cases_due ON datactl.cases (tenant_id, next_at) WHERE next_at IS NOT NULL;
CREATE INDEX cases_assignee ON datactl.cases (tenant_id, assignee) WHERE closed_at IS NULL;
CREATE INDEX cases_source ON datactl.cases (tenant_id, source_id) WHERE closed_at IS NULL;
CALL datactl.protect('datactl.cases');

-- Everybody who was asked to deal with a case. Only they can take it without
-- the general right to work on cases.
CREATE TABLE datactl.case_asked (
  tenant_id  uuid NOT NULL,
  case_id    uuid NOT NULL,
  user_id    uuid NOT NULL,
  role       text NOT NULL,
  step       integer NOT NULL,
  round      integer NOT NULL DEFAULT 0,   -- how often the case had been reopened
  at         timestamptz NOT NULL,
  channels   text[] NOT NULL DEFAULT '{}', -- where the person was told, besides the inbox
  failed     text[] NOT NULL DEFAULT '{}', -- where that turned out to be impossible
  PRIMARY KEY (tenant_id, case_id, user_id, round),
  FOREIGN KEY (tenant_id, case_id) REFERENCES datactl.cases ON DELETE CASCADE
);
CREATE INDEX case_asked_user ON datactl.case_asked (tenant_id, user_id);
CALL datactl.protect('datactl.case_asked');

CREATE TABLE datactl.case_events (
  tenant_id  uuid NOT NULL,
  id         uuid NOT NULL,
  case_id    uuid NOT NULL,
  at         timestamptz NOT NULL,
  user_id    uuid,
  event      text NOT NULL,
  note       text NOT NULL DEFAULT '',
  detail     jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES datactl.cases ON DELETE CASCADE
);
CREATE INDEX case_events_case ON datactl.case_events (tenant_id, case_id, at, id);
CALL datactl.protect('datactl.case_events', 'tenant_id', 'SELECT, INSERT');

CREATE TABLE datactl.case_links (
  tenant_id  uuid NOT NULL,
  case_id    uuid NOT NULL,
  type       text NOT NULL CHECK (type IN ('change','object','principal','case','decision','external')),
  ref        text NOT NULL CHECK (length(ref) BETWEEN 1 AND 500),
  note       text NOT NULL DEFAULT '',
  added_by   uuid,
  added_at   timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, case_id, type, ref),
  FOREIGN KEY (tenant_id, case_id) REFERENCES datactl.cases ON DELETE CASCADE
);
CREATE INDEX case_links_ref ON datactl.case_links (tenant_id, type, ref);
CALL datactl.protect('datactl.case_links');

-- Accesses that somebody responsible wants, with a reason and an end. They
-- give nobody a right. Rules for excess access leave them alone.
CREATE TABLE datactl.access_approvals (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  source_id      uuid NOT NULL,
  principal_id   uuid NOT NULL,
  object_id      uuid NOT NULL,
  action         text NOT NULL CHECK (action IN ('read','write','delete','admin','share','list')),
  reason         text NOT NULL,
  until          timestamptz NOT NULL,
  state          text NOT NULL DEFAULT 'asked' CHECK (state IN ('asked','approved','refused','ended','expired')),
  asked_by       uuid NOT NULL,
  asked_at       timestamptz NOT NULL,
  decided_by     uuid,
  decided_at     timestamptz,
  decision_note  text NOT NULL DEFAULT '',
  ended_by       uuid,
  ended_at       timestamptz,
  end_note       text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, principal_id) REFERENCES datactl.principals ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, object_id) REFERENCES datactl.objects ON DELETE CASCADE,
  CHECK (decided_by IS NULL OR decided_by <> asked_by)
);
CREATE UNIQUE INDEX access_approvals_current ON datactl.access_approvals (tenant_id, principal_id, object_id, action) WHERE state IN ('asked','approved');
CREATE INDEX access_approvals_source ON datactl.access_approvals (tenant_id, source_id) WHERE state = 'approved';
CALL datactl.protect('datactl.access_approvals');

-- Escalation plans by severity. The newest one in effect counts for new cases.
-- An open case keeps the plan it started with.
CREATE TABLE datactl.case_plans (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  severity      text NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  version       integer NOT NULL,
  plan          jsonb NOT NULL,
  effective_at  timestamptz NOT NULL,
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, severity, version)
);
CALL datactl.protect('datactl.case_plans', 'tenant_id', 'SELECT, INSERT');

-- Shared channels, such as a team room or a paging service, that hear about
-- cases from a severity on.
CREATE TABLE datactl.case_rooms (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  channel_id    uuid NOT NULL,
  min_severity  text NOT NULL CHECK (min_severity IN ('critical','high','medium','low')),
  updated_by    uuid NOT NULL,
  updated_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, channel_id)
);
CALL datactl.protect('datactl.case_rooms');

CREATE TABLE datactl.case_rules (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  rule        text NOT NULL,
  enabled     boolean NOT NULL,
  severity    text NOT NULL DEFAULT '',   -- empty keeps the one the rule chooses
  updated_by  uuid NOT NULL,
  updated_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, rule)
);
CALL datactl.protect('datactl.case_rules');
