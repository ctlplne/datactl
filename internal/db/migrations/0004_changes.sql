-- Reviewed changes at a provider. A change is a plan that one person proposes
-- and another approves. Its items are carried out one by one and the result is
-- observed with the identity that scans, not with the one that changed.

CREATE TABLE datactl.changes (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  source_id      uuid NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('remove_access','restore_access')),
  title          text NOT NULL,
  reason         text NOT NULL,
  state          text NOT NULL DEFAULT 'planning' CHECK (state IN
    ('planning','proposed','approved','refused','cancelled','expired','executing','paused','applied','partial','failed','verified','unverified','reversed')),
  plan           jsonb NOT NULL,
  plan_digest    text NOT NULL DEFAULT '',  -- what the approver saw; empty until the live state was read
  reverses       uuid,                      -- the change that this one takes back
  proposed_by    uuid NOT NULL,
  proposed_at    timestamptz NOT NULL DEFAULT now(),
  decided_by     uuid,
  decided_at     timestamptz,
  decision_note  text NOT NULL DEFAULT '',
  execute_by     timestamptz,               -- the approval ends then
  executed_by    uuid,
  executed_at    timestamptz,
  applied_at     timestamptz,
  verified_at    timestamptz,
  outcome        text NOT NULL DEFAULT '',
  observed       jsonb,
  closed_at      timestamptz,               -- nothing is left to do
  closed_by      uuid,                      -- a person accepted what is left
  close_note     text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE,
  CHECK (decided_by IS NULL OR decided_by <> proposed_by),
  CHECK (state IN ('planning','cancelled','failed') OR plan_digest <> '')
);
CREATE INDEX changes_open ON datactl.changes (tenant_id, id) WHERE closed_at IS NULL;
CREATE INDEX changes_source ON datactl.changes (tenant_id, source_id, id);
CREATE UNIQUE INDEX changes_reversal ON datactl.changes (tenant_id, reverses) WHERE reverses IS NOT NULL AND state NOT IN ('refused','cancelled','expired','failed');
CALL datactl.protect('datactl.changes');

CREATE TABLE datactl.change_items (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL,
  change_id    uuid NOT NULL,
  seq          integer NOT NULL,
  target_type  text NOT NULL CHECK (target_type IN ('membership','grant')),
  target_id    uuid NOT NULL,
  ref          text NOT NULL,           -- provider handle of exactly this permission
  before       jsonb NOT NULL DEFAULT '{}',  -- its live state when the plan was made
  state        text NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting','sent','done','already','conflict','refused','failed','uncertain','cancelled')),
  observed     text NOT NULL DEFAULT '' CHECK (observed IN ('','confirmed','contradicted')),
  attempts     integer NOT NULL DEFAULT 0,
  sent_at      timestamptz,
  finished_at  timestamptz,
  note         text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, change_id, seq),
  FOREIGN KEY (tenant_id, change_id) REFERENCES datactl.changes ON DELETE CASCADE
);
CREATE INDEX change_items_target ON datactl.change_items (tenant_id, target_type, target_id);
CREATE INDEX change_items_ref ON datactl.change_items (tenant_id, md5(ref));
CALL datactl.protect('datactl.change_items');

CREATE TABLE datactl.change_events (
  tenant_id  uuid NOT NULL,
  id         uuid NOT NULL,
  change_id  uuid NOT NULL,
  at         timestamptz NOT NULL DEFAULT clock_timestamp(),
  user_id    uuid,
  event      text NOT NULL,
  note       text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, change_id) REFERENCES datactl.changes ON DELETE CASCADE
);
CREATE INDEX change_events_change ON datactl.change_events (tenant_id, change_id, at);
CALL datactl.protect('datactl.change_events', 'tenant_id', 'SELECT, INSERT');
