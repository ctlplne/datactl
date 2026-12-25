-- Access review campaigns. A campaign asks named people, about one access at a
-- time, whether it should stay. Removals go through the change contract.

CREATE TABLE datactl.review_campaigns (
  tenant_id       uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id              uuid NOT NULL,
  name            text NOT NULL CHECK (length(name) BETWEEN 3 AND 200),
  scope           jsonb NOT NULL,           -- as asked; it does not change afterwards
  fallback_id     uuid NOT NULL,            -- who is asked when no owner can be
  deadline        timestamptz NOT NULL,
  reminder_hours  integer NOT NULL CHECK (reminder_hours BETWEEN 1 AND 720),
  state           text NOT NULL DEFAULT 'building' CHECK (state IN ('building','open','closed','cancelled','failed')),
  problem         text NOT NULL DEFAULT '',  -- why it failed
  built_source    integer NOT NULL DEFAULT 0, -- where an interrupted build goes on
  built_object    uuid,
  items           integer NOT NULL DEFAULT 0,
  limits          jsonb NOT NULL DEFAULT '[]',  -- what the campaign could not look at
  reminded_at     timestamptz,
  refreshed_at    timestamptz,              -- when the accesses of open items were last looked at again
  appeared        integer,                  -- accesses in scope that appeared after the start, counted at the end
  created_by      uuid NOT NULL,
  created_at      timestamptz NOT NULL,
  opened_at       timestamptz,
  closed_by       uuid,
  closed_at       timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CALL datactl.protect('datactl.review_campaigns');

CREATE TABLE datactl.review_items (
  tenant_id     uuid NOT NULL,
  id            uuid NOT NULL,
  campaign_id   uuid NOT NULL,
  source_id     uuid NOT NULL,
  object_id     uuid NOT NULL,
  principal_id  uuid NOT NULL,
  -- What the reviewer was shown.
  tier          text NOT NULL DEFAULT '',
  access_state  text NOT NULL,
  way           text NOT NULL,             -- through what, in words
  since         timestamptz NOT NULL,
  approved_by   text NOT NULL DEFAULT '',
  approved_until timestamptz,
  last_used     timestamptz,
  usage_known   boolean NOT NULL DEFAULT false,
  unconfirmed_since timestamptz,           -- the permissions behind it could not be read since then
  takes_away    jsonb NOT NULL DEFAULT '{}', -- what a removal ends
  -- Who decides.
  reviewer_id   uuid,                       -- null: nobody who may
  asked_as      text NOT NULL DEFAULT '' CHECK (asked_as IN ('','owner','deputy','fallback')),
  state         text NOT NULL DEFAULT 'open' CHECK (state IN ('open','keep','remove','gone')),
  decided_by    uuid,
  decided_at    timestamptz,
  reason        text NOT NULL DEFAULT '',
  keep_until    timestamptz,
  approval_id   uuid,                       -- the approval that a decision to keep made
  -- What became of a removal.
  change_id     uuid,
  blocked       text NOT NULL DEFAULT '',   -- why it is not part of a change
  result        text NOT NULL DEFAULT '' CHECK (result IN ('','removed','still_there','not_verified')),
  verified_at   timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, campaign_id, object_id, principal_id),
  FOREIGN KEY (tenant_id, campaign_id) REFERENCES datactl.review_campaigns ON DELETE CASCADE
);
CREATE INDEX review_items_reviewer ON datactl.review_items (tenant_id, reviewer_id, state, id);
CREATE INDEX review_items_campaign ON datactl.review_items (tenant_id, campaign_id, id);
CALL datactl.protect('datactl.review_items');

CREATE TABLE datactl.review_events (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL,
  campaign_id  uuid NOT NULL,
  item_id      uuid,
  at           timestamptz NOT NULL,
  user_id      uuid,
  event        text NOT NULL,
  note         text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, campaign_id) REFERENCES datactl.review_campaigns ON DELETE CASCADE
);
CREATE INDEX review_events_campaign ON datactl.review_events (tenant_id, campaign_id, id);
CALL datactl.protect('datactl.review_events', 'tenant_id', 'SELECT, INSERT');
