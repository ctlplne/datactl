-- More ways in which data leaves: applications through the decision API, web
-- traffic through ICAP and mail through SMTP. The gateway holds the mail
-- itself, encrypted; this table keeps only what an operator needs to decide.

ALTER TABLE datactl.gateway_routes DROP CONSTRAINT gateway_routes_kind_check;
ALTER TABLE datactl.gateway_routes ADD CONSTRAINT gateway_routes_kind_check CHECK (kind IN ('model','mcp','file','app','icap','mail'));

CREATE TABLE datactl.mail_holds (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id            uuid NOT NULL,
  gateway_id    uuid NOT NULL,
  copy_id       uuid NOT NULL,                             -- the running copy of the gateway that has the message
  round         integer NOT NULL DEFAULT 1,                -- a later round asks a reviewer again
  route         text NOT NULL,
  message_id    text NOT NULL CHECK (message_id <> ''),   -- identity the gateway gave the message; stable to the next hop
  sender        text NOT NULL,
  recipients    jsonb NOT NULL DEFAULT '[]',               -- address, outcome and reason code of each held recipient
  classes       text[] NOT NULL DEFAULT '{}',
  max_tier      text NOT NULL DEFAULT '',
  code          text NOT NULL DEFAULT '',
  rule_id       text NOT NULL DEFAULT '',
  decision_id   text NOT NULL DEFAULT '',
  bytes         bigint NOT NULL DEFAULT 0,
  needs_other   boolean NOT NULL DEFAULT false,            -- the policy asks for somebody other than the sender
  state         text NOT NULL DEFAULT 'held' CHECK (state IN ('held','released','refused','expired')),
  held_at       timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  decided_by    uuid,
  decided_at    timestamptz,
  note          text NOT NULL DEFAULT '',
  applied_at    timestamptz,                               -- the gateway confirmed that it acted on the decision
  outcome       text NOT NULL DEFAULT '',                  -- what the gateway reported after acting: delivered, refused, expired, failed
  -- One decision about a message settles every copy of the gateway that holds
  -- it. The other holds remember which one carries the decision out; their
  -- copies drop the message and say nothing.
  settled_by    uuid,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, gateway_id, copy_id, message_id)
);
CREATE INDEX mail_holds_state ON datactl.mail_holds (tenant_id, state, held_at DESC);
CREATE INDEX mail_holds_message ON datactl.mail_holds (tenant_id, message_id);
CALL datactl.protect('datactl.mail_holds');
