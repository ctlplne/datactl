-- Notification channels, contact points and deliveries. A delivery row is the
-- truth about one message: what was handed to a transport, what the receiver
-- confirmed and what a person opened. Secrets are sealed or referenced and
-- never leave the database as plain text.

CREATE TABLE datactl.notify_channels (
  tenant_id            uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id                   uuid NOT NULL,
  kind                 text NOT NULL CHECK (kind IN ('smtp','webhook','slack','teams','pagerduty')),
  name                 text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  scope                text NOT NULL CHECK (scope IN ('personal','shared')),
  enabled              boolean NOT NULL DEFAULT true,
  settings             jsonb NOT NULL DEFAULT '{}',   -- no secrets
  target               text NOT NULL DEFAULT '',      -- host:port shown to operators
  version              integer NOT NULL DEFAULT 1,
  previous_until       timestamptz,                   -- the old signing secret is still sent until then
  consecutive_failures integer NOT NULL DEFAULT 0,
  last_success_at      timestamptz,
  last_failure_at      timestamptz,
  last_error_code      text NOT NULL DEFAULT '',
  last_error           text NOT NULL DEFAULT '',
  created_by           uuid,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  deleted_at           timestamptz,
  PRIMARY KEY (tenant_id, id),
  CHECK (scope = 'shared' OR kind IN ('smtp','webhook'))
);
CREATE UNIQUE INDEX notify_channels_name ON datactl.notify_channels (tenant_id, lower(name)) WHERE deleted_at IS NULL;
CALL datactl.protect('datactl.notify_channels');

CREATE TABLE datactl.notify_channel_secrets (
  tenant_id   uuid NOT NULL,
  channel_id  uuid NOT NULL,
  key         text NOT NULL,
  sealed      bytea,
  reference   text,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, channel_id, key),
  FOREIGN KEY (tenant_id, channel_id) REFERENCES datactl.notify_channels ON DELETE CASCADE,
  CHECK ((sealed IS NULL) <> (reference IS NULL))
);
CALL datactl.protect('datactl.notify_channel_secrets');

CREATE TABLE datactl.notify_contacts (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  user_id          uuid NOT NULL,
  channel_id       uuid NOT NULL,
  address          text NOT NULL CHECK (length(address) BETWEEN 3 AND 320),
  verified_at      timestamptz,
  code_hash        bytea,          -- keyed hash of the code; the code itself is never stored in the clear
  code_sealed      bytea,          -- only until the message that carries it has been sent
  code_expires_at  timestamptz,
  code_attempts    integer NOT NULL DEFAULT 0,
  last_code_at     timestamptz,
  codes_in_hour    integer NOT NULL DEFAULT 0,
  hour_started_at  timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES datactl.users ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, channel_id) REFERENCES datactl.notify_channels ON DELETE CASCADE
);
CREATE UNIQUE INDEX notify_contacts_address ON datactl.notify_contacts (tenant_id, user_id, channel_id, lower(address));
CALL datactl.protect('datactl.notify_contacts');

CREATE TABLE datactl.notify_deliveries (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,                 -- also the message ID that receivers see
  channel_id       uuid,                          -- null: the in-app inbox
  recipient_id     uuid,
  purpose          text NOT NULL DEFAULT 'message' CHECK (purpose IN ('message','verification')),
  contact_id       uuid,                          -- for a verification code
  key              text NOT NULL CHECK (length(key) BETWEEN 1 AND 200),
  event            text NOT NULL DEFAULT 'notify' CHECK (event IN ('notify','acknowledge','resolve')),
  subject          text NOT NULL,
  body             text NOT NULL,
  link             text NOT NULL DEFAULT '',
  ref_type         text NOT NULL DEFAULT '',
  ref_id           text NOT NULL DEFAULT '',
  severity         text NOT NULL DEFAULT 'info' CHECK (severity IN ('critical','high','medium','low','info')),
  state            text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','accepted','delivered','read','failed','expired')),
  attempts         integer NOT NULL DEFAULT 0,
  max_attempts     integer NOT NULL DEFAULT 6,
  next_attempt_at  timestamptz,
  expires_at       timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_attempt_at  timestamptz,
  accepted_at      timestamptz,
  delivered_at     timestamptz,
  read_at          timestamptz,
  failed_at        timestamptz,
  expired_at       timestamptz,
  confirmed_by     text NOT NULL DEFAULT '' CHECK (confirmed_by IN ('','response','callback','inbox')),
  error_code       text NOT NULL DEFAULT '',
  error_text       text NOT NULL DEFAULT '',
  pending          text[],                        -- addresses that a mail server has not taken yet
  taken_by         integer NOT NULL DEFAULT 0,    -- recipients that took the message
  refused_by       integer NOT NULL DEFAULT 0,    -- recipients that refused it for good
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, channel_id) REFERENCES datactl.notify_channels
);
CREATE UNIQUE INDEX notify_deliveries_key ON datactl.notify_deliveries
  (tenant_id, COALESCE(channel_id, '00000000-0000-0000-0000-000000000000'::uuid), COALESCE(recipient_id, '00000000-0000-0000-0000-000000000000'::uuid), key);
CREATE INDEX notify_deliveries_inbox ON datactl.notify_deliveries (tenant_id, recipient_id, id DESC) WHERE channel_id IS NULL;
CREATE INDEX notify_deliveries_ref ON datactl.notify_deliveries (tenant_id, ref_type, ref_id, id);
CREATE INDEX notify_deliveries_channel ON datactl.notify_deliveries (tenant_id, channel_id, id DESC);
CREATE INDEX notify_deliveries_due ON datactl.notify_deliveries (tenant_id, next_attempt_at) WHERE state = 'queued';
CALL datactl.protect('datactl.notify_deliveries');
