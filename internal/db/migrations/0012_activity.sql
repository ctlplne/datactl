-- Observed activity: who read, changed or shared data at the source, how far
-- that is known, and what is unusual about it. See
-- docs/architecture/decisions/0014-activity-detection.md.

-- activity was created in 0002. These columns let a collector write each event
-- once and say where it came from.
ALTER TABLE datactl.activity
  ADD COLUMN feed_id     uuid,
  ADD COLUMN event_key   bytea,                   -- digest of the provider's identity of the event
  ADD COLUMN event_ref   text NOT NULL DEFAULT '', -- the provider's own reference
  ADD COLUMN volume_unit text NOT NULL DEFAULT '' CHECK (volume_unit IN ('','rows','bytes')),
  ADD COLUMN address     text NOT NULL DEFAULT '',
  ADD COLUMN transferred boolean NOT NULL DEFAULT false; -- data is known to have left the source

DROP INDEX datactl.activity_object;
DROP INDEX datactl.activity_principal;
CREATE INDEX activity_object ON datactl.activity (tenant_id, object_id, at DESC, id DESC);
CREATE INDEX activity_principal ON datactl.activity (tenant_id, principal_id, at DESC, id DESC);
CREATE INDEX activity_source ON datactl.activity (tenant_id, source_id, at DESC, id DESC);
CREATE INDEX activity_unresolved ON datactl.activity (tenant_id, source_id, principal_ref, at DESC) WHERE principal_id IS NULL;
-- The same event is stored once, however often it is read or sent.
CREATE UNIQUE INDEX activity_once ON datactl.activity (tenant_id, source_id, event_key, at) WHERE event_key IS NOT NULL;

-- The timeline asks which gateway decisions touched an object.
CREATE INDEX decisions_resources ON datactl.decisions USING gin ((record->'request'->'resources') jsonb_path_ops);

CREATE TABLE datactl.activity_feeds (
  tenant_id       uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id              uuid NOT NULL,
  source_id       uuid NOT NULL,
  kind            text NOT NULL,
  name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  settings        jsonb NOT NULL DEFAULT '{}',
  sealed          bytea,                 -- signing secret of a push feed
  service_id      uuid,                  -- the integration that may send to a push feed
  enabled         boolean NOT NULL DEFAULT true,
  state           text NOT NULL DEFAULT 'never' CHECK (state IN ('never','ok','quiet','blind')),
  state_code      text NOT NULL DEFAULT '',
  state_detail    text NOT NULL DEFAULT '',
  failures        integer NOT NULL DEFAULT 0,
  checked_at      timestamptz,           -- last attempt to read
  ok_at           timestamptz,           -- last attempt that could read
  known_from      timestamptz,           -- evidence begins here
  known_through   timestamptz,           -- and ends here
  events          bigint NOT NULL DEFAULT 0,
  late            bigint NOT NULL DEFAULT 0,
  skewed          bigint NOT NULL DEFAULT 0,
  unreadable      bigint NOT NULL DEFAULT 0,
  expired         bigint NOT NULL DEFAULT 0, -- older than the retention, not stored
  created_by      uuid,
  created_at      timestamptz NOT NULL,
  updated_at      timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, source_id, name),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CALL datactl.protect('datactl.activity_feeds');

-- Where a reader stopped, by the identity of a file rather than its name, so
-- that a rotated log is followed. Counter feeds keep their last totals here.
CREATE TABLE datactl.activity_positions (
  tenant_id  uuid NOT NULL,
  feed_id    uuid NOT NULL,
  id         uuid NOT NULL,
  name       text NOT NULL,
  head_len   integer NOT NULL DEFAULT 0,
  head       bytea,
  position   bigint NOT NULL DEFAULT 0,
  size       bigint NOT NULL DEFAULT 0,
  done       boolean NOT NULL DEFAULT false,
  last_at    timestamptz,             -- newest record read from it
  seen_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, feed_id, id),
  FOREIGN KEY (tenant_id, feed_id) REFERENCES datactl.activity_feeds ON DELETE CASCADE
);
CREATE INDEX activity_positions_name ON datactl.activity_positions (tenant_id, feed_id, name);
CALL datactl.protect('datactl.activity_positions');

-- Stretches of time for which there is no evidence, or weak evidence.
CREATE TABLE datactl.activity_gaps (
  tenant_id  uuid NOT NULL,
  id         uuid NOT NULL,
  feed_id    uuid NOT NULL,
  reason     text NOT NULL,
  lost       boolean NOT NULL,        -- events may be missing from the timeline
  from_at    timestamptz NOT NULL,
  to_at      timestamptz NOT NULL,
  detail     text NOT NULL DEFAULT '',
  count      bigint NOT NULL DEFAULT 0,
  found_at   timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, feed_id, reason, from_at),
  FOREIGN KEY (tenant_id, feed_id) REFERENCES datactl.activity_feeds ON DELETE CASCADE
);
CALL datactl.protect('datactl.activity_gaps');

-- Events that detection has not looked at yet.
CREATE TABLE datactl.activity_pending (
  tenant_id  uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  source_id  uuid NOT NULL,
  at         timestamptz NOT NULL,
  id         uuid NOT NULL,
  quiet      boolean NOT NULL DEFAULT false, -- builds baselines only, raises nothing
  PRIMARY KEY (tenant_id, source_id, at, id)
);
CALL datactl.protect('datactl.activity_pending');

-- Small aggregates per identity, source and day. They can be rebuilt from the
-- activity and are kept for a limited time.
CREATE TABLE datactl.activity_baselines (
  tenant_id        uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  source_id        uuid NOT NULL,
  actor            text NOT NULL,
  day              date NOT NULL,
  events           bigint NOT NULL DEFAULT 0,
  sensitive_events bigint NOT NULL DEFAULT 0,
  sensitive_rows   bigint NOT NULL DEFAULT 0,
  sensitive_bytes  bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, source_id, actor, day)
);
CALL datactl.protect('datactl.activity_baselines');

-- When an identity last used a sensitive object, or came from a network.
CREATE TABLE datactl.activity_seen (
  tenant_id  uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  source_id  uuid NOT NULL,
  actor      text NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('object','network')),
  ref        text NOT NULL,
  first_at   timestamptz NOT NULL,
  last_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, source_id, actor, kind, ref)
);
CALL datactl.protect('datactl.activity_seen');

CREATE TABLE datactl.activity_alerts (
  tenant_id    uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id           uuid NOT NULL,
  rule         text NOT NULL,
  key          text NOT NULL,
  source_id    uuid NOT NULL,
  principal_id uuid,
  actor        text NOT NULL,
  at           timestamptz NOT NULL,
  severity     text NOT NULL,
  title        text NOT NULL,
  facts        jsonb NOT NULL,
  case_id      uuid,
  created_at   timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, rule, key)
);
CREATE INDEX activity_alerts_recent ON datactl.activity_alerts (tenant_id, at DESC, id DESC);
CALL datactl.protect('datactl.activity_alerts', 'tenant_id', 'SELECT, INSERT, UPDATE, DELETE');

-- Times in which a service identity is expected to work.
CREATE TABLE datactl.activity_windows (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL,
  source_id    uuid NOT NULL,
  principal_id uuid,               -- every service identity of the source when empty
  days         integer[] NOT NULL, -- 0 is Sunday
  from_minute  integer NOT NULL CHECK (from_minute BETWEEN 0 AND 1439),
  to_minute    integer NOT NULL CHECK (to_minute BETWEEN 1 AND 1440),
  time_zone    text NOT NULL,
  reason       text NOT NULL,
  created_by   uuid NOT NULL,
  created_at   timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CALL datactl.protect('datactl.activity_windows');

CREATE TABLE datactl.activity_settings (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  settings    jsonb NOT NULL,
  updated_by  uuid NOT NULL,
  updated_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id)
);
CALL datactl.protect('datactl.activity_settings');

-- Monthly partitions. The server owns no table, so these two functions make and
-- remove them for it. They take a table name from a fixed list and a month in a
-- fixed range, and they never remove rows.
CREATE FUNCTION datactl.partition_ensure(parent text, month date) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, datactl AS $$
DECLARE
  first date := date_trunc('month', month)::date;
  name text;
  lo timestamptz;
  hi timestamptz;
BEGIN
  IF parent NOT IN ('activity','decisions') THEN RAISE EXCEPTION 'partition_ensure: unknown table'; END IF;
  IF first < date '2000-01-01' OR first > (now() + interval '14 months')::date THEN RAISE EXCEPTION 'partition_ensure: month out of range'; END IF;
  name := parent || '_' || to_char(first, 'YYYY_MM');
  IF to_regclass('datactl.' || name) IS NOT NULL THEN RETURN false; END IF;
  lo := first::timestamp AT TIME ZONE 'UTC';
  hi := (first + interval '1 month')::timestamp AT TIME ZONE 'UTC';
  -- Writers wait while rows move, so that none arrives in between. When they
  -- keep the table busy the caller tries again later.
  SET LOCAL lock_timeout = '5s';
  EXECUTE format('LOCK TABLE datactl.%I IN SHARE ROW EXCLUSIVE MODE', parent);
  IF to_regclass('datactl.' || name) IS NOT NULL THEN RETURN false; END IF;
  EXECUTE format('CREATE TABLE datactl.%I (LIKE datactl.%I INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', name, parent);
  PERFORM set_config('datactl.maintenance', 'on', true);
  -- Rows of this month that arrived before the partition existed move over.
  EXECUTE format('WITH moved AS (DELETE FROM datactl.%I WHERE at >= %L AND at < %L RETURNING *) INSERT INTO datactl.%I SELECT * FROM moved',
    parent || '_default', lo, hi, name);
  EXECUTE format('ALTER TABLE datactl.%I ATTACH PARTITION datactl.%I FOR VALUES FROM (%L) TO (%L)', parent, name, lo, hi);
  PERFORM set_config('datactl.maintenance', 'off', true);
  IF parent = 'decisions' THEN
    EXECUTE format('CREATE UNIQUE INDEX %I ON datactl.%I (tenant_id, gateway_id, copy_id, record_seq) WHERE gateway_id IS NOT NULL', name || '_once', name);
  END IF;
  CALL datactl.protect(('datactl.' || name)::regclass, 'tenant_id', 'SELECT, INSERT, DELETE');
  RETURN true;
END $$;

CREATE FUNCTION datactl.partition_drop_empty(parent text, before date) RETURNS integer
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, datactl AS $$
DECLARE
  part record;
  used boolean;
  n integer := 0;
BEGIN
  IF parent NOT IN ('activity','decisions') THEN RAISE EXCEPTION 'partition_drop_empty: unknown table'; END IF;
  SET LOCAL lock_timeout = '5s';
  PERFORM set_config('datactl.maintenance', 'on', true);
  FOR part IN SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
      WHERE i.inhparent = ('datactl.' || parent)::regclass AND c.relname ~ ('^' || parent || '_[0-9]{4}_[0-9]{2}$')
        AND to_date(right(c.relname, 7), 'YYYY_MM') + interval '1 month' <= before LOOP
    EXECUTE format('LOCK TABLE datactl.%I IN SHARE ROW EXCLUSIVE MODE', parent);
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM datactl.%I)', part.relname) INTO used;
    IF NOT used THEN
      EXECUTE format('DROP TABLE datactl.%I', part.relname);
      n := n + 1;
    END IF;
  END LOOP;
  PERFORM set_config('datactl.maintenance', 'off', true);
  RETURN n;
END $$;

REVOKE ALL ON FUNCTION datactl.partition_ensure(text, date) FROM PUBLIC;
REVOKE ALL ON FUNCTION datactl.partition_drop_empty(text, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION datactl.partition_ensure(text, date) TO datactl_app;
GRANT EXECUTE ON FUNCTION datactl.partition_drop_empty(text, date) TO datactl_app;
