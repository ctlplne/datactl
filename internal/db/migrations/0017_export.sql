-- Export of events to other systems. datactl.outbox (0001) is the durable
-- source: the database writes an event in the transaction of the change, and
-- the export deletes what every stream has passed.
-- See docs/architecture/decisions/0017.

CREATE TABLE datactl.export_streams (
  tenant_id        uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id               uuid NOT NULL,
  name             text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  format           text NOT NULL CHECK (format IN ('https','splunk_hec','sentinel','syslog')),
  address          text NOT NULL,
  settings         jsonb NOT NULL DEFAULT '{}',
  classes          text[] NOT NULL,
  ocsf             boolean NOT NULL DEFAULT false,
  include_names    boolean NOT NULL DEFAULT false,
  include_people   boolean NOT NULL DEFAULT false,
  ca_pem           text NOT NULL DEFAULT '',
  secret           bytea,
  secret_ref       text NOT NULL DEFAULT '',
  state            text NOT NULL DEFAULT 'active' CHECK (state IN ('active','paused')),
  -- Where the stream stopped: everything up to here was taken by the receiver.
  pos_xid          xid8 NOT NULL,
  pos_seq          bigint NOT NULL DEFAULT 0,
  delivered        bigint NOT NULL DEFAULT 0,
  dropped          bigint NOT NULL DEFAULT 0,  -- removed by the bound before they were delivered
  dropped_at       timestamptz,
  last_success_at  timestamptz,
  last_error       text NOT NULL DEFAULT '',
  attempts         integer NOT NULL DEFAULT 0,
  next_attempt_at  timestamptz,
  lease_owner      uuid,
  lease_until      timestamptz,
  created_by       uuid NOT NULL,
  created_at       timestamptz NOT NULL,
  updated_at       timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
CALL datactl.protect('datactl.export_streams');

CREATE FUNCTION datactl.export_wanted(tenant uuid, wanted text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM datactl.export_streams s WHERE s.tenant_id = tenant AND wanted = ANY (s.classes))
$$;

CREATE FUNCTION datactl.export_emit() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE body jsonb; kind text := TG_ARGV[0];
BEGIN
  IF NOT datactl.export_wanted(NEW.tenant_id, kind) THEN
    RETURN NULL;
  END IF;
  CASE kind
  WHEN 'audit' THEN
    body := jsonb_build_object('audit_seq', NEW.seq, 'action', NEW.action, 'outcome', NEW.outcome, 'actor_type', NEW.actor_type, 'actor_id', NEW.actor_id,
      'target_type', NEW.target_type, 'target_id', NEW.target_id, 'request_id', NEW.request_id);
  WHEN 'decision' THEN
    body := jsonb_build_object('decision_id', NEW.id, 'decided_at', NEW.at, 'gateway_id', NEW.gateway_id, 'channel', NEW.channel, 'action', NEW.action, 'outcome', NEW.outcome,
      'mode', NEW.mode, 'rule_id', NEW.rule_id, 'code', NEW.code, 'classes', NEW.classes, 'max_tier', NEW.max_tier, 'destination_id', NEW.destination_id);
  WHEN 'case' THEN
    SELECT jsonb_build_object('case_id', c.id, 'number', c.number, 'event', NEW.event, 'kind', c.kind, 'severity', c.severity, 'state', c.state, 'assignee_id', c.assignee,
      'source_id', c.source_id) INTO body FROM datactl.cases c WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.case_id;
  WHEN 'change' THEN
    SELECT jsonb_build_object('change_id', c.id, 'event', NEW.event, 'kind', c.kind, 'state', c.state, 'source_id', c.source_id) INTO body
      FROM datactl.changes c WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.change_id;
  WHEN 'finding' THEN
    body := jsonb_build_object('finding_id', NEW.id, 'source_id', NEW.source_id, 'object_id', NEW.object_id, 'class', NEW.class_id, 'tier', NEW.tier,
      'count', NEW.occurrences, 'status', NEW.status);
  END CASE;
  IF body IS NOT NULL THEN
    INSERT INTO datactl.outbox (tenant_id, class, payload) VALUES (NEW.tenant_id, kind, body);
  END IF;
  RETURN NULL;
END $$;

CREATE TRIGGER export AFTER INSERT ON datactl.audit_events FOR EACH ROW EXECUTE FUNCTION datactl.export_emit('audit');
CREATE TRIGGER export AFTER INSERT ON datactl.decisions FOR EACH ROW EXECUTE FUNCTION datactl.export_emit('decision');
CREATE TRIGGER export AFTER INSERT ON datactl.case_events FOR EACH ROW EXECUTE FUNCTION datactl.export_emit('case');
CREATE TRIGGER export AFTER INSERT ON datactl.change_events FOR EACH ROW EXECUTE FUNCTION datactl.export_emit('change');
CREATE TRIGGER export AFTER INSERT ON datactl.findings FOR EACH ROW EXECUTE FUNCTION datactl.export_emit('finding');
-- A scan that finds the same again says nothing new.
CREATE TRIGGER export_changed AFTER UPDATE ON datactl.findings FOR EACH ROW
  WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.occurrences IS DISTINCT FROM NEW.occurrences OR OLD.tier IS DISTINCT FROM NEW.tier)
  EXECUTE FUNCTION datactl.export_emit('finding');
