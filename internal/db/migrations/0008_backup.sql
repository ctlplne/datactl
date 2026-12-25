-- What became of backups, of checks of them and of restore drills. The programs
-- that do this work run beside the server, with a role that can only read, and
-- report here through functions.

CREATE TABLE datactl.backup_runs (
  id           uuid PRIMARY KEY,
  kind         text NOT NULL CHECK (kind IN ('backup','check','drill')),
  backup_id    uuid NOT NULL,              -- the backup that was written, checked or restored
  state        text NOT NULL CHECK (state IN ('running','done','failed')),
  started_at   timestamptz NOT NULL,
  finished_at  timestamptz,
  snapshot_at  timestamptz,                -- the backup holds everything up to here
  place        text NOT NULL DEFAULT '',   -- a directory or bucket, never a credential
  name         text NOT NULL DEFAULT '',
  bytes        bigint NOT NULL DEFAULT 0,
  row_count    bigint NOT NULL DEFAULT 0,
  recovery_keys text[] NOT NULL DEFAULT '{}',  -- identifiers of the keys that open it
  problem      text NOT NULL DEFAULT '',
  detail       jsonb NOT NULL DEFAULT '{}',
  host         text NOT NULL DEFAULT ''
);
CREATE INDEX backup_runs_recent ON datactl.backup_runs (kind, started_at DESC);
ALTER TABLE datactl.backup_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE datactl.backup_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY lookup_backup_runs ON datactl.backup_runs FOR ALL TO datactl_lookup USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON datactl.backup_runs TO datactl_lookup;
CREATE POLICY backup_read ON datactl.backup_runs FOR SELECT TO datactl_backup USING (true);
GRANT SELECT ON datactl.backup_runs TO datactl_backup;

-- backup_note records the start and the end of a run. The last 1000 stay.
CREATE FUNCTION datactl.backup_note(p jsonb) RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$
BEGIN
  INSERT INTO datactl.backup_runs AS b (id, kind, backup_id, state, started_at, finished_at, snapshot_at, place, name, bytes, row_count, recovery_keys, problem, detail, host)
    VALUES ((p->>'id')::uuid, p->>'kind', (p->>'backup_id')::uuid, p->>'state', (p->>'started_at')::timestamptz, (p->>'finished_at')::timestamptz, (p->>'snapshot_at')::timestamptz,
      COALESCE(p->>'place',''), COALESCE(p->>'name',''), COALESCE((p->>'bytes')::bigint,0), COALESCE((p->>'rows')::bigint,0),
      ARRAY(SELECT jsonb_array_elements_text(COALESCE(p->'recovery_keys','[]'))), left(COALESCE(p->>'problem',''), 2000), COALESCE(p->'detail','{}'), left(COALESCE(p->>'host',''), 200))
    ON CONFLICT (id) DO UPDATE SET backup_id = EXCLUDED.backup_id, state = EXCLUDED.state, finished_at = EXCLUDED.finished_at, snapshot_at = EXCLUDED.snapshot_at, name = EXCLUDED.name,
      bytes = EXCLUDED.bytes, row_count = EXCLUDED.row_count, problem = EXCLUDED.problem, detail = EXCLUDED.detail
      WHERE b.state = 'running';
  DELETE FROM datactl.backup_runs WHERE id IN (SELECT id FROM datactl.backup_runs ORDER BY started_at DESC OFFSET 1000);
END $$;
CALL datactl.lookup_function('datactl.backup_note(jsonb)');
GRANT EXECUTE ON FUNCTION datactl.backup_note(jsonb) TO datactl_backup;
-- The server shows these records. It must not be able to write "all is well".
REVOKE EXECUTE ON FUNCTION datactl.backup_note(jsonb) FROM datactl_app;

CREATE FUNCTION datactl.backup_list(p_limit integer) RETURNS SETOF datactl.backup_runs
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, datactl
  AS $$ SELECT * FROM datactl.backup_runs ORDER BY started_at DESC LIMIT least(p_limit, 1000) $$;
CALL datactl.lookup_function('datactl.backup_list(integer)');
