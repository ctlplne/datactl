-- Exposure: an explainable rank for every data object. The facts that a rank
-- was computed from are stored with it, so that new weights can be previewed
-- and applied without reading any source again.

-- Versions of the weights. Version 0 is built in and has no row. A draft
-- counts only after somebody activated it, having seen its preview.
CREATE TABLE datactl.exposure_weights (
  tenant_id     uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  version       integer NOT NULL CHECK (version > 0),
  weights       jsonb NOT NULL,
  reason        text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  based_on      integer NOT NULL,  -- the version that the preview was compared with
  preview       jsonb NOT NULL,
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL,
  activated_by  uuid,
  activated_at  timestamptz,
  PRIMARY KEY (tenant_id, version)
);
CALL datactl.protect('datactl.exposure_weights', 'tenant_id', 'SELECT, INSERT, UPDATE (activated_by, activated_at)');

CREATE TABLE datactl.exposure_scores (
  tenant_id        uuid NOT NULL,
  object_id        uuid NOT NULL,
  source_id        uuid NOT NULL,
  score            integer NOT NULL,   -- unknown factors count as their worst value
  known_score      integer NOT NULL,   -- only what is known
  uncertain        boolean NOT NULL,
  tier             text NOT NULL DEFAULT '',
  facts            jsonb NOT NULL,     -- what the factors were computed from: counts and flags
  weights_version  integer NOT NULL,
  computed_at      timestamptz NOT NULL,
  changed_at       timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, object_id),
  FOREIGN KEY (tenant_id, object_id) REFERENCES datactl.objects ON DELETE CASCADE
);
CREATE INDEX exposure_scores_rank ON datactl.exposure_scores (tenant_id, score DESC, object_id);
CREATE INDEX exposure_scores_source ON datactl.exposure_scores (tenant_id, source_id, score DESC, object_id);
CALL datactl.protect('datactl.exposure_scores');

-- Why a rank moved. One row for each movement, never for an unchanged look.
CREATE TABLE datactl.exposure_history (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  object_id        uuid NOT NULL,
  at               timestamptz NOT NULL,
  score            integer NOT NULL,
  previous         integer,            -- null for the first rank
  weights_version  integer NOT NULL,
  causes           jsonb NOT NULL,     -- factors that changed, with the old and new value
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, object_id) REFERENCES datactl.objects ON DELETE CASCADE
);
CREATE INDEX exposure_history_object ON datactl.exposure_history (tenant_id, object_id, at DESC, id DESC);
CALL datactl.protect('datactl.exposure_history', 'tenant_id', 'SELECT, INSERT, DELETE');

-- One person says that one factor of one object does not count, and why; another
-- person confirms. It holds until its date and only while the factor is no
-- larger than when it was confirmed.
CREATE TABLE datactl.exposure_challenges (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  object_id      uuid NOT NULL,
  source_id      uuid NOT NULL,
  factor         text NOT NULL,
  reason         text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  until          timestamptz NOT NULL,
  state          text NOT NULL DEFAULT 'asked' CHECK (state IN ('asked','confirmed','refused','ended','expired')),
  asked_by       uuid NOT NULL,
  asked_at       timestamptz NOT NULL,
  decided_by     uuid,
  decided_at     timestamptz,
  decision_note  text NOT NULL DEFAULT '',
  confirmed_value double precision,
  ended_by       uuid,
  ended_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, object_id) REFERENCES datactl.objects ON DELETE CASCADE,
  CHECK (decided_by IS NULL OR decided_by <> asked_by)
);
CREATE UNIQUE INDEX exposure_challenges_current ON datactl.exposure_challenges (tenant_id, object_id, factor) WHERE state IN ('asked','confirmed');
CALL datactl.protect('datactl.exposure_challenges');

-- What has to be looked at again. Every change raises dirty; a computation
-- remembers which value it started from.
CREATE TABLE datactl.exposure_sources (
  tenant_id        uuid NOT NULL,
  source_id        uuid NOT NULL,
  dirty            bigint NOT NULL DEFAULT 1,
  computed         bigint NOT NULL DEFAULT 0,
  computed_at      timestamptz,
  weights_version  integer NOT NULL DEFAULT 0,
  objects          bigint NOT NULL DEFAULT 0,
  problem          text NOT NULL DEFAULT '',  -- why the source is not ranked, for example too_large
  duration_ms      bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, source_id),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE
);
CALL datactl.protect('datactl.exposure_sources');
