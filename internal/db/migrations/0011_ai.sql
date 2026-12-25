-- The AI inventory: which AI systems run, who answers for them, what they can
-- reach and what changed.

-- People accept responsibility for an AI system as for data, and a case can be
-- about one.
ALTER TABLE datactl.stewardships DROP CONSTRAINT stewardships_target_type_check;
ALTER TABLE datactl.stewardships ADD CONSTRAINT stewardships_target_type_check CHECK (target_type IN ('source','object','agent','destination','ai'));
ALTER TABLE datactl.cases DROP CONSTRAINT cases_kind_check;
ALTER TABLE datactl.cases ADD CONSTRAINT cases_kind_check CHECK (kind IN ('exposure','access_change','ownership','coverage','change','blocked','incident','ai','other'));

CREATE TABLE datactl.ai_assets (
  tenant_id       uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id              uuid NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('application','assistant','agent','model','model_runtime','model_gateway','mcp_server','mcp_tool','mcp_resource','mcp_prompt',
                    'vector_store','retrieval_index','knowledge_source','training_dataset','evaluation_dataset','framework','model_file')),
  name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 300),
  name_key        text NOT NULL,          -- the name folded, to point out possible duplicates
  description     text NOT NULL DEFAULT '',
  parent_id       uuid,                   -- the server of a tool, resource or prompt
  service_id      uuid,                   -- the registered identity of an agent or application
  purpose         text NOT NULL DEFAULT '',
  environment     text NOT NULL DEFAULT 'unknown' CHECK (environment IN ('production','test','development','unknown')),
  status          text NOT NULL DEFAULT 'discovered' CHECK (status IN ('discovered','under_review','approved','restricted','prohibited','retired')),
  status_note     text NOT NULL DEFAULT '',
  status_by       uuid,
  status_at       timestamptz,
  approved_tiers  text[] NOT NULL DEFAULT '{}',
  approved_destinations uuid[] NOT NULL DEFAULT '{}',
  digest          text NOT NULL DEFAULT '',  -- of the definition, or the version of a model, as last observed
  approved_digest text NOT NULL DEFAULT '',  -- the one somebody approved
  listed_at       timestamptz,            -- a server: when its definitions were last listed completely
  baseline_at     timestamptz,            -- after this, something new is a change and not a first sight
  declared        boolean NOT NULL DEFAULT false, -- a person entered it
  first_seen_at   timestamptz,            -- observed; absent for an entry that only a person declared
  last_seen_at    timestamptz,
  used_at         timestamptz,            -- the last use a gateway reported
  gone_at         timestamptz,            -- a complete listing no longer had it
  merged_into     uuid,
  reach_at        timestamptz,
  reach_restricted  integer NOT NULL DEFAULT 0,
  reach_confidential integer NOT NULL DEFAULT 0,
  reach_complete  boolean NOT NULL DEFAULT false, -- false: the numbers are at most a lower bound
  version         integer NOT NULL DEFAULT 1,
  created_by      uuid,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX ai_assets_kind ON datactl.ai_assets (tenant_id, kind, id) WHERE merged_into IS NULL;
CREATE INDEX ai_assets_parent ON datactl.ai_assets (tenant_id, parent_id) WHERE parent_id IS NOT NULL;
CREATE INDEX ai_assets_name ON datactl.ai_assets (tenant_id, kind, name_key) WHERE merged_into IS NULL;
CREATE UNIQUE INDEX ai_assets_service ON datactl.ai_assets (tenant_id, service_id) WHERE service_id IS NOT NULL AND merged_into IS NULL;
CALL datactl.protect('datactl.ai_assets');

-- The evidence by which an observation is recognised as an entry. A name alone
-- is never one, except for what a person declared without anything better.
CREATE TABLE datactl.ai_identities (
  tenant_id  uuid NOT NULL,
  key        text NOT NULL CHECK (length(key) BETWEEN 3 AND 800),
  asset_id   uuid NOT NULL,
  first_seen_at timestamptz NOT NULL,
  last_seen_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, key),
  FOREIGN KEY (tenant_id, asset_id) REFERENCES datactl.ai_assets ON DELETE CASCADE
);
CREATE INDEX ai_identities_asset ON datactl.ai_identities (tenant_id, asset_id);
CALL datactl.protect('datactl.ai_identities');

-- Every fact with its basis and where it came from. Contradicting facts stay
-- side by side.
CREATE TABLE datactl.ai_facts (
  tenant_id  uuid NOT NULL,
  asset_id   uuid NOT NULL,
  attribute  text NOT NULL,
  value      text NOT NULL CHECK (length(value) <= 600),
  basis      text NOT NULL CHECK (basis IN ('declared','observed','inferred')),
  origin     text NOT NULL,          -- gateway, registry, access, import, person or a discovery source
  first_seen_at timestamptz NOT NULL,
  last_seen_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, asset_id, attribute, value, basis, origin),
  FOREIGN KEY (tenant_id, asset_id) REFERENCES datactl.ai_assets ON DELETE CASCADE
);
CALL datactl.protect('datactl.ai_facts');

-- Every version of a definition that was seen. The text comes from the server
-- and is untrusted.
CREATE TABLE datactl.ai_definitions (
  tenant_id  uuid NOT NULL,
  asset_id   uuid NOT NULL,
  digest     text NOT NULL,
  definition jsonb NOT NULL,
  first_seen_at timestamptz NOT NULL,
  last_seen_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, asset_id, digest),
  FOREIGN KEY (tenant_id, asset_id) REFERENCES datactl.ai_assets ON DELETE CASCADE
);
CALL datactl.protect('datactl.ai_definitions');

CREATE TABLE datactl.ai_links (
  tenant_id  uuid NOT NULL,
  from_id    uuid NOT NULL,
  to_id      uuid NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('uses','offers','serves','declares')),
  basis      text NOT NULL CHECK (basis IN ('declared','observed','inferred')),
  first_seen_at timestamptz NOT NULL,
  last_seen_at  timestamptz NOT NULL,
  uses       bigint NOT NULL DEFAULT 0,  -- decisions in the last 30 days
  PRIMARY KEY (tenant_id, from_id, to_id, kind),
  FOREIGN KEY (tenant_id, from_id) REFERENCES datactl.ai_assets ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, to_id) REFERENCES datactl.ai_assets ON DELETE CASCADE
);
CREATE INDEX ai_links_to ON datactl.ai_links (tenant_id, to_id);
CALL datactl.protect('datactl.ai_links');

CREATE TABLE datactl.ai_reviews (
  tenant_id  uuid NOT NULL,
  id         uuid NOT NULL,
  asset_id   uuid NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('definition_changed','new_tool','wider_permission','new_model_version','new_destination','new_data_class')),
  key        text NOT NULL,          -- the same change is one open review
  detail     jsonb NOT NULL DEFAULT '{}',
  digest     text NOT NULL DEFAULT '',
  state      text NOT NULL DEFAULT 'open' CHECK (state IN ('open','accepted','rejected','superseded')),
  opened_at  timestamptz NOT NULL,
  decided_by uuid,
  decided_at timestamptz,
  note       text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, asset_id) REFERENCES datactl.ai_assets ON DELETE CASCADE
);
CREATE UNIQUE INDEX ai_reviews_open ON datactl.ai_reviews (tenant_id, key) WHERE state = 'open';
CREATE INDEX ai_reviews_asset ON datactl.ai_reviews (tenant_id, asset_id, id);
CALL datactl.protect('datactl.ai_reviews');

-- Pairs that somebody looked at and found to be two different things.
CREATE TABLE datactl.ai_distinct (
  tenant_id  uuid NOT NULL,
  first_id   uuid NOT NULL,
  second_id  uuid NOT NULL,
  decided_by uuid NOT NULL,
  decided_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, first_id, second_id),
  FOREIGN KEY (tenant_id, first_id) REFERENCES datactl.ai_assets ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, second_id) REFERENCES datactl.ai_assets ON DELETE CASCADE
);
CALL datactl.protect('datactl.ai_distinct');

-- Places an administrator named to be looked at. Read-only, and only there.
CREATE TABLE datactl.ai_discovery (
  tenant_id   uuid NOT NULL REFERENCES datactl.tenants(id) ON DELETE CASCADE,
  id          uuid NOT NULL,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  kind        text NOT NULL CHECK (kind IN ('mcp','openai_models','ollama','files')),
  url         text NOT NULL DEFAULT '',
  credential  text NOT NULL DEFAULT '',   -- env:NAME or file:/path, never the secret
  source_id   uuid,                       -- the files source to read
  environment text NOT NULL DEFAULT 'unknown' CHECK (environment IN ('production','test','development','unknown')),
  schedule    text NOT NULL DEFAULT 'manual' CHECK (schedule IN ('manual','hourly','daily')),
  enabled     boolean NOT NULL DEFAULT true,
  version     integer NOT NULL DEFAULT 1,
  created_by  uuid,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  last_state  text NOT NULL DEFAULT 'never' CHECK (last_state IN ('never','ok','partial','failed','refused')),
  last_problem text NOT NULL DEFAULT '',  -- a fixed text; nothing the other side said
  last_found  integer NOT NULL DEFAULT 0,
  last_run_at timestamptz,
  last_ok_at  timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name),
  FOREIGN KEY (tenant_id, source_id) REFERENCES datactl.sources ON DELETE CASCADE,
  CHECK ((kind = 'files') = (source_id IS NOT NULL))
);
CALL datactl.protect('datactl.ai_discovery');
