-- Keep the original receiver IDs on queued events. Adding the column and
-- setting its default separately avoids a rewrite of a busy queue. A restore
-- of an earlier schema can already have prepared the column for its own audit.
ALTER TABLE datactl.outbox ADD COLUMN IF NOT EXISTS event_id uuid;
ALTER TABLE datactl.outbox ALTER COLUMN event_id SET DEFAULT datactl.new_id();
