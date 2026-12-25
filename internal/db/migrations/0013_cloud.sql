-- Since when a data store of a cloud account is public. The inventory keeps
-- only the current facts, and "newly public" needs the time of the change.

CREATE TABLE datactl.cloud_exposure (
  tenant_id     uuid NOT NULL,
  object_id     uuid NOT NULL,
  public_since  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, object_id),
  FOREIGN KEY (tenant_id, object_id) REFERENCES datactl.objects ON DELETE CASCADE
);
CALL datactl.protect('datactl.cloud_exposure');
