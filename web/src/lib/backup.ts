// What the backup screens tell an operator to run. A backup is made by a command beside the server, so the console shows the
// exact commands and never a button that pretends to start one.
import type { Schemas } from "./api";

export const commands = {
  newKey: "datactl backup new-key --out keys --root-key-file /etc/datactl/root.key",
  newKeyShares: "datactl backup new-key --out keys --shares 5 --need 3 --root-key-file /etc/datactl/root.key",
  start: "datactl start --backup-to /mnt/backup/datactl --recovery-key keys/recovery.pub --backup-every 15m",
  grant: "ALTER ROLE datactl_backup LOGIN PASSWORD '…';",
  create:
    "datactl backup create --config /etc/datactl/datactl.yaml --database 'postgres://datactl_backup@db.example.com/datactl?sslmode=verify-full' --to /mnt/backup/datactl --recovery-key /etc/datactl/recovery.pub",
  list: "datactl backup list --to /mnt/backup/datactl",
  check: "datactl backup check FILE --key recovery.key --signer signer.pub",
  drill: 'datactl backup drill FILE --key recovery.key --signer signer.pub --database "$DATACTL_BACKUP_DATABASE_URL"',
  drillStart: "datactl backup drill FILE --key recovery.key --signer signer.pub --data /var/lib/datactl",
  restoreStart: "datactl restore FILE --key recovery.key --signer signer.pub --data /var/lib/datactl\ndatactl start --data /var/lib/datactl",
  restoreOwn:
    "datactl restore FILE --share share-1 --share share-4 --share share-5 --signer signer.pub \\\n  --database 'postgres://datactl_owner@db.example.com/datactl?sslmode=verify-full' \\\n  --app-password-file app.password --root-key-file /etc/datactl/root.key --files /etc/datactl/restored",
} as const;

export type Run = Schemas["BackupRun"];

/** How long a run took, in plain units. Empty while it runs. */
export function runTime(r: Pick<Run, "started_at" | "finished_at">): string {
  if (!r.finished_at) return "";
  const s = Math.max(0, Math.round((Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000));
  if (s < 60) return `${s} s`;
  return s < 3600 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

/** Sum of what a restore ended, to say in one line that it is not nothing. */
export function endedTotal(e: Schemas["Ended"]): number {
  return Object.values(e).reduce((n: number, v) => n + (typeof v === "number" ? v : 0), 0);
}

/** Gateways that hold a policy bundle newer than the one the backup knows. */
export function newerGateways(t: Schemas["TenantReview"]): Schemas["GatewayReview"][] {
  return t.gateways.filter((g) => g.newer);
}

export type GatewayCopy = Schemas["Copy"];
/** What a gateway's copies say together: how many, how many are behind, how many went silent, and how many records wait in those. */
export function copiesOf(copies: GatewayCopy[]): { total: number; behind: number; silent: number; lost: number } {
  const live = copies.filter((c) => !c.gone);
  return {
    total: copies.length,
    behind: live.filter((c) => !c.current).length,
    silent: copies.filter((c) => c.gone).length,
    lost: copies.filter((c) => c.gone).reduce((n, c) => n + c.waiting, 0),
  };
}
