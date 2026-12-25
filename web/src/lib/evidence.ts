// What the evidence screens say about a bundle: its scope in plain terms, the key file for the auditor and the exact
// verification command. Pure, so the text an auditor is told to run is tested.
import type { Schemas } from "./api";

export function evidenceScope(s: Schemas["EvidenceScope"]): { kind: "range" | "changes"; n: number; from?: string; to?: string } {
  return { kind: s.kind, n: s.changes?.length ?? 0, from: s.from, to: s.to };
}

/** One line per key, in the form datactl-verify reads: ed25519:<purpose>:<public key>. Revoked keys are marked as comments, never dropped silently. */
export function keyLine(k: Pick<Schemas["PublicKey"], "purpose" | "public_key">): string {
  return k.public_key.startsWith("ed25519:") ? k.public_key : `ed25519:${k.purpose}:${k.public_key}`;
}
export function keyFile(keys: Pick<Schemas["PublicKey"], "purpose" | "public_key" | "revoked_at">[]): string {
  return keys.map((k) => (k.revoked_at ? `# revoked\n# ${keyLine(k)}` : keyLine(k))).join("\n");
}

/** The command the auditor runs on their own computer. The file name is the bundle's identifier. */
export function verifyCommand(id: string): string {
  const file = id === "bundle" ? "bundle.zip" : `${id}.zip`;
  return `datactl-verify ${file} --key keys.txt`;
}
