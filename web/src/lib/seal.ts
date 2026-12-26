// A site can keep its names to itself. Each name then arrives as a seal, "~" and a long code, that only the site can read.
export const sealPattern = /~[a-z2-7]{45,}/g;

export interface Part {
  text: string;
  sealed: boolean;
}

/** Splits a name or path into what can be read and the seals in it. */
export function sealParts(s: string): Part[] {
  const out: Part[] = [];
  let at = 0;
  for (const m of s.matchAll(sealPattern)) {
    if (m.index > at) out.push({ text: s.slice(at, m.index), sealed: false });
    out.push({ text: m[0], sealed: true });
    at = m.index + m[0].length;
  }
  if (at < s.length) out.push({ text: s.slice(at), sealed: false });
  return out;
}

export const shortSeal = (seal: string): string => (seal.length > 11 ? `${seal.slice(0, 9)}…` : seal);
