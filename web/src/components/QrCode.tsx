import qrcode from "qrcode-generator";
import { useMemo } from "react";

/** Draws a QR code as SVG paths in the browser. The text never leaves the page. */
export function QrCode({ text, label, size = 208 }: { text: string; label: string; size?: number }) {
  const { d, n } = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount();
    let d = "";
    for (let r = 0; r < n; r++) {
      let c = 0;
      while (c < n) {
        if (!qr.isDark(r, c)) {
          c++;
          continue;
        }
        let run = 0;
        while (c + run < n && qr.isDark(r, c + run)) run++;
        d += `M${c} ${r}h${run}v1h-${run}z`;
        c += run;
      }
    }
    return { d, n };
  }, [text]);
  const quiet = 3;
  return (
    // The code always has a light ground and dark modules, in both themes, so that cameras can read it.
    <svg role="img" aria-label={label} width={size} height={size} viewBox={`${-quiet} ${-quiet} ${n + quiet * 2} ${n + quiet * 2}`} shapeRendering="crispEdges" className="rounded-control border border-border bg-white">
      <path d={d} fill="#111111" />
    </svg>
  );
}
