import { Copy, Lock } from "lucide-react";
import { useToast } from "@/components/toast";
import { sealParts, shortSeal } from "@/lib/seal";
import { t } from "@/i18n";

/** A name that may be sealed: short, marked, readable only at the site, and copied whole. */
export function SealedName({ name, copy = false }: { name: string; copy?: boolean }) {
  const toast = useToast();
  const parts = sealParts(name);
  if (!parts.some((p) => p.sealed)) return <span className="[overflow-wrap:anywhere]">{name}</span>;
  return (
    <span className="[overflow-wrap:anywhere]">
      {parts.map((p, i) =>
        p.sealed ? (
          <span key={i} className="whitespace-nowrap rounded-control bg-muted px-1 font-mono text-caption" title={t("seal.hint")}>
            <Lock className="mr-0.5 inline size-3" aria-hidden />
            <span className="sr-only">{t("seal.mark")} </span>
            {shortSeal(p.text)}
          </span>
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
      {copy ? (
        <button
          type="button"
          className="ml-1 inline-flex size-6 items-center justify-center rounded-control align-middle hover:bg-muted"
          aria-label={t("seal.copy")}
          title={t("seal.copy")}
          onClick={() => {
            void navigator.clipboard.writeText(name).then(() => toast(t("seal.copied")));
          }}
        >
          <Copy className="size-3.5" aria-hidden />
        </button>
      ) : null}
    </span>
  );
}
