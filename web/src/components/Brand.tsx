import { t } from "@/i18n";

/** The studio mark on the family rule: a filled circle in the action colour, a diamond for the boundary and a square for the control plane. */
export function Mark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden focusable="false">
      <circle cx="16" cy="16" r="16" className="fill-primary" />
      <path d="M16 4.5 27.5 16 16 27.5 4.5 16Z" fill="none" className="stroke-primary-foreground" strokeWidth="2.2" strokeLinejoin="round" />
      <rect x="13.25" y="13.25" width="5.5" height="5.5" rx="0.5" className="fill-primary-foreground" />
    </svg>
  );
}

export function Wordmark({ size = 28 }: { size?: number }) {
  return (
    <span className="inline-flex items-center gap-2.5">
      <Mark size={size} />
      <span className="font-display text-[1.35rem] leading-none font-bold tracking-tight">{t("app.name")}</span>
    </span>
  );
}
