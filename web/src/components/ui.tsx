import { clsx } from "clsx";
import { Loader2 } from "lucide-react";
import { useId, type ComponentProps, type ReactNode } from "react";
import { twMerge } from "tailwind-merge";
import { t } from "@/i18n";

export function cn(...v: Parameters<typeof clsx>): string {
  return twMerge(clsx(v));
}

type Variant = "primary" | "secondary" | "ghost" | "destructive" | "destructive-outline";
const variants: Record<Variant, string> = {
  primary: "bg-primary text-primary-foreground hover:opacity-90 border border-primary",
  secondary: "bg-card text-foreground border border-border hover:bg-muted",
  ghost: "bg-transparent text-foreground border border-transparent hover:bg-muted",
  destructive: "bg-destructive text-destructive-foreground border border-destructive hover:opacity-90",
  "destructive-outline": "bg-card text-destructive border border-destructive hover:bg-muted",
};

export function Button({
  variant = "secondary",
  loading,
  size = "md",
  className,
  children,
  disabled,
  type = "button",
  ...rest
}: ComponentProps<"button"> & { variant?: Variant; loading?: boolean; size?: "sm" | "md" }) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-control font-medium whitespace-nowrap transition-colors disabled:opacity-55 disabled:pointer-events-none",
        size === "sm" ? "h-8 px-2.5 text-data" : "h-10 px-4 text-body",
        variants[variant],
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 className="size-4 motion-safe:animate-spin" aria-hidden /> : null}
      {children}
    </button>
  );
}

/** A link that looks like a button. */
export const linkButtonClass = (variant: Variant = "secondary", size: "sm" | "md" = "md") =>
  cn(
    "inline-flex items-center justify-center gap-2 rounded-control font-medium whitespace-nowrap transition-colors",
    size === "sm" ? "h-8 px-2.5 text-data" : "h-10 px-4 text-body",
    variants[variant],
  );

export interface FieldProps {
  label: ReactNode;
  hint?: ReactNode;
  error?: string;
  optional?: boolean;
  children: (p: { id: string; "aria-describedby"?: string; "aria-invalid"?: boolean }) => ReactNode;
  className?: string;
}

/** Owns the label, hint and error of one control and wires their ids. */
export function Field({ label, hint, error, optional, children, className }: FieldProps) {
  const id = useId();
  const hintId = hint ? `${id}-hint` : undefined;
  const errId = error ? `${id}-err` : undefined;
  const described = [hintId, errId].filter(Boolean).join(" ") || undefined;
  return (
    <div className={cn("grid content-start gap-1.5", className)}>
      <label htmlFor={id} className="text-data font-medium">
        {label}
        {optional ? <span className="ml-1 font-normal text-muted-foreground">({t("field.optional")})</span> : null}
      </label>
      {children({ id, "aria-describedby": described, "aria-invalid": error ? true : undefined })}
      {hint ? (
        <p id={hintId} className="text-caption text-muted-foreground">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errId} className="text-caption text-destructive font-medium">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export function Input({ className, ...p }: ComponentProps<"input">) {
  return <input className={cn("ui-input", className)} {...p} />;
}
export function Select({ className, ...p }: ComponentProps<"select">) {
  return <select className={cn("ui-input", className)} {...p} />;
}
export function Textarea({ className, ...p }: ComponentProps<"textarea">) {
  return <textarea className={cn("ui-input", className)} {...p} />;
}

export function Checkbox({ label, hint, className, ...p }: Omit<ComponentProps<"input">, "type"> & { label: ReactNode; hint?: ReactNode }) {
  const id = useId();
  return (
    <div className={cn("flex items-start gap-2.5", className)}>
      <input id={id} type="checkbox" className="mt-0.5 shrink-0" aria-describedby={hint ? `${id}-h` : undefined} {...p} />
      <label htmlFor={id} className="text-body">
        {label}
        {hint ? (
          <span id={`${id}-h`} className="block text-caption text-muted-foreground">
            {hint}
          </span>
        ) : null}
      </label>
    </div>
  );
}

export function Card({ className, ...p }: ComponentProps<"section">) {
  return <section className={cn("rounded-panel border border-border bg-card text-card-foreground min-w-0", className)} {...p} />;
}
export function CardHeader({ title, actions, description, level = 2 }: { title: ReactNode; actions?: ReactNode; description?: ReactNode; level?: 2 | 3 }) {
  const H = level === 2 ? "h2" : "h3";
  return (
    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-3.5">
      <div className="min-w-0">
        <H className="text-title font-semibold">{title}</H>
        {description ? <p className="mt-0.5 text-data text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}
export function CardBody({ className, ...p }: ComponentProps<"div">) {
  return <div className={cn("p-5", className)} {...p} />;
}

type Tone = "neutral" | "good" | "caution" | "bad" | "info";
const tones: Record<Tone, string> = {
  neutral: "bg-muted text-muted-foreground border-border",
  good: "bg-primary/10 text-primary border-primary/30",
  caution: "bg-caution/10 text-caution border-caution/40",
  bad: "bg-destructive/10 text-destructive border-destructive/40",
  info: "bg-info/10 text-info border-info/30",
};
export function Badge({ tone = "neutral", children, className }: { tone?: Tone; children: ReactNode; className?: string }) {
  return <span className={cn("inline-flex max-w-full items-center gap-1 rounded-full border px-2 py-0.5 text-left text-caption font-medium", tones[tone], className)}>{children}</span>;
}

export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden className={cn("skeleton h-4 w-full", className)} />;
}

export function Num({ children }: { children: ReactNode }) {
  return <span className="tabular-nums">{children}</span>;
}
/** Machine data: identifiers, fingerprints, hosts. */
export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("font-mono text-data break-all", className)}>{children}</span>;
}

export function Eyebrow({ children }: { children: ReactNode }) {
  return <p className="text-caption font-medium text-muted-foreground">{children}</p>;
}

/** A radio choice with a title and an explanation, drawn as a bordered card. */
export function RadioOption({ title, help, className, ...p }: Omit<ComponentProps<"input">, "type" | "title"> & { title: ReactNode; help?: ReactNode }) {
  const id = useId();
  return (
    <div className={cn("flex items-start gap-3 rounded-panel border border-border p-3 has-[:checked]:border-primary has-[:checked]:bg-primary/5", className)}>
      <input id={id} type="radio" className="mt-1 shrink-0" aria-describedby={help ? `${id}-h` : undefined} {...p} />
      <label htmlFor={id} className="min-w-0 flex-1">
        <span className="block text-body font-medium">{title}</span>
        {help ? (
          <span id={`${id}-h`} className="block text-data font-normal text-muted-foreground">
            {help}
          </span>
        ) : null}
      </label>
    </div>
  );
}

/**
 * A region that scrolls must be reachable by keyboard, or people who cannot use a
 * mouse cannot read what is cut off (WCAG 2.1.1). It is the one place that sets tabIndex on a
 * non interactive element, so that the exception lives here with its reason.
 */
export function ScrollRegion({ label, className, children, as: Tag = "div" }: { label: string; className?: string; children: ReactNode; as?: "div" | "pre" }) {
  return (
    <Tag role="region" aria-label={label} tabIndex={0} className={className}>
      {children}
    </Tag>
  );
}
