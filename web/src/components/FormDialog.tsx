import { useState, type ReactNode } from "react";
import { t } from "@/i18n";
import { Dialog } from "./Dialog";
import { InlineError } from "./feedback";
import { Button } from "./ui";

/**
 * A dialog around one form. It keeps what was typed when the request fails, shows the server's answer in place and
 * closes only when the request worked. `explain` may turn a known refusal into words with its own next step.
 */
export function FormDialog({
  title,
  onClose,
  onSubmit,
  submitLabel,
  disabled,
  destructive,
  children,
  explain,
  wide,
  dismissable,
}: {
  title: ReactNode;
  onClose: () => void;
  onSubmit: () => Promise<void>;
  submitLabel: string;
  disabled?: boolean;
  destructive?: boolean;
  children: ReactNode;
  explain?: (error: unknown) => ReactNode | null;
  wide?: boolean;
  dismissable?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      await onSubmit();
      setBusy(false);
    } catch (e) {
      setErr(e);
      setBusy(false);
    }
  };
  const explained = err ? (explain?.(err) ?? null) : null;
  return (
    <Dialog
      open
      onClose={onClose}
      wide={wide}
      dismissable={dismissable}
      title={title}
      footer={
        <>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button variant={destructive ? "destructive" : "primary"} loading={busy} disabled={disabled || !!explained} onClick={run}>
            {submitLabel}
          </Button>
        </>
      }
    >
      <form
        className="grid gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (!disabled && !busy && !explained) void run();
        }}
      >
        {children}
        {explained ?? <InlineError error={err} />}
      </form>
    </Dialog>
  );
}
