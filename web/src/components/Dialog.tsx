import { X } from "lucide-react";
import { useEffect, useId, useRef, type ReactNode } from "react";
import { t } from "@/i18n";
import { Button, cn } from "./ui";

/** A modal dialog on the native <dialog> element: it traps focus, closes on Escape and restores focus. */
export function Dialog({
  open,
  onClose,
  title,
  children,
  footer,
  wide,
  dismissable = true,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  dismissable?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      d.showModal();
      // Start in the first field, so that typing can begin at once; fall back to the dialog itself.
      const first = d.querySelector<HTMLElement>("[data-autofocus], input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled])");
      first?.focus();
    }
    if (!open && d.open) d.close();
  }, [open]);
  /* A click on the dimmed area is a mouse convenience; the keyboard closes the dialog with Escape. */
  /* eslint-disable jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions */
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        if (dismissable) onClose();
      }}
      // A click on the dimmed area closes the dialog. This is a mouse convenience only: the keyboard closes it with Escape.
      onClick={(e) => {
        if (dismissable && e.target === ref.current) onClose();
      }}
      className={cn(
        "m-auto w-[calc(100%-1.5rem)] rounded-panel border border-border bg-card p-0 text-card-foreground shadow-2xl motion-safe:open:animate-overlay-in",
        wide ? "max-w-2xl" : "max-w-md",
      )}
    >
      {open ? (
        <div className="flex max-h-[85vh] flex-col">
          <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
            <h2 id={titleId} className="text-title font-semibold">
              {title}
            </h2>
            {dismissable ? (
              <Button variant="ghost" size="sm" onClick={onClose} aria-label={t("action.close")}>
                <X className="size-4" aria-hidden />
              </Button>
            ) : null}
          </div>
          <div className="min-h-0 overflow-y-auto px-5 py-4">{children}</div>
          {footer ? <div className="flex flex-wrap justify-end gap-2 border-t border-border px-5 py-3">{footer}</div> : null}
        </div>
      ) : null}
    </dialog>
  );
  /* eslint-enable jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions */
}

/** Confirmation for actions that change or remove something. */
export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  body,
  confirmLabel,
  destructive,
  loading,
  error,
  children,
  confirmDisabled,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: ReactNode;
  body: ReactNode;
  confirmLabel: string;
  destructive?: boolean;
  loading?: boolean;
  error?: ReactNode;
  children?: ReactNode;
  confirmDisabled?: boolean;
}) {
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={title}
      footer={
        <>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button variant={destructive ? "destructive" : "primary"} onClick={onConfirm} loading={loading} disabled={confirmDisabled}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="grid gap-3 text-body">
        <div>{body}</div>
        {children}
        {error}
      </div>
    </Dialog>
  );
}
