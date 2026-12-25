import { useState } from "react";
import { Banner } from "./feedback";
import { Dialog } from "./Dialog";
import { SecretBlock } from "./data";
import { Button, Checkbox } from "./ui";
import { t } from "@/i18n";

/** Shows a secret once. The dialog cannot be dismissed until the person says they copied it. */
export function OneTimeSecret({ open, title, body, label, value, onDone }: { open: boolean; title: string; body: string; label: string; value: string; onDone: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <Dialog
      open={open}
      onClose={() => undefined}
      dismissable={false}
      title={title}
      wide
      footer={
        <Button variant="primary" disabled={!copied} onClick={() => { setCopied(false); onDone(); }}>
          {t("action.done")}
        </Button>
      }
    >
      <div className="grid gap-4">
        <Banner tone="caution">{body}</Banner>
        <SecretBlock value={value} label={label} />
        <Checkbox label={t("secret.saved")} checked={copied} onChange={(e) => setCopied(e.target.checked)} />
      </div>
    </Dialog>
  );
}
