import { Banner } from "@/components/feedback";
import { knownReason, ssoMessage } from "@/lib/ssoMessage";

export function SsoError({ code }: { code: string }) {
  return (
    <Banner tone="bad">
      <p>{ssoMessage(code)}</p>
      {knownReason(code) ? <code className="break-all text-caption">{code}</code> : null}
    </Banner>
  );
}
