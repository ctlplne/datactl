import { useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "@/auth/session";
import { LoadMore } from "@/components/data";
import { EmptyState, ErrorState, InlineError, PageSkeleton } from "@/components/feedback";
import { FormDialog } from "@/components/FormDialog";
import { SealedName } from "@/components/SealedName";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Field, Textarea } from "@/components/ui";
import { api, type Schemas } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { useList } from "@/lib/query";
import { t } from "@/i18n";

type Ch = Schemas["ExposureChallenge"];

export function Challenges() {
  const list = useList<Ch>("/api/v1/exposure-challenges", {});
  if (list.isPending) return <PageSkeleton />;
  if (list.error && !list.items.length) return <ErrorState error={list.error} onRetry={() => list.refetch()} />;
  return (
    <Card>
      <ChallengeList items={list.items} showPath onDone={() => void list.refetch()} />
      {list.hasNextPage ? <LoadMore count={list.items.length} hasNext loading={list.isFetchingNextPage} onMore={() => list.fetchNextPage()} /> : null}
    </Card>
  );
}

export function ChallengeList({ items, showPath = false, onDone }: { items: Ch[]; showPath?: boolean; onDone: () => void }) {
  const { can, session } = useSession();
  const toast = useToast();
  const [deciding, setDeciding] = useState<{ c: Ch; confirm: boolean } | null>(null);
  const [note, setNote] = useState("");
  const [err, setErr] = useState<unknown>(null);
  if (!items.length) return <EmptyState title={t("xp.challenges.empty")}>{t("xp.challenges.emptyBody")}</EmptyState>;
  const end = async (c: Ch) => {
    setErr(null);
    try {
      await api.post(`/api/v1/exposure-challenges/${c.id}/end`);
      toast(t("xp.challenge.done"));
      onDone();
    } catch (e) {
      setErr(e);
    }
  };
  return (
    <>
      {err ? <div className="p-4"><InlineError error={err} /></div> : null}
      <ul>
        {items.map((c) => (
          <li key={c.id} className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-3 last:border-0">
            <div className="min-w-0 flex-1 text-data">
              {showPath ? <p className="text-body font-medium"><Link to={`/exposure/${c.object_id}`} className="text-primary underline-offset-2 hover:underline"><SealedName name={c.path} /></Link></p> : null}
              <p>{t("xp.challenge.line", { factor: t(`xp.factor.${c.factor as "base"}`), by: c.asked_by, until: formatTime(c.until) })}</p>
              <p className="break-all font-mono text-caption text-muted-foreground">{c.asked_by_id}</p>
              <p className="text-muted-foreground">{c.reason}</p>
              {c.decided_by_id ? <p className="text-muted-foreground">{c.decided_by} <span className="break-all font-mono text-caption">{c.decided_by_id}</span> {c.decision_note}</p> : null}
              <Badge tone={c.state === "confirmed" ? "good" : c.state === "asked" ? "info" : "neutral"}>{t(`xp.challenge.state.${c.state}`)}</Badge>
            </div>
            <span className="flex flex-wrap gap-2">
              {c.state === "asked" && c.asked_by_id && session?.user.id && can("exposure.confirm") && c.asked_by_id !== session.user.id ? (
                <>
                  <Button size="sm" variant="primary" onClick={() => { setNote(""); setDeciding({ c, confirm: true }); }}>{t("xp.challenge.confirm")}</Button>
                  <Button size="sm" onClick={() => { setNote(""); setDeciding({ c, confirm: false }); }}>{t("xp.challenge.refuse")}</Button>
                </>
              ) : null}
              {(c.state === "asked" || c.state === "confirmed") && c.asked_by_id && c.asked_by_id === session?.user.id && can("exposure.challenge") ? <Button size="sm" onClick={() => void end(c)}>{t("xp.challenge.end")}</Button> : null}
              {c.state === "confirmed" && c.asked_by_id && session?.user.id && c.asked_by_id !== session.user.id && can("exposure.confirm") ? <Button size="sm" onClick={() => void end(c)}>{t("xp.challenge.restore")}</Button> : null}
            </span>
          </li>
        ))}
      </ul>
      {deciding ? (
        <FormDialog title={t("xp.challenge.decide")} submitLabel={deciding.confirm ? t("xp.challenge.confirm") : t("xp.challenge.refuse")} destructive={!deciding.confirm} disabled={note.trim().length < 3} onClose={() => setDeciding(null)} onSubmit={async () => {
          await api.post(`/api/v1/exposure-challenges/${deciding.c.id}/decision`, { confirm: deciding.confirm, note: note.trim() });
          setDeciding(null);
          toast(t("xp.challenge.done"));
          onDone();
        }}>
          <p className="text-data">{deciding.c.reason}</p>
          <Field label={t("xp.challenge.note")}>{(p) => <Textarea {...p} rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />}</Field>
        </FormDialog>
      ) : null}
    </>
  );
}
