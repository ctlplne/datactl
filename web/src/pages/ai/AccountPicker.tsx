import { useState } from "react";
import { useSession } from "@/auth/session";
import { labelFor, LoadMore } from "@/components/data";
import { ErrorState, NeedsRole } from "@/components/feedback";
import { Button, Checkbox, Field, Input } from "@/components/ui";
import { t } from "@/i18n";
import type { Schemas } from "@/lib/api";
import { useList } from "@/lib/query";

type Account = Schemas["PrincipalSummary"];
const describeAccount = (a: Account) => `${a.name} (${labelFor("oa.kind", a.kind)} · ${a.source_name})`;

export function AccountPicker({ chosen, setChosen }: { chosen: Account[]; setChosen: (v: Account[]) => void }) {
  const { can } = useSession();
  const [q, setQ] = useState("");
  const found = useList<Account>(can("access.read") && q.trim().length >= 2 ? "/api/v1/principals" : null, { q: q.trim(), limit: 8 });
  if (!can("access.read")) return <NeedsRole permission="access.read" />;
  const remove = (id: string) => setChosen(chosen.filter((c) => c.id !== id));
  return (
    <div className="grid gap-2">
      <Field label={t("ai.edit.search")} hint={t("ai.edit.searchHint")} optional>
        {(p) => <Input {...p} value={q} onChange={(e) => setQ(e.target.value)} autoComplete="off" maxLength={200} />}
      </Field>
      {chosen.length ? (
        <ul aria-label={t("ai.edit.chosen")} className="grid gap-1 text-data">
          {chosen.map((a) => (
            <li key={a.id} className="flex items-center justify-between gap-2">
              <span className="[overflow-wrap:anywhere]">{describeAccount(a)}</span>
              <Button size="sm" aria-label={t("ai.edit.remove", { name: describeAccount(a) })} onClick={() => remove(a.id)}>{t("action.remove")}</Button>
            </li>
          ))}
        </ul>
      ) : null}
      {found.error ? <ErrorState error={found.error} onRetry={() => found.refetch()} compact /> : null}
      {found.isSuccess && !found.items.length ? <p className="text-data text-muted-foreground">{t("ai.edit.none")}</p> : null}
      {found.items.map((a) => {
        const checked = chosen.some((c) => c.id === a.id);
        return <Checkbox key={a.id} label={describeAccount(a)} checked={checked} disabled={!checked && chosen.length >= 50} onChange={(e) => e.target.checked ? setChosen([...chosen, a]) : remove(a.id)} />;
      })}
      {found.hasNextPage ? <LoadMore count={found.items.length} hasNext loading={found.isFetchingNextPage} onMore={() => found.fetchNextPage()} /> : null}
    </div>
  );
}
