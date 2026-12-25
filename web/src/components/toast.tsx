import { X } from "lucide-react";
import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { t } from "@/i18n";
import { Button } from "./ui";

interface Toast {
  id: number;
  text: string;
  tone: "good" | "bad";
}
const Ctx = createContext<(text: string, tone?: "good" | "bad") => void>(() => undefined);

/** Short confirmations. The region is a polite live region, so screen readers hear each message. */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [list, setList] = useState<Toast[]>([]);
  const n = useRef(0);
  const dismiss = useCallback((id: number) => setList((l) => l.filter((x) => x.id !== id)), []);
  const push = useCallback(
    (text: string, tone: "good" | "bad" = "good") => {
      const id = ++n.current;
      setList((l) => [...l.slice(-3), { id, text, tone }]);
      setTimeout(() => dismiss(id), 8000);
    },
    [dismiss],
  );
  const value = useMemo(() => push, [push]);
  return (
    <Ctx.Provider value={value}>
      {children}
      <div role="status" aria-live="polite" aria-label={t("toast.region")} className="pointer-events-none fixed right-3 bottom-3 z-50 grid w-[calc(100%-1.5rem)] max-w-sm gap-2">
        {list.map((x) => (
          <div key={x.id} className="pointer-events-auto flex items-start gap-2 rounded-panel border border-border bg-card px-4 py-3 text-body shadow-lg">
            <p className="flex-1">{x.text}</p>
            <Button variant="ghost" size="sm" aria-label={t("toast.dismiss")} onClick={() => dismiss(x.id)}>
              <X className="size-4" aria-hidden />
            </Button>
          </div>
        ))}
      </div>
    </Ctx.Provider>
  );
}

export function useToast() {
  return useContext(Ctx);
}
