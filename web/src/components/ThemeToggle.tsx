import { Monitor, Moon, Sun } from "lucide-react";
import { useState } from "react";
import { t } from "@/i18n";
import { getTheme, setTheme, type Theme } from "@/lib/theme";
import { Button } from "./ui";

const order: Theme[] = ["light", "dark", "system"];

/** Cycles light, dark and follow the system. The state is spoken, not only drawn. */
export function ThemeToggle() {
  const [theme, set] = useState<Theme>(getTheme);
  const next = order[(order.indexOf(theme) + 1) % order.length];
  const Icon = theme === "light" ? Sun : theme === "dark" ? Moon : Monitor;
  return (
    <Button
      variant="ghost"
      size="sm"
      aria-label={t("account.theme.switch", { current: t(`account.theme.${theme}`), next: t(`account.theme.${next}`) })}
      onClick={() => {
        setTheme(next);
        set(next);
      }}
    >
      <Icon className="size-4" aria-hidden />
      <span className="hidden sm:inline">{t(`account.theme.${theme}`)}</span>
    </Button>
  );
}
