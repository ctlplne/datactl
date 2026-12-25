import type { ReactNode } from "react";
import { Wordmark } from "@/components/Brand";
import { usePageTitle } from "@/components/page";
import { Card, CardBody } from "@/components/ui";
import { ThemeToggle } from "@/components/ThemeToggle";

export function AuthLayout({ title, intro, children, wide }: { title: string; intro?: ReactNode; children: ReactNode; wide?: boolean }) {
  usePageTitle(title);
  return (
    <div className="flex min-h-screen flex-col items-center px-4 py-8 sm:py-14">
      <div className={wide ? "mb-8 flex w-full max-w-xl items-center justify-between" : "mb-8 flex w-full max-w-md items-center justify-between"}>
        <Wordmark />
        <ThemeToggle />
      </div>
      <main id="main" tabIndex={-1} className={wide ? "w-full max-w-xl" : "w-full max-w-md"}>
        <Card>
          <CardBody className="grid gap-5 sm:p-7">
            <div>
              <h1 className="text-display font-semibold">{title}</h1>
              {intro ? <p className="mt-1.5 text-body text-muted-foreground">{intro}</p> : null}
            </div>
            {children}
          </CardBody>
        </Card>
      </main>
    </div>
  );
}
