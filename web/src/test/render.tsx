import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { PromptHost } from "@/auth/prompts";
import { SessionProvider } from "@/auth/session";
import { ToastProvider } from "@/components/toast";

export const sessionBody = (over: Record<string, unknown> = {}) => ({
  user: { id: "usr_1", name: "Ada Okafor", email: "ada@halden.example", time_zone: "UTC" },
  tenant: { id: "ten_1", slug: "halden", name: "Halden Outfitters", platform: false },
  roles: ["viewer"],
  permissions: ["inventory.read", "sources.read", "policies.read"],
  scoped_permissions: [],
  second_factor: "not_applicable",
  step_up_fresh: false,
  ...over,
});

export interface Route {
  method?: string;
  path: string | RegExp;
  respond: (body: unknown, url: string) => Response | Promise<Response>;
}

/** A fetch that answers like the server, for the routes a test cares about. Anything else fails the test loudly. */
export function mockServer(routes: Route[]) {
  const seen: { method: string; url: string; body: unknown; headers: Record<string, string> }[] = [];
  const fn = async (input: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    seen.push({ method, url: input, body, headers: (init.headers ?? {}) as Record<string, string> });
    const pathOnly = input.split("?")[0];
    const r = routes.find((x) => (x.method ?? "GET") === method && (typeof x.path === "string" ? x.path === pathOnly : x.path.test(pathOnly)));
    if (!r) throw new Error(`unexpected ${method} ${input}`);
    return r.respond(body, input);
  };
  return { fn, seen };
}

export const ok = (body: unknown, status = 200) => new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
export const fail = (status: number, code: string, detail = "") => new Response(JSON.stringify({ type: "about:blank", title: "x", status, code, detail }), { status, headers: { "Content-Type": "application/problem+json", "X-Request-Id": "req_t" } });

export function renderApp(ui: ReactElement, path = "/") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 0 } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <SessionProvider>
          <ToastProvider>
            <PromptHost>{ui}</PromptHost>
          </ToastProvider>
        </SessionProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
