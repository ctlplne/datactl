import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { App } from "./App";
import { PromptHost } from "./auth/prompts";
import { SessionProvider } from "./auth/session";
import { ToastProvider } from "./components/toast";
import { ApiError } from "./lib/api";
import { applyTheme, getTheme } from "./lib/theme";
import "@fontsource-variable/sora";
import "@fontsource-variable/syne";
import "@fontsource/dm-mono/400.css";
import "./index.css";

applyTheme(getTheme());

const client = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: false,
      retry: (n, e) => !(e instanceof ApiError) && n < 2,
    },
  },
});

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <BrowserRouter>
        <SessionProvider>
          <ToastProvider>
            <PromptHost>
              <App />
            </PromptHost>
          </ToastProvider>
        </SessionProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
