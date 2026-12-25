import { Component, type ErrorInfo, type ReactNode } from "react";
import { t } from "@/i18n";
import { Button } from "./ui";
import { EmptyState } from "./feedback";

/** Catches a screen that failed to load or draw, for example a code chunk that could not be fetched while offline. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidUpdate(prev: { resetKey?: string }) {
    if (this.state.failed && prev.resetKey !== this.props.resetKey) this.setState({ failed: false });
  }
  componentDidCatch(_e: Error, _i: ErrorInfo) {
    /* nothing is sent anywhere; the page says what to do */
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <EmptyState title={navigator.onLine ? t("state.error") : t("state.offline")} action={<Button onClick={() => window.location.reload()}>{t("action.reload")}</Button>}>
        {navigator.onLine ? t("state.crashed") : null}
      </EmptyState>
    );
  }
}
