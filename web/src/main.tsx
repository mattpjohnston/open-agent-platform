import { render } from "@solidjs/web";
import "./styles/app.css";
import { App } from "./App";
import { isLoopbackUrl } from "./runtime/connection";
import { attachVisualViewportInset } from "./runtime/platform";

attachVisualViewportInset();

const rootEl = document.getElementById("root");
if (rootEl) {
  render(() => <App />, rootEl);
}

const isTestEnv = typeof import.meta !== "undefined" && import.meta.env?.MODE === "test";
if (
  !isTestEnv &&
  typeof window !== "undefined" &&
  "serviceWorker" in navigator &&
  (window.isSecureContext || isLoopbackUrl(window.location.href))
) {
  window.addEventListener("load", () => {
    void navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => undefined);
  });
}
