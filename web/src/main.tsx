import { render } from "@solidjs/web";
import { App } from "./App";
import "./styles/app.css";

const rootEl = document.getElementById("root");
if (rootEl) {
  render(() => <App />, rootEl);
}

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    void navigator.serviceWorker.register("/sw.js").catch(() => undefined);
  });
}
