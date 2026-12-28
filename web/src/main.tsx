import { render } from "@solidjs/web";
import "./styles/app.css";
import { App } from "./App";

const rootEl = document.getElementById("root");
if (rootEl) {
  render(() => <App />, rootEl);
}

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    void navigator.serviceWorker.register("/sw.js").catch(() => undefined);
  });
}
