import { render } from "@solidjs/web";
import { App } from "./App";
import { extractAndStripPairInviteFromLocation } from "./pair";
import "./styles/cockpit.css";

// Strip any pairing #fragment synchronously before mounting or issuing any network request.
const initialFragmentResult = extractAndStripPairInviteFromLocation();

const rootEl = document.getElementById("root");
if (rootEl) {
  render(() => <App initialFragmentResult={initialFragmentResult} />, rootEl);
}

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    void navigator.serviceWorker.register("/sw.js").catch(() => undefined);
  });
}
