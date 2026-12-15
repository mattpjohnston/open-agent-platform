import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { streamRunEvents } from "../../internal/ui/dist/assets/api.js";
import { selectRun } from "../../internal/ui/dist/assets/app.js";
import { createFallbackEngine, loadWasmViewer } from "../../internal/ui/dist/assets/wasm.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.resolve(__dirname, "../../internal/ui/dist/assets/viewer.wasm");

test("WASM viewer strips ANSI, classifies diffs, and counts matches", async () => {
  const bytes = await fs.readFile(wasmPath);
  const engine = await loadWasmViewer(bytes);
  assert.equal(engine.isWasmBacked, true, "expected genuine viewer.wasm instantiation");

  const stripped = engine.stripAnsi("\x1b[32mPASS\x1b[0m \x1b]0;oap\x07unit");
  assert.equal(stripped, "PASS unit");

  const patch = [
    "diff --git a/cmd/oap/main.go b/cmd/oap/main.go",
    "--- a/cmd/oap/main.go",
    "+++ b/cmd/oap/main.go",
    "@@ -1,2 +1,2 @@",
    "-old",
    "+new",
    " ctx",
  ].join("\n");
  const diff = engine.classifyDiff(patch);
  assert.equal(diff.files, 1);
  assert.equal(diff.hunks, 1);
  assert.equal(diff.added, 1);
  assert.equal(diff.removed, 1);
  assert.deepEqual(diff.tags, ["H", "H", "H", "@", "-", "+", " "]);

  assert.equal(engine.countMatches("Craft priority CRAFT craft", "craft"), 3);
  assert.equal(engine.countMatches("anything", ""), 0);
});

test("Fallback TS engine preserves semantics parity with WASM", () => {
  const fb = createFallbackEngine();
  assert.equal(fb.isWasmBacked, false);
  assert.equal(fb.stripAnsi("\x1b[31mERR\x1b[0m"), "ERR");
  assert.equal(fb.countMatches("One ONE one", "one"), 3);
  const diff = fb.classifyDiff("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b");
  assert.equal(diff.added, 1);
  assert.equal(diff.removed, 1);
  assert.equal(diff.hunks, 1);
});

test("streamRunEvents attaches Authorization bearer token and parses live SSE frames", async () => {
  const token = "oap-web-stream-token";
  const server = http.createServer((req, res) => {
    if (req.headers.authorization !== `Bearer ${token}`) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end('{"error":{"code":"unauthorized"}}');
      return;
    }
    assert.equal(req.headers.accept, "text/event-stream");
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
    });
    const ev1 = JSON.stringify({
      id: "ev-1",
      run_id: "run-1",
      seq: 1,
      type: "output.stdout",
      timestamp: "2026-12-14T00:00:00Z",
      summary: "first chunk",
    });
    const ev2 = JSON.stringify({
      id: "ev-2",
      run_id: "run-1",
      seq: 2,
      type: "steer",
      timestamp: "2026-12-14T00:00:01Z",
      summary: "live chunk",
    });
    res.write(`id: 1\nevent: oap-event\ndata: ${ev1.slice(0, 20)}`);
    setTimeout(() => {
      res.write(`${ev1.slice(20)}\n\nid: 2\nevent: oap-event\ndata: ${ev2}\n\n`);
      res.end();
    }, 20);
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    await assert.rejects(
      () => streamRunEvents("run-1", 0, undefined, () => {}, new AbortController().signal, baseUrl),
      /HTTP 401/,
    );

    const received = [];
    const ctrl = new AbortController();
    await streamRunEvents(
      "run-1",
      0,
      token,
      (ev) => {
        received.push(ev);
      },
      ctrl.signal,
      baseUrl,
    );
    assert.equal(received.length, 2);
    assert.equal(received[0].summary, "first chunk");
    assert.equal(received[1].summary, "live chunk");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("index.html includes sessionStorage bearer token form without query params", async () => {
  const htmlPath = path.resolve(__dirname, "../public/index.html");
  const html = await fs.readFile(htmlPath, "utf8");
  assert.match(html, /id="auth-form"/);
  assert.match(html, /id="token-input"[^>]*type="password"/);
  assert.match(html, /id="token-clear-btn"/);
});

test("selectRun ignores stale out-of-order responses when user switches runs quickly", async () => {
  const titleEl = { textContent: "" };
  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;

  const store = new Map([["oap_api_token", "tok-test"]]);
  globalThis.sessionStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };
  globalThis.window = {
    location: { pathname: "/", origin: "http://127.0.0.1" },
    history: { pushState: () => {} },
  };
  globalThis.document = {
    getElementById: (id) => (id === "active-run-title" ? titleEl : null),
  };

  let releaseSlowRun;
  const slowGate = new Promise((resolve) => {
    releaseSlowRun = resolve;
  });

  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("/events/stream")) {
      return {
        ok: false,
        status: 404,
        text: async () => "no stream",
        body: null,
      };
    }
    if (s.includes("/runs/run-slow") && !s.includes("/events") && !s.includes("/diff")) {
      await slowGate;
      return {
        ok: true,
        status: 200,
        json: async () => ({ id: "run-slow", mode: "craft", status: "succeeded", repo: "slow-repo" }),
      };
    }
    if (s.includes("/runs/run-fast") && !s.includes("/events") && !s.includes("/diff")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ id: "run-fast", mode: "chore", status: "running", repo: "fast-repo" }),
      };
    }
    if (s.includes("/diff")) {
      return { ok: true, status: 200, text: async () => "" };
    }
    return { ok: true, status: 200, json: async () => [] };
  };

  try {
    const pSlow = selectRun("run-slow");
    const pFast = selectRun("run-fast");
    await pFast;
    assert.equal(titleEl.textContent, "run-fast · chore · running (fast-repo)");
    releaseSlowRun();
    await pSlow;
    assert.equal(titleEl.textContent, "run-fast · chore · running (fast-repo)");
  } finally {
    await selectRun("");
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});
