import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
// In-memory fetches and stream reads settle through promises. For callbacks that
// return void, nextTurn() drains that work up to the next explicitly held response.
import { setImmediate as nextTurn } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import {
  cancelRun,
  createRuns,
  deleteSchedule,
  listAllPublicationsPage,
  listRunEvents,
  listRunsPage,
  logoutSession,
  resolveGate,
  setScheduleEnabled,
  setWorkerDraining,
  streamRunEvents,
  upsertSchedule,
} from "../../internal/ui/dist/assets/api.js";
import {
  getPendingPairInvite,
  init,
  parseCommandArgs,
  refreshAll,
  resetDashboardState,
  selectBenchmark,
  selectRun,
} from "../../internal/ui/dist/assets/app.js";
import {
  extractAndStripPairInviteFromLocation,
  loadPairWasm,
  PAIR_WASM_ASSET_PATH,
  PairReplayCursor,
  parsePairInviteFragment,
} from "../../internal/ui/dist/assets/pair.js";
import { createViewerTextEngine } from "../../internal/ui/dist/assets/text.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pathOf = (url) => String(url).split("?")[0];

test("Viewer text engine strips ANSI, classifies stateful diff hunks, and counts Unicode matches", () => {
  const engine = createViewerTextEngine();

  assert.equal(engine.stripAnsi("plain text"), "plain text");
  assert.equal(engine.stripAnsi("\x1b[32mPASS\x1b[0m \x1b]0;oap\x07unit"), "PASS unit");
  assert.equal(engine.stripAnsi("\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\"), "link");
  // C1 CSI and malformed CSI/OSC must not leave codes or swallow subsequent controls/lines.
  assert.equal(engine.stripAnsi("\u009b31mERR\u009b0m"), "ERR");
  assert.equal(engine.stripAnsi("a\x1b[31\nERROR"), "a\nERROR");
  assert.equal(engine.stripAnsi("a\x1b]0;unterminated\nERROR"), "a\nERROR");
  assert.equal(engine.stripAnsi("a\x1b]0;unterminated\x1b[32mOK\x1b[0m"), "aOK");

  const patch = [
    "diff --git a/cmd/oap/main.go b/cmd/oap/main.go",
    "--- a/cmd/oap/main.go",
    "+++ b/cmd/oap/main.go",
    "@@ -1,3 +1,3 @@",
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

  // Content lines beginning with "--- " or "+++ " inside hunks must stay deletions/additions.
  const markerPatch = [
    "diff --git a/note.md b/note.md",
    "--- a/note.md",
    "+++ b/note.md",
    "@@ -1,2 +1,2 @@",
    "--- old",
    "+++ new",
    " ctx",
  ].join("\n");
  const markerDiff = engine.classifyDiff(markerPatch);
  assert.equal(markerDiff.files, 1);
  assert.equal(markerDiff.hunks, 1);
  assert.equal(markerDiff.added, 1);
  assert.equal(markerDiff.removed, 1);
  assert.deepEqual(markerDiff.tags, ["H", "H", "H", "@", "-", "+", " "]);

  // Omitted hunk counts, "\ No newline" markers, and CRLF line endings.
  const shortHunk = "--- a/a\r\n+++ b/a\r\n@@ -1 +1 @@\r\n-old\r\n\\ No newline at end of file\r\n+new\r\n";
  const shortDiff = engine.classifyDiff(shortHunk);
  assert.equal(shortDiff.files, 1);
  assert.equal(shortDiff.added, 1);
  assert.equal(shortDiff.removed, 1);
  assert.deepEqual(shortDiff.tags, ["H", "H", "@", "-", " ", "+", " "]);

  // Multi-file plain diff -u counts paired ---/+++ headers as files.
  const multiPlain = [
    "--- a/one.txt",
    "+++ b/one.txt",
    "@@ -1 +1 @@",
    "-a",
    "+b",
    "--- a/two.txt",
    "+++ b/two.txt",
    "@@ -1 +1 @@",
    "--- x",
    "+++ y",
  ].join("\n");
  const multiDiff = engine.classifyDiff(multiPlain);
  assert.equal(multiDiff.files, 2);
  assert.equal(multiDiff.hunks, 2);
  assert.equal(multiDiff.added, 2);
  assert.equal(multiDiff.removed, 2);
  assert.deepEqual(multiDiff.tags, ["H", "H", "@", "-", "+", "H", "H", "@", "-", "+"]);

  // Malformed or overflowed @@ header must not count as a hunk or swallow subsequent plain headers.
  const badHunk = [
    "@@ not-a-hunk @@",
    "@@ -1,9999999999999999999999999999999 +1,1 @@",
    "--- a/x.txt",
    "+++ b/x.txt",
    "@@ -1 +1 @@",
    "-a",
    "+b",
  ].join("\n");
  const badDiff = engine.classifyDiff(badHunk);
  assert.equal(badDiff.hunks, 1);
  assert.equal(badDiff.files, 1);
  assert.deepEqual(badDiff.tags, [" ", " ", "H", "H", "@", "-", "+"]);

  // Unicode case-insensitive search (including Greek final sigma).
  assert.equal(engine.countMatches("Craft priority CRAFT craft", "craft"), 3);
  assert.equal(engine.countMatches("É café", "é"), 2);
  assert.equal(engine.countMatches("ΟΣ", "Σ"), 1);
  assert.equal(engine.matchesQuery("ΟΣ", "Σ"), true);
  assert.equal(engine.matchesQuery("É café", "é"), true);
  assert.equal(engine.countMatches("anything", ""), 0);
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

function installReadTimeoutSpy() {
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const timers = new Map();
  let scheduled = 0;
  globalThis.setTimeout = (fn, ms, ...args) => {
    if (ms !== 7000) {
      return origSetTimeout(fn, ms, ...args);
    }
    const id = Symbol();
    scheduled++;
    timers.set(id, () => fn(...args));
    return id;
  };
  globalThis.clearTimeout = (id) => {
    if (!timers.delete(id)) {
      origClearTimeout(id);
    }
  };
  return {
    pendingCount: () => timers.size,
    scheduledCount: () => scheduled,
    firePendingReadTimeouts() {
      const callbacks = [...timers.values()];
      timers.clear();
      for (const cb of callbacks) {
        cb();
      }
    },
    restore() {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    },
  };
}

test("listRunEvents renews the idle timeout for each non-empty chunk and clears it at EOF", async (t) => {
  const spy = installReadTimeoutSpy();
  t.after(spy.restore);
  const encoder = new TextEncoder();
  const chunks = ['[{"id":"c1","run_id":"r","seq":1,', '"type":"output.stdout","timestamp":"2026-12-21T14:00:00Z",', '"summary":"chunked-ok"}]'];
  let streamCtrl;
  const body = new ReadableStream({
    start(ctrl) { streamCtrl = ctrl; },
  });
  t.mock.method(globalThis, "fetch", async () => new Response(body));
  const eventsP = listRunEvents("r", 0, "tok");
  await nextTurn();
  assert.equal(spy.pendingCount(), 1, "expected 1 active idle timer while waiting for first chunk");
  for (const ch of chunks) {
    const prevCount = spy.scheduledCount();
    streamCtrl.enqueue(encoder.encode(ch));
    await nextTurn();
    assert.equal(spy.pendingCount(), 1, "prior idle timer must clear when next chunk arrives");
    assert.equal(spy.scheduledCount() > prevCount, true, "non-empty chunk must reset the 7s idle timer");
  }
  streamCtrl.close();
  const got = await eventsP;
  assert.equal(got.length, 1);
  assert.equal(got[0].summary, "chunked-ok");
  assert.equal(spy.pendingCount(), 0, "idle timer must clear after streaming read finishes");
});

test("listRunEvents aborts a stalled download even when empty chunks arrive", async (t) => {
  const spy = installReadTimeoutSpy();
  t.after(spy.restore);
  let stallCtrl;
  let abortedMidBody = false;
  let cancelled = false;
  const body = new ReadableStream({
    start(ctrl) { stallCtrl = ctrl; },
    cancel() { cancelled = true; },
  });
  t.mock.method(globalThis, "fetch", async (_url, { signal }) => {
    signal.addEventListener("abort", () => { abortedMidBody = true; }, { once: true });
    return new Response(body);
  });
  const stallP = listRunEvents("r", 0, "tok");
  await nextTurn();
  stallCtrl.enqueue(new TextEncoder().encode('[{"id":"c1"'));
  await nextTurn();
  assert.equal(spy.pendingCount(), 1);
  const beforeEmpty = spy.scheduledCount();
  stallCtrl.enqueue(new Uint8Array());
  await nextTurn();
  assert.equal(spy.scheduledCount(), beforeEmpty, "empty chunks must not extend the deadline");
  assert.equal(spy.pendingCount(), 1, "empty chunks must leave the current deadline active");
  spy.firePendingReadTimeouts();
  await assert.rejects(() => stallP, /request timed out after 7000ms/);
  assert.equal(abortedMidBody, true, "mid-body idle timeout must abort fetch signal");
  assert.equal(cancelled, true, "the stalled response body must be cancelled");
  assert.equal(spy.pendingCount(), 0, "all idle timers must clear after mid-body timeout");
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
    if (s.includes("stream=1")) {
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
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});

test("selectBenchmark ignores stale responses, inspects source_run_id, and clears on reset", async () => {
  const makeNode = (tag) => {
    const node = {
      tagName: tag,
      className: "",
      textContent: "",
      type: "",
      children: [],
      listeners: new Map(),
      appendChild(child) {
        if (child && child.isFragment) {
          this.children.push(...child.children);
        } else {
          this.children.push(child);
        }
        return child;
      },
      replaceChildren() {
        this.children = [];
      },
      addEventListener(type, fn) {
        this.listeners.set(type, fn);
      },
      setAttribute() {},
    };
    return node;
  };

  const elements = new Map([
    ["bench-title", makeNode("h2")],
    ["bench-summary", makeNode("span")],
    ["bench-compare", makeNode("div")],
    ["active-run-title", makeNode("h1")],
    ["status-notice", makeNode("div")],
  ]);

  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;

  const store = new Map([["oap_api_token", "tok-bench"]]);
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
    getElementById: (id) => elements.get(id) ?? null,
    createElement: (tag) => makeNode(tag),
    createDocumentFragment: () => ({ isFragment: true, children: [], appendChild(c) { this.children.push(c); } }),
  };

  let releaseSlowBench;
  const slowGate = new Promise((resolve) => {
    releaseSlowBench = resolve;
  });
  const requestedURLs = [];

  globalThis.fetch = async (url) => {
    const s = String(url);
    requestedURLs.push(s);
    if (s.includes("stream=1")) {
      return { ok: false, status: 404, text: async () => "no stream", body: null };
    }
    if (s.includes("/diff")) {
      return { ok: true, status: 200, text: async () => "+added\n" };
    }
    if (s.includes("/benchmarks/bench-slow")) {
      await slowGate;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          id: "bench-slow",
          source_run_id: "src-slow",
          repo: "repo-slow",
          base_commit: "aaaaaaaaaaaa",
          created_at: "2026-12-15T00:00:00Z",
          overall_verdict: "FAIL",
          variants: [{ variant: "slow-a", run_id: "bench-slow-v0", harness: "exec", status: "failed", exit_code: 1, duration_ms: 10, diff_bytes: 0, verdict: "FAIL" }],
        }),
      };
    }
    if (s.includes("/benchmarks/bench-fast")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          id: "bench-fast",
          source_run_id: "src-fast",
          repo: "repo-fast",
          base_commit: "bbbbbbbbbbbb",
          created_at: "2026-12-15T00:00:00Z",
          overall_verdict: "PASS",
          variants: [
            {
              variant: "fast-a",
              run_id: "bench-fast-v0",
              harness: "exec",
              status: "succeeded",
              exit_code: 0,
              duration_ms: 5,
              diff_bytes: 12,
              usage: { requests: 1, input_tokens: 120, output_tokens: 45, estimated_usd: 0.001, last_model: "mock-model" },
              verdict: "PASS",
            },
          ],
        }),
      };
    }
    if (s.includes("/runs/src-fast") && !s.includes("/events") && !s.includes("/diff")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ id: "src-fast", mode: "craft", status: "succeeded", repo: "repo-fast" }),
      };
    }
    return { ok: true, status: 200, json: async () => [] };
  };

  try {
    const pSlow = selectBenchmark("bench-slow");
    const pFast = selectBenchmark("bench-fast");
    await pFast;
    assert.equal(elements.get("bench-title").textContent, "A/B Benchmark bench-fast");
    releaseSlowBench();
    await pSlow;
    assert.equal(elements.get("bench-title").textContent, "A/B Benchmark bench-fast");

    const card = elements.get("bench-compare").children[0];
    const cardText = card.children
      .flatMap((c) => [c.textContent, ...(c.children ?? []).map((n) => n.textContent)])
      .join(" | ");
    assert.match(cardText, /120 in \/ 45 out tok/);
    assert.match(cardText, /\+added/);
    assert.ok(requestedURLs.some((u) => u === "/api/v1/benchmarks/bench-fast/variants/fast-a/diff"));
    assert.ok(!requestedURLs.some((u) => u.includes("/runs/bench-fast-v0/diff")));
    const actions = card.children[card.children.length - 1];
    const inspectBtn = actions.children[0];
    assert.equal(inspectBtn.textContent, "Inspect Source (src-fast)");
    inspectBtn.listeners.get("click")();
    await nextTurn();
    assert.equal(elements.get("active-run-title").textContent, "src-fast · craft · succeeded (repo-fast)");
    assert.ok(requestedURLs.some((u) => u.includes("/runs/src-fast")));
    assert.ok(!requestedURLs.some((u) => u.endsWith("/runs/bench-fast-v0")));

    resetDashboardState();
    assert.equal(elements.get("bench-title").textContent, "A/B Benchmarks");
    assert.equal(elements.get("bench-compare").children.length, 0);
    assert.equal(elements.get("active-run-title").textContent, "Select a run");

    // Non-404 diff fetch failure must render an explicit error notice instead of "No diff recorded".
    globalThis.fetch = async (url) => {
      const s = String(url);
      if (s.includes("/api/v1/benchmarks/bench-err/variants/v-err/diff")) {
        return { ok: false, status: 500, text: async () => "internal error" };
      }
      if (s.includes("/api/v1/benchmarks/bench-err")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "bench-err",
            source_run_id: "src-err",
            base_commit: "1234567890ab",
            overall_verdict: "PASS",
            variants: [{ variant: "v-err", run_id: "bench-err-v0", harness: "exec", status: "succeeded", exit_code: 0, duration_ms: 5, diff_bytes: 12, verdict: "PASS" }],
          }),
        };
      }
      return { ok: true, status: 200, json: async () => [] };
    };
    await selectBenchmark("bench-err");
    const errCard = elements.get("bench-compare").children[0];
    const errCardText = errCard.children
      .flatMap((c) => [c.textContent, ...(c.children ?? []).map((n) => n.textContent)])
      .join(" | ");
    assert.match(errCardText, /Failed to load variant diff/);
    assert.doesNotMatch(errCardText, /No diff recorded/);
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});

test("resolveGate and logoutSession attach X-OAP-CSRF header with same-origin credentials", async () => {
  const origFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return { ok: true, status: 200, json: async () => ({ ok: true, id: "gate-1", decision: "approved" }) };
  };

  try {
    await resolveGate("gate-1", "approve", "alice", "looks good", "", "csrf-abc-123");
    await logoutSession("csrf-abc-123", "");
    assert.equal(calls.length, 2);

    assert.equal(calls[0].url, "/api/v1/gates/gate-1/approve");
    assert.equal(calls[0].init.method, "POST");
    assert.equal(calls[0].init.credentials, "same-origin");
    assert.equal(calls[0].init.headers.get("X-OAP-CSRF"), "csrf-abc-123");
    assert.equal(calls[0].init.headers.get("Authorization"), null);

    assert.equal(calls[1].url, "/auth/logout");
    assert.equal(calls[1].init.method, "POST");
    assert.equal(calls[1].init.credentials, "same-origin");
    assert.equal(calls[1].init.headers.get("X-OAP-CSRF"), "csrf-abc-123");
  } finally {
    globalThis.fetch = origFetch;
  }
});

function deferredResponse() {
  let release;
  let requested = false;
  const response = new Promise((resolve) => { release = resolve; });
  return {
    hold() {
      requested = true;
      return response;
    },
    async assertRequested() {
      await nextTurn();
      assert.ok(requested, "expected an in-flight request before changing viewer state");
    },
    release,
  };
}

test("refreshAll drops stale pre-logout responses and stale 401 rejections after sign-in", async () => {
  const makeNode = (tag) => ({
    tagName: tag,
    className: "",
    textContent: "",
    type: "",
    hidden: false,
    children: [],
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    replaceChildren() {
      this.children = [];
    },
    addEventListener() {},
    setAttribute() {},
  });

  const elements = new Map([
    ["run-list", makeNode("div")],
    ["bench-list", makeNode("div")],
    ["queue-pill", makeNode("span")],
    ["meat-proxy-pill", makeNode("span")],
    ["active-run-title", makeNode("h1")],
    ["status-notice", makeNode("div")],
    ["oidc-auth-bar", makeNode("div")],
    ["oidc-user-pill", makeNode("span")],
    ["oidc-login-link", makeNode("a")],
    ["oidc-logout-btn", makeNode("button")],
    ["auth-form", makeNode("form")],
  ]);

  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;

  const store = new Map([["oap_api_token", "tok-initial"]]);
  globalThis.sessionStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };
  let pushedPaths = [];
  globalThis.window = {
    location: { pathname: "/", origin: "http://127.0.0.1" },
    history: {
      pushState: (_s, _t, p) => {
        pushedPaths.push(p);
        globalThis.window.location.pathname = p;
      },
    },
  };
  globalThis.document = {
    getElementById: (id) => elements.get(id) ?? null,
    createElement: (tag) => makeNode(tag),
  };

  const staleRuns = deferredResponse();
  const stale401 = deferredResponse();
  let mode = "slow-authed";

  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("stream=1")) {
      return { ok: false, status: 404, text: async () => "no stream", body: null };
    }
    if (s.includes("/api/v1/auth/me")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ authenticated: mode !== "slow-401", auth_method: mode === "slow-401" ? "none" : "bearer", oidc_login_enabled: false }),
      };
    }
    if (mode === "slow-authed" && s.includes("/api/v1/runs?")) {
      await staleRuns.hold();
      return { ok: true, status: 200, json: async () => [{ id: "run-stale", mode: "craft", status: "succeeded", repo: "r" }] };
    }
    if (mode === "slow-401" && s.includes("/api/v1/health")) {
      await stale401.hold();
      return { ok: false, status: 401, json: async () => ({ error: "unauthorized" }) };
    }
    if (s.includes("/api/v1/health")) {
      return { ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 1, chore_queued: 0 }, workers_online: 1 }) };
    }
    if (s.includes("/api/v1/gates/stats")) {
      return { ok: true, status: 200, json: async () => ({ total: 0, pending: 0, approved: 0, rejected: 0, by_kind: {}, meat_proxy_count: 0, meat_proxy_ratio: 0 }) };
    }
    if (s.includes("/api/v1/runs?")) {
      return { ok: true, status: 200, json: async () => [{ id: "run-fresh", mode: "craft", status: "succeeded", repo: "fresh-repo" }] };
    }
    if (s.includes("/api/v1/runs/run-fresh") && !s.includes("/events") && !s.includes("/diff")) {
      return { ok: true, status: 200, json: async () => ({ id: "run-fresh", mode: "craft", status: "succeeded", repo: "fresh-repo" }) };
    }
    if (s.includes("/diff")) {
      return { ok: true, status: 200, text: async () => "" };
    }
    return { ok: true, status: 200, json: async () => [] };
  };

  try {
    // 1. In-flight refreshAll resolving after resetDashboardState must NOT repopulate DOM or push /runs/...
    const pStale = refreshAll(true);
    await staleRuns.assertRequested();
    resetDashboardState();
    pushedPaths = [];
    staleRuns.release();
    await pStale;
    assert.equal(elements.get("run-list").children.length, 0);
    assert.equal(elements.get("active-run-title").textContent, "Select a run");
    assert.equal(pushedPaths.length, 0);

    // 2. Stale 401 refreshAll rejecting after a newer authenticated refreshAll succeeds must NOT wipe the dashboard.
    mode = "slow-401";
    const pSlow401 = refreshAll(true);
    await stale401.assertRequested();
    mode = "fast-authed";
    await refreshAll(true);
    assert.equal(elements.get("active-run-title").textContent, "run-fresh · craft · succeeded (fresh-repo)");
    stale401.release();
    await pSlow401;
    assert.equal(elements.get("active-run-title").textContent, "run-fresh · craft · succeeded (fresh-repo)");
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});

test("renderGates surfaces bound publish intent metadata on gate cards", async () => {
  const makeNode = (tag) => ({
    tagName: tag,
    className: "",
    textContent: "",
    type: "",
    value: "",
    children: [],
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    replaceChildren() {
      this.children = [];
    },
    addEventListener() {},
    setAttribute() {},
  });

  const elements = new Map([
    ["run-list", makeNode("div")],
    ["gates-list", makeNode("div")],
    ["active-run-title", makeNode("h1")],
    ["status-notice", makeNode("div")],
    ["worker-list", makeNode("div")],
    ["bench-list", makeNode("div")],
  ]);

  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;

  const store = new Map([["oap_api_token", "tok-intent"]]);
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
    getElementById: (id) => elements.get(id) ?? null,
    createElement: (tag) => makeNode(tag),
    createDocumentFragment: () => ({ children: [], appendChild(c) { this.children.push(c); } }),
  };
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("/api/v1/auth/me")) {
      return { ok: true, status: 200, json: async () => ({ authenticated: true, auth_method: "bearer", oidc_login_enabled: false }) };
    }
    if (s.includes("/api/v1/health")) {
      return { ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 0, chore_queued: 0 }, workers_online: 0 }) };
    }
    if (s.includes("/api/v1/runs?")) {
      return { ok: true, status: 200, json: async () => [{ id: "run-pub-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-16T00:00:00Z", updated_at: "2026-12-16T00:00:00Z" }] };
    }
    if (s.endsWith("/api/v1/runs/run-pub-1")) {
      return { ok: true, status: 200, json: async () => ({ id: "run-pub-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-16T00:00:00Z", updated_at: "2026-12-16T00:00:00Z" }) };
    }
    if (s.endsWith("/api/v1/runs/run-pub-1/diff")) {
      return { ok: false, status: 404, text: async () => "" };
    }
    if (s.includes("/api/v1/gates/stats")) {
      return { ok: true, status: 200, json: async () => ({ total: 1, pending: 1, approved: 0, rejected: 0, by_kind: {}, meat_proxy_count: 0, meat_proxy_ratio: 0 }) };
    }
    if (s.includes("/api/v1/gates")) {
      return {
        ok: true,
        status: 200,
        json: async () => [
          {
            id: "gate-pub-intent",
            run_id: "run-pub-1",
            kind: "accountability",
            decision: "pending",
            assignee: "matt",
            reason: "approve publish",
            created_at: "2026-12-16T00:00:00Z",
            metadata: {
              action: "publish",
              intent_digest: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
              base_commit: "1234567890abcdef",
              patch_sha256: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
              head_branch: "oap/run-pub-1",
              base_branch: "main",
              canonical_target: "mattpjohnston/open-agent-platform",
            },
          },
        ],
      };
    }
    return { ok: true, status: 200, json: async () => [] };
  };

  try {
    await refreshAll(true);
    const gateCards = elements.get("gates-list").children;
    assert.equal(gateCards.length, 1);
    const allText = gateCards[0].children
      .flatMap((c) => [c.textContent, ...(c.children ?? []).map((n) => n.textContent)])
      .join(" | ");
    assert.match(allText, /accountability · publish/);
    assert.match(allText, /Intent: abcdef012345/);
    assert.match(allText, /Branch: oap\/run-pub-1 -> main/);
    assert.match(allText, /Base: 12345678/);
    assert.match(allText, /Target: mattpjohnston\/open-agent-platform/);
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});

test("OIDC logout button preserves CSRF token and Sign Out button on HTTP 500 for retry", async () => {
  const makeNode = (tag) => ({
    tagName: tag,
    className: "",
    textContent: "",
    type: "",
    value: "",
    hidden: false,
    children: [],
    listeners: new Map(),
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    replaceChildren() {
      this.children = [];
    },
    addEventListener(ev, fn) {
      this.listeners.set(ev, fn);
    },
    setAttribute() {},
  });

  const elements = new Map([
    ["run-list", makeNode("div")],
    ["gates-list", makeNode("div")],
    ["active-run-title", makeNode("h1")],
    ["status-notice", makeNode("div")],
    ["worker-list", makeNode("div")],
    ["bench-list", makeNode("div")],
    ["oidc-auth-bar", makeNode("div")],
    ["oidc-user-pill", makeNode("span")],
    ["oidc-login-link", makeNode("a")],
    ["oidc-logout-btn", makeNode("button")],
    ["auth-form", makeNode("form")],
    ["diff-stats", makeNode("span")],
    ["diff-view", makeNode("div")],
    ["transcript-view", makeNode("div")],
    ["search-matches", makeNode("span")],
  ]);

  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;

  const store = new Map();
  globalThis.sessionStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };
  globalThis.window = {
    location: { pathname: "/", origin: "http://127.0.0.1", href: "http://127.0.0.1/" },
    history: { pushState: () => {} },
    addEventListener: () => {},
  };
  globalThis.document = {
    getElementById: (id) => elements.get(id) ?? null,
    createElement: (tag) => makeNode(tag),
    createDocumentFragment: () => ({ children: [], appendChild(c) { this.children.push(c); } }),
  };

  let logoutAttempts = 0;
  const logoutCSRFs = [];
  let signedOut = false;

  globalThis.fetch = async (url, initOpts) => {
    const s = String(url);
    if (s.includes("/api/v1/auth/me")) {
      if (signedOut) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ authenticated: false, oidc_login_enabled: true }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          auth_method: "session",
          subject: "alice@example.com",
          csrf_token: "csrf-live-retry-token",
          oidc_login_enabled: true,
        }),
      };
    }
    if (s.includes("/auth/logout")) {
      logoutAttempts++;
      logoutCSRFs.push(initOpts?.headers?.get?.("X-OAP-CSRF") ?? "");
      if (logoutAttempts === 1) {
        return { ok: false, status: 500, text: async () => "store unavailable" };
      }
      signedOut = true;
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    if (s.includes("/api/v1/health")) {
      return { ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 0, chore_queued: 0 }, workers_online: 0 }) };
    }
    if (s.includes("/api/v1/gates/stats")) {
      return { ok: true, status: 200, json: async () => ({ total: 0, pending: 0, approved: 0, rejected: 0, by_kind: {}, meat_proxy_count: 0, meat_proxy_ratio: 0 }) };
    }
    return { ok: true, status: 200, json: async () => [] };
  };

  try {
    await init();
    const logoutBtn = elements.get("oidc-logout-btn");
    assert.equal(logoutBtn.hidden, false);
    const clickHandler = logoutBtn.listeners.get("click");
    assert.equal(typeof clickHandler, "function");

    // First click returns HTTP 500: must preserve CSRF token and keep Sign Out button visible!
    await clickHandler();
    assert.equal(logoutAttempts, 1);
    assert.equal(logoutCSRFs[0], "csrf-live-retry-token");
    assert.equal(logoutBtn.hidden, false);
    assert.match(elements.get("status-notice").textContent, /Sign out failed/);

    // Second click retries with the preserved CSRF token and signs out cleanly!
    await clickHandler();
    assert.equal(logoutAttempts, 2);
    assert.equal(logoutCSRFs[1], "csrf-live-retry-token");
    assert.equal(logoutBtn.hidden, true);
    assert.equal(elements.get("status-notice").textContent, "Signed out cleanly");
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});

test("Web UI Cancel button attaches X-OAP-CSRF and publications panel renders safe links & reconciliation hints", async () => {
  const makeNode = (tag) => ({
    tagName: tag,
    className: "",
    textContent: "",
    type: "",
    value: "",
    href: "",
    target: "",
    rel: "",
    hidden: false,
    disabled: false,
    attrs: new Map(),
    children: [],
    listeners: new Map(),
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    replaceChildren() {
      this.children = [];
    },
    addEventListener(ev, fn) {
      this.listeners.set(ev, fn);
    },
    setAttribute(k, v) {
      this.attrs.set(k, v);
    },
  });

  const elements = new Map([
    ["run-list", makeNode("div")],
    ["gates-list", makeNode("div")],
    ["publications-list", makeNode("div")],
    ["active-run-title", makeNode("h1")],
    ["status-notice", makeNode("div")],
    ["bench-list", makeNode("div")],
    ["cancel-run-btn", makeNode("button")],
    ["oidc-auth-bar", makeNode("div")],
    ["oidc-user-pill", makeNode("span")],
    ["oidc-login-link", makeNode("a")],
    ["oidc-logout-btn", makeNode("button")],
    ["auth-form", makeNode("form")],
    ["diff-stats", makeNode("span")],
    ["diff-view", makeNode("div")],
    ["transcript-view", makeNode("div")],
    ["search-matches", makeNode("span")],
  ]);

  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;

  const store = new Map();
  globalThis.sessionStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };
  globalThis.window = {
    location: { pathname: "/", origin: "http://127.0.0.1", href: "http://127.0.0.1/" },
    history: { pushState: () => {} },
    addEventListener: () => {},
  };
  globalThis.document = {
    getElementById: (id) => elements.get(id) ?? null,
    createElement: (tag) => makeNode(tag),
    createDocumentFragment: () => ({ children: [], appendChild(c) { this.children.push(c); } }),
  };

  let runStatus = "running";
  const cancelCalls = [];

  globalThis.fetch = async (url, initOpts) => {
    const s = String(url);
    if (s.includes("stream=1")) {
      return {
        ok: true,
        status: 200,
        body: new ReadableStream({
          start(ctrl) {
            initOpts?.signal?.addEventListener?.("abort", () => {
              try { ctrl.close(); } catch {}
            }, { once: true });
          },
        }),
      };
    }
    if (s.includes("/api/v1/auth/me")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          auth_method: "session",
          subject: "matt@local",
          csrf_token: "csrf-cancel-test",
          oidc_login_enabled: true,
        }),
      };
    }
    if (s.includes("/api/v1/health")) {
      return { ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 0, chore_queued: 0 }, workers_online: 1 }) };
    }
    if (s.includes("/api/v1/gates/stats")) {
      return { ok: true, status: 200, json: async () => ({ total: 0, pending: 0, approved: 0, rejected: 0, by_kind: {}, meat_proxy_count: 0, meat_proxy_ratio: 0 }) };
    }
    if (s.includes("/api/v1/runs?")) {
      return { ok: true, status: 200, json: async () => [{ id: "run-live-1", mode: "craft", status: runStatus, repo: "demo" }] };
    }
    if (s.endsWith("/api/v1/runs/run-live-1/cancel")) {
      cancelCalls.push({ method: initOpts?.method, csrf: initOpts?.headers?.get?.("X-OAP-CSRF") ?? "" });
      runStatus = "cancelled";
      return { ok: true, status: 200, json: async () => ({ id: "run-live-1", mode: "craft", status: "cancelled", repo: "demo" }) };
    }
    if (pathOf(s).endsWith("/api/v1/runs/run-live-1/publications")) {
      return {
        ok: true,
        status: 200,
        json: async () => [
          {
            id: "pub-1",
            run_id: "run-live-1",
            mode: "craft",
            publisher: "github",
            repo: "org/repo",
            remote: "https://github.com/org/repo.git",
            head_branch: "oap/run-live-1",
            base_branch: "main",
            base_commit: "11111111aaaa",
            commit_sha: "22222222bbbb",
            intent_digest: "abcdef1234567890",
            state: "published",
            pr_id: "#42",
            pr_url: "https://github.com/org/repo/pull/42",
            pr_draft: true,
            draft: true,
            created_at: "2026-12-18T00:00:00Z",
            updated_at: "2026-12-18T00:00:01Z",
          },
          {
            id: "pub-2",
            run_id: "run-live-1",
            mode: "craft",
            publisher: "git-local",
            repo: "org/repo",
            remote: "/tmp/bare.git",
            head_branch: "oap/run-live-1",
            base_branch: "main",
            base_commit: "11111111aaaa",
            intent_digest: "fedcba0987654321",
            state: "reconciliation_required",
            pr_url: "javascript:alert(1)",
            last_error: "push_ambiguous",
            created_at: "2026-12-18T00:00:00Z",
            updated_at: "2026-12-18T00:00:01Z",
          },
          {
            id: "pub-3",
            run_id: "run-live-1",
            mode: "craft",
            publisher: "git-local",
            repo: "org/repo",
            remote: "/tmp/bare.git",
            head_branch: "oap/run-live-1",
            base_branch: "main",
            base_commit: "11111111aaaa",
            intent_digest: "0011223344556677",
            state: "prepared",
            created_at: "2026-12-18T00:00:00Z",
            updated_at: "2026-12-18T00:00:01Z",
          },
        ],
      };
    }
    if (s.endsWith("/api/v1/runs/run-live-1")) {
      return { ok: true, status: 200, json: async () => ({ id: "run-live-1", mode: "craft", status: runStatus, repo: "demo" }) };
    }
    if (pathOf(s).endsWith("/api/v1/runs/run-pub-err/publications")) {
      return { ok: false, status: 500, text: async () => "db error" };
    }
    if (s.endsWith("/api/v1/runs/run-pub-err")) {
      return { ok: true, status: 200, json: async () => ({ id: "run-pub-err", mode: "craft", status: "succeeded", repo: "demo" }) };
    }
    if (s.includes("/diff")) {
      return { ok: true, status: 200, text: async () => "" };
    }
    return { ok: true, status: 200, json: async () => [] };
  };

  try {
    await init();
    const cancelBtn = elements.get("cancel-run-btn");
    assert.equal(cancelBtn.hidden, false);
    assert.equal(cancelBtn.disabled, false);

    // Publications panel renders safe https anchor for pub-1, last_error & resume hint for pub-2, and resume hint for prepared pub-3.
    const pubCards = elements.get("publications-list").children;
    assert.equal(pubCards.length, 3);
    const anchors1 = pubCards[0].children.filter((c) => c.tagName === "a");
    assert.equal(anchors1.length, 1);
    assert.equal(anchors1[0].href, "https://github.com/org/repo/pull/42");

    const anchors2 = pubCards[1].children.filter((c) => c.tagName === "a");
    assert.equal(anchors2.length, 0, "unsafe javascript: URL must never render as anchor");
    const pub2Text = pubCards[1].children.map((c) => c.textContent).join(" | ");
    assert.match(pub2Text, /oap publish resume --publication pub-2/);
    assert.match(pub2Text, /push_ambiguous/);
    const pub3Text = pubCards[2].children.map((c) => c.textContent).join(" | ");
    assert.match(pub3Text, /oap publish resume --publication pub-3/);

    // Switching to another run immediately disables/hides Cancel before responses resolve,
    // and non-404 publications fetch failure renders an explicit error notice.
    const switchPromise = selectRun("run-pub-err", false);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    await switchPromise;
    const errText = elements.get("publications-list").children.map((c) => c.textContent).join(" | ");
    assert.match(errText, /Failed to load publications/);

    // Switch back to running run-live-1 and click Cancel -> sends POST with X-OAP-CSRF and hides button once cancelled.
    await selectRun("run-live-1", false);
    await cancelBtn.listeners.get("click")();
    assert.equal(cancelCalls.length, 1);
    assert.equal(cancelCalls[0].method, "POST");
    assert.equal(cancelCalls[0].csrf, "csrf-cancel-test");
    assert.equal(cancelBtn.hidden, true);
    assert.match(elements.get("status-notice").textContent, /Cancelled run run-live-1/);

    // Direct API helper test including 202 Accepted cancellation-requested detection.
    const prevFetch = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      cancelCalls.push({ method: initOpts?.method, csrf: initOpts?.headers?.get?.("X-OAP-CSRF") ?? "" });
      return { ok: true, status: 202, json: async () => ({ status: "running", cancel_requested: true }) };
    };
    const res202 = await cancelRun("run-live-1", "tok-1", "csrf-direct");
    globalThis.fetch = prevFetch;
    assert.equal(cancelCalls.length, 2);
    assert.equal(cancelCalls[1].csrf, "csrf-direct");
    assert.equal(res202.cancel_requested, true);

    // Completion-versus-cancellation race: clicking Cancel when run already succeeded (HTTP 200)
    // must report that the run already finished instead of claiming "Cancellation requested".
    resetDashboardState();
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-live-1", false);
    assert.equal(cancelBtn.hidden, false);
    const prevFetchRace = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-live-1/cancel")) {
        runStatus = "succeeded";
        return { ok: true, status: 200, json: async () => ({ id: "run-live-1", mode: "craft", status: "succeeded", repo: "demo" }) };
      }
      return prevFetchRace(url, initOpts);
    };
    await cancelBtn.listeners.get("click")();
    globalThis.fetch = prevFetchRace;
    assert.match(elements.get("status-notice").textContent, /already finished \(succeeded\)/);
    assert.doesNotMatch(elements.get("status-notice").textContent, /Cancellation requested/);
    assert.equal(cancelBtn.hidden, true);

    // Terminal SSE event updates displayed run status and hides Cancel button automatically.
    resetDashboardState();
    runStatus = "running";
    await refreshAll(false);
    const prevFetchSSE = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/events?stream=1")) {
        runStatus = "succeeded";
        const enc = new TextEncoder();
        const chunk = enc.encode(
          'id: 1\nevent: oap-event\ndata: {"seq":1,"type":"run.succeeded","summary":"done"}\n\n',
        );
        let sent = false;
        return {
          ok: true,
          status: 200,
          body: {
            getReader: () => ({
              read: async () => {
                if (!sent) {
                  sent = true;
                  return { done: false, value: chunk };
                }
                return { done: true, value: undefined };
              },
              cancel: async () => {},
            }),
          },
        };
      }
      return prevFetchSSE(url, initOpts);
    };
    await selectRun("run-live-1", false);
    await nextTurn();
    globalThis.fetch = prevFetchSSE;
    assert.equal(cancelBtn.hidden, true);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);

    // Blocked run with HTTP 403 diff endpoint must still render transcript, title, gates, and blocked-diff notice.
    const prevFetchBlocked = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-blocked-1")) {
        return { ok: true, status: 200, json: async () => ({ id: "run-blocked-1", mode: "craft", status: "blocked", repo: "demo" }) };
      }
      if (s.includes("/api/v1/runs/run-blocked-1/events")) {
        return { ok: true, status: 200, json: async () => [{ seq: 1, type: "security.blocked", summary: "blocked by policy" }] };
      }
      if (s.endsWith("/api/v1/runs/run-blocked-1/diff")) {
        return { ok: false, status: 403, text: async () => "diff blocked" };
      }
      if (pathOf(s).endsWith("/api/v1/runs/run-blocked-1/publications")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      return prevFetchBlocked(url, initOpts);
    };
    await selectRun("run-blocked-1", false);
    globalThis.fetch = prevFetchBlocked;
    assert.match(elements.get("active-run-title").textContent, /run-blocked-1.*blocked/);
    assert.equal(cancelBtn.hidden, true);
    assert.match(elements.get("diff-stats").textContent, /Diff blocked by host security guard/);
    assert.equal(elements.get("search-matches").textContent, "1 events");

    resetDashboardState();
    assert.equal(elements.get("publications-list").children.length, 0);
    assert.equal(cancelBtn.hidden, true);
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});

test("M9 styles enforce [hidden], gate Steer/Cancel/Approve by status and viewer role, and render fleet panels", async (t) => {
  const css = await fs.readFile(path.resolve(__dirname, "../public/styles.css"), "utf8");
  assert.match(css, /\[hidden\]\s*\{\s*display:\s*none\s*!important;\s*\}/);
  const html = await fs.readFile(path.resolve(__dirname, "../public/index.html"), "utf8");
  assert.match(html, /<form id="steer-form"[^>]*\bhidden\b/);
  assert.match(html, /<input id="steer-input"[^>]*\bdisabled\b/);
  assert.match(html, /<button type="submit"[^>]*\bdisabled\b[^>]*>Send Steer<\/button>/);

  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;

  const makeEl = (tag) => {
    const node = {
      tagName: tag.toUpperCase(),
      className: "",
      textContent: "",
      hidden: false,
      disabled: false,
      placeholder: "",
      value: "",
      children: [],
      listeners: new Map(),
      attrs: new Map(),
      addEventListener(ev, fn) {
        this.listeners.set(ev, fn);
      },
      setAttribute(k, v) {
        this.attrs.set(k, v);
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        this.children = [...nodes];
      },
      querySelector() {
        return null;
      },
    };
    return node;
  };

  const steerSubmit = makeEl("button");
  const steerForm = makeEl("form");
  steerForm.querySelector = (sel) => (sel === 'button[type="submit"]' ? steerSubmit : null);
  const steerInput = makeEl("input");
  const cancelBtn = makeEl("button");
  const pubToggle = makeEl("button");
  const ids = [
    "active-run-title",
    "status-notice",
    "queue-pill",
    "meat-proxy-pill",
    "run-list",
    "bench-list",
    "bench-title",
    "bench-summary",
    "bench-compare",
    "transcript-view",
    "search-input",
    "search-matches",
    "diff-view",
    "diff-stats",
    "gates-list",
    "publications-list",
    "workers-list",
    "schedules-list",
    "oidc-auth-bar",
    "oidc-user-pill",
    "oidc-login-link",
    "oidc-logout-btn",
    "auth-form",
  ];
  const elements = new Map(ids.map((id) => [id, makeEl("div")]));
  elements.set("steer-form", steerForm);
  elements.set("steer-input", steerInput);
  elements.set("token-input", makeEl("input"));
  elements.set("cancel-run-btn", cancelBtn);
  elements.set("pub-scope-toggle", pubToggle);

  let role = "operator";
  let runStatus = "running";
  const sessionKV = new Map([["oap_api_token", "tok-m9"]]);
  globalThis.sessionStorage = {
    getItem: (k) => sessionKV.get(k) ?? null,
    setItem: (k, v) => { sessionKV.set(k, v); },
    removeItem: (k) => { sessionKV.delete(k); },
  };
  const winListeners = new Map();
  globalThis.window = {
    location: { pathname: "/", origin: "http://127.0.0.1", href: "http://127.0.0.1/" },
    history: { pushState: () => {} },
    addEventListener: (ev, fn) => { winListeners.set(ev, fn); },
  };
  globalThis.document = {
    getElementById: (id) => elements.get(id) ?? null,
    createElement: (tag) => makeEl(tag),
    createDocumentFragment: () => makeEl("fragment"),
  };
  globalThis.fetch = async (url, initOpts) => {
    const s = String(url);
    if (s.includes("/api/v1/auth/me")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          auth_method: "bearer",
          oidc_login_enabled: false,
          subject: "alice@example.com",
          role,
        }),
      };
    }
    if (s.includes("/api/v1/health")) {
      return { ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 1, chore_queued: 0 }, workers_online: 1 }) };
    }
    if (s.endsWith("/api/v1/workers")) {
      return {
        ok: true,
        status: 200,
        json: async () => [
          {
            id: "wrk-gpu-1",
            labels: { gpu: "true" },
            status: "online",
            active_runs: 1,
            max_concurrent: 2,
            connected_at: "2026-12-19T00:00:00Z",
            last_heartbeat_at: "2026-12-19T00:01:00Z",
          },
        ],
      };
    }
    if (s.endsWith("/api/v1/schedules")) {
      return {
        ok: true,
        status: 200,
        json: async () => [
          {
            id: "sched-nightly",
            cron: "0 3 * * *",
            repos: ["org/repo"],
            mode: "chore",
            harness: "exec",
            command: ["echo", "ok"],
            enabled: true,
            last_run_at: "2026-12-19T03:00:00Z",
            created_at: "2026-12-18T00:00:00Z",
          },
        ],
      };
    }
    if (s.includes("/api/v1/gates/stats")) {
      return { ok: true, status: 200, json: async () => ({ total: 1, pending: 1, approved: 0, rejected: 0, by_kind: { taste: 1 }, meat_proxy_count: 0, meat_proxy_ratio: 0 }) };
    }
    if (s.includes("/api/v1/gates")) {
      return {
        ok: true,
        status: 200,
        json: async () => [{ id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "review", created_at: "2026-12-19T00:00:00Z" }],
      };
    }
    if (s.includes("/api/v1/benchmarks")) {
      if (s.includes("/variants/")) {
        return { ok: false, status: 404, text: async () => "" };
      }
      const rep = {
        id: "bench-m9-1",
        source_run_id: "run-m9-1",
        repo: "org/repo",
        base_commit: "abc1234567890",
        created_at: "2026-12-19T00:00:00Z",
        overall_verdict: "AMBIGUOUS",
        variants: [{ variant: "arm-a", run_id: "run-m9-1", harness: "exec", status: "succeeded", exit_code: 0, duration_ms: 10, diff_bytes: 0, verdict: "AMBIGUOUS", gate_id: "gate-1" }],
      };
      if (s.endsWith("/api/v1/benchmarks/bench-m9-1")) {
        return { ok: true, status: 200, json: async () => rep };
      }
      return { ok: true, status: 200, json: async () => [rep] };
    }
    if (s.includes("/api/v1/runs/run-m9-1/events")) {
      if (s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          body: new ReadableStream({
            start(ctrl) {
              initOpts?.signal?.addEventListener?.("abort", () => {
                try { ctrl.close(); } catch {}
              }, { once: true });
            },
          }),
        };
      }
      return { ok: true, status: 200, json: async () => [] };
    }
    if (s.endsWith("/api/v1/runs/run-m9-1/diff")) {
      return { ok: false, status: 404, text: async () => "" };
    }
    if (pathOf(s).endsWith("/api/v1/runs/run-m9-1/publications")) {
      return {
        ok: true,
        status: 200,
        json: async () => [
          { id: "pub-run-1", run_id: "run-m9-1", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/1", base_branch: "main", base_commit: "abc12345", intent_digest: "a".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
        ],
      };
    }
    if (pathOf(s).endsWith("/api/v1/publications")) {
      return {
        ok: true,
        status: 200,
        json: async () => [
          { id: "pub-all-1", run_id: "run-other", mode: "chore", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/other", base_branch: "main", base_commit: "def67890", intent_digest: "b".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
        ],
      };
    }
    if (s.endsWith("/api/v1/runs/run-m9-1")) {
      return { ok: true, status: 200, json: async () => ({ id: "run-m9-1", mode: "craft", status: runStatus, repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }) };
    }
    if (s.includes("/api/v1/runs?")) {
      return { ok: true, status: 200, json: async () => [{ id: "run-m9-1", mode: "craft", status: runStatus, repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }] };
    }
    return { ok: false, status: 404, text: async () => "not found" };
  };

  try {
    await init();
    // Active run as operator: Steer + Cancel enabled, Workers + Schedules rendered.
    assert.equal(steerForm.hidden, false);
    assert.equal(steerInput.disabled, false);
    assert.equal(steerSubmit.disabled, false);
    assert.equal(cancelBtn.hidden, false);
    assert.equal(elements.get("oidc-auth-bar").hidden, true);
    assert.match(JSON.stringify(elements.get("workers-list").children), /wrk-gpu-1/);
    assert.match(JSON.stringify(elements.get("workers-list").children), /gpu=true/);
    assert.match(JSON.stringify(elements.get("schedules-list").children), /sched-nightly/);
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-run-1/);

    // Toggle Publications scope to All Runs.
    await pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: All Runs");
    const allPubsJSON = JSON.stringify(elements.get("publications-list").children);
    assert.match(allPubsJSON, /pub-all-1/);
    assert.match(allPubsJSON, /run-other/);

    // Terminal run disables Steer and hides Cancel.
    runStatus = "succeeded";
    await selectRun("run-m9-1", false);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);
    assert.match(steerInput.placeholder, /no longer active/);
    assert.equal(cancelBtn.hidden, true);
    resetDashboardState();
    runStatus = "running";
    await refreshAll(false);
    await pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: All Runs");

    // Select benchmark as operator first (buttons visible), then demote to viewer via
    // refreshAll(false) WITHOUT re-selecting the benchmark: gate action buttons must disappear immediately.
    await selectBenchmark("bench-m9-1", false);
    assert.match(JSON.stringify(elements.get("bench-compare").children), /Approve Gate/);

    // Viewer role hides Steer form, Cancel button, pending Gate Approve/Reject buttons, and benchmark gate buttons.
    role = "viewer";
    runStatus = "running";
    await refreshAll(false);
    const benchAfterDemoteJSON = JSON.stringify(elements.get("bench-compare").children);
    assert.match(benchAfterDemoteJSON, /pending \(read-only\)/);
    assert.doesNotMatch(benchAfterDemoteJSON, /Approve Gate/);
    assert.doesNotMatch(benchAfterDemoteJSON, /Reject Gate/);
    await selectRun("run-m9-1", false);
    assert.equal(steerForm.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(cancelBtn.hidden, true);
    const gateJSON = JSON.stringify(elements.get("gates-list").children);
    assert.match(gateJSON, /Read-only viewer role/);
    assert.doesNotMatch(gateJSON, /Approve/);
    assert.doesNotMatch(gateJSON, /Reject/);
    assert.match(elements.get("oidc-user-pill").textContent, /viewer/);

    // Return to Selected Run scope before verifying stale All Runs toggle response is ignored.
    await pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: Selected Run");

    // Stale publication scope toggle response must not overwrite a newer toggle.
    let resolveDelayedAll;
    const delayedAllPromise = new Promise((resolve) => {
      resolveDelayedAll = resolve;
    });
    const prevFetchStale = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/publications")) {
        await delayedAllPromise;
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "pub-stale-all", run_id: "run-stale", mode: "chore", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/s", base_branch: "main", base_commit: "def67890", intent_digest: "c".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
          ],
        };
      }
      return prevFetchStale(url, initOpts);
    };
    const toggleToAll = pubToggle.listeners.get("click")();
    await pubToggle.listeners.get("click")();
    resolveDelayedAll();
    await toggleToAll;
    globalThis.fetch = prevFetchStale;
    assert.equal(pubToggle.textContent, "Scope: Selected Run");
    const afterStaleJSON = JSON.stringify(elements.get("publications-list").children);
    assert.doesNotMatch(afterStaleJSON, /pub-stale-all/);
    assert.match(afterStaleJSON, /pub-run-1/);

    // /api/v1/auth/me failure starting FROM operator mode (with /api/v1/runs also failing so
    // refreshAll cannot re-render gates) must fail closed across Steer, Cancel, Governance Gates,
    // and Benchmark Gates; /api/v1/schedules failure renders an explicit error notice.
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    await selectBenchmark("bench-m9-1", false);
    assert.equal(steerForm.hidden, false);
    assert.equal(cancelBtn.hidden, false);
    assert.match(JSON.stringify(elements.get("gates-list").children), /Approve/);
    assert.match(JSON.stringify(elements.get("bench-compare").children), /Approve Gate/);

    const prevFetchErr = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/auth/me")) {
        return { ok: false, status: 500, text: async () => "auth outage" };
      }
      if (s.includes("/api/v1/runs?")) {
        return { ok: false, status: 500, text: async () => "runs outage" };
      }
      return prevFetchErr(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchErr;
    assert.equal(steerForm.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(cancelBtn.hidden, true);
    const gateErrAuthJSON = JSON.stringify(elements.get("gates-list").children);
    assert.match(gateErrAuthJSON, /Read-only viewer role/);
    assert.doesNotMatch(gateErrAuthJSON, /Approve/);
    assert.doesNotMatch(gateErrAuthJSON, /Reject/);
    const benchErrAuthJSON = JSON.stringify(elements.get("bench-compare").children);
    assert.match(benchErrAuthJSON, /pending \(read-only\)/);
    assert.doesNotMatch(benchErrAuthJSON, /Approve Gate/);

    // Schedule fetch failure renders an explicit error notice instead of empty state.
    const prevFetchSchedErr = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/schedules")) {
        return { ok: false, status: 500, text: async () => "schedules outage" };
      }
      return prevFetchSchedErr(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchSchedErr;
    const schedErrJSON = JSON.stringify(elements.get("schedules-list").children);
    assert.match(schedErrJSON, /Failed to load schedules/);
    assert.doesNotMatch(schedErrJSON, /No recurring schedules configured/);

    // Unauthenticated /api/v1/auth/me response must keep viewer mode (never default to operator).
    const prevFetchUnauth = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/auth/me")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ authenticated: false, auth_method: "none", oidc_login_enabled: true }),
        };
      }
      return prevFetchUnauth(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchUnauth;
    assert.equal(steerForm.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(cancelBtn.hidden, true);
    assert.doesNotMatch(JSON.stringify(elements.get("gates-list").children), /Approve/);
    assert.doesNotMatch(JSON.stringify(elements.get("bench-compare").children), /Approve Gate/);

    // Switching benchmarks clears prior benchmark action buttons immediately while loading.
    role = "operator";
    await refreshAll(false);
    await selectBenchmark("bench-m9-1", false);
    assert.match(JSON.stringify(elements.get("bench-compare").children), /Approve Gate/);
    let releaseSlowBench;
    const slowBenchGate = new Promise((resolve) => {
      releaseSlowBench = resolve;
    });
    const prevFetchBench = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/benchmarks/bench-slow")) {
        await slowBenchGate;
        return { ok: false, status: 500, text: async () => "slow fail" };
      }
      return prevFetchBench(url, initOpts);
    };
    const benchSwitchPromise = selectBenchmark("bench-slow", false);
    assert.equal(elements.get("bench-compare").children.length, 0);
    releaseSlowBench();
    await benchSwitchPromise;
    globalThis.fetch = prevFetchBench;

    // Within All Runs scope, a delayed toggle response must NOT overwrite a newer refreshAll().
    await pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: All Runs");
    await pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: Selected Run");
    let allPubsCall = 0;
    let releaseFirstAll;
    const firstAllGate = new Promise((resolve) => {
      releaseFirstAll = resolve;
    });
    const prevFetchOrder = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/publications")) {
        allPubsCall += 1;
        const callNum = allPubsCall;
        if (callNum === 1) {
          await firstAllGate;
          return {
            ok: true,
            status: 200,
            json: async () => [
              { id: "pub-old-toggle", run_id: "run-old", mode: "chore", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/o", base_branch: "main", base_commit: "def67890", intent_digest: "d".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
            ],
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "pub-newer-refresh", run_id: "run-new", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/n", base_branch: "main", base_commit: "abc12345", intent_digest: "e".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
          ],
        };
      }
      return prevFetchOrder(url, initOpts);
    };
    const delayedToggle = pubToggle.listeners.get("click")();
    await refreshAll(false);
    releaseFirstAll();
    await delayedToggle;
    globalThis.fetch = prevFetchOrder;
    const orderedPubsJSON = JSON.stringify(elements.get("publications-list").children);
    assert.match(orderedPubsJSON, /pub-newer-refresh/);
    assert.doesNotMatch(orderedPubsJSON, /pub-old-toggle/);

    // Delayed selectRun failure must NOT clear publications rendered by a newer scope toggle.
    await pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: Selected Run");
    let releaseSlowDiff;
    const slowDiffGate = new Promise((resolve) => {
      releaseSlowDiff = resolve;
    });
    const prevFetchDiffErr = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/runs/run-m9-1/diff")) {
        await slowDiffGate;
        return { ok: false, status: 500, text: async () => "diff fail" };
      }
      if (pathOf(url).endsWith("/api/v1/publications")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "pub-after-toggle", run_id: "run-new", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/n", base_branch: "main", base_commit: "abc12345", intent_digest: "f".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
          ],
        };
      }
      return prevFetchDiffErr(url, initOpts);
    };
    const failingSelect = selectRun("run-m9-1", false);
    await pubToggle.listeners.get("click")(); // -> All Runs
    await pubToggle.listeners.get("click")(); // -> Selected Run (newer pubScopeGeneration)
    releaseSlowDiff();
    await failingSelect;
    globalThis.fetch = prevFetchDiffErr;
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-run-1/);

    // In-flight All Runs publication toggle must NOT be invalidated by a failing selectRun().
    let releaseAllRuns;
    const allRunsWait = new Promise((resolve) => {
      releaseAllRuns = resolve;
    });
    const prevFetchDecoupled = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/runs/run-m9-1/diff")) {
        return { ok: false, status: 500, text: async () => "diff fail" };
      }
      if (pathOf(url).endsWith("/api/v1/publications")) {
        await allRunsWait;
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "pub-global-survived", run_id: "run-global", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/g", base_branch: "main", base_commit: "abc12345", intent_digest: "9".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
          ],
        };
      }
      return prevFetchDecoupled(url, initOpts);
    };
    const allRunsToggle = pubToggle.listeners.get("click")(); // -> All Runs (in flight)
    assert.equal(pubToggle.textContent, "Scope: All Runs");
    await selectRun("run-m9-1", false); // fails on diff; must NOT cancel All Runs fetch
    releaseAllRuns();
    await allRunsToggle;
    globalThis.fetch = prevFetchDecoupled;
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-global-survived/);

    // In All Runs mode, refreshAll() must still render its successful publications fetch even
    // when an unrelated request (/api/v1/runs) fails with HTTP 500.
    const prevFetchPartialRefresh = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs?")) {
        return { ok: false, status: 500, text: async () => "runs outage" };
      }
      if (pathOf(s).endsWith("/api/v1/publications")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "pub-partial-refresh", run_id: "run-pr", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/p", base_branch: "main", base_commit: "abc12345", intent_digest: "8".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
          ],
        };
      }
      return prevFetchPartialRefresh(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchPartialRefresh;
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-partial-refresh/);

    // Switching benchmarks while a gate approve click is in flight must NOT pull UI back to old benchmark.
    await selectBenchmark("bench-m9-1", false);
    const approveCard = elements.get("bench-compare").children[0];
    const actionsRow = approveCard.children[approveCard.children.length - 1];
    const approveBtn = actionsRow.children.find((c) => c.textContent === "Approve Gate");
    assert.ok(approveBtn, "expected Approve Gate button");
    let releaseResolve;
    const resolveGateWait = new Promise((resolve) => {
      releaseResolve = resolve;
    });
    const prevFetchApprove = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/gates/gate-1/approve")) {
        await resolveGateWait;
        return { ok: true, status: 200, json: async () => ({ id: "gate-1", decision: "approved" }) };
      }
      if (s.endsWith("/api/v1/benchmarks/bench-b")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "bench-b",
            source_run_id: "run-m9-1",
            repo: "org/repo",
            base_commit: "def6789012345",
            created_at: "2026-12-19T00:00:00Z",
            overall_verdict: "PASS",
            variants: [],
          }),
        };
      }
      return prevFetchApprove(url, initOpts);
    };
    const approveClick = approveBtn.listeners.get("click")();
    await selectBenchmark("bench-b", false);
    releaseResolve();
    await approveClick;
    globalThis.fetch = prevFetchApprove;
    assert.equal(elements.get("bench-title").textContent, "A/B Benchmark bench-b");

    // Delayed refreshAll() error must NOT overwrite a newer 401 auth-required notice after
    // awaiting allPubsPromise.
    const delayedAllPubs = deferredResponse();
    const prevFetchStaleErrNotice = globalThis.fetch;
    let firstRunsCall = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs?")) {
        if (firstRunsCall) {
          firstRunsCall = false;
          return { ok: false, status: 500, text: async () => "old 500" };
        }
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      if (pathOf(s).endsWith("/api/v1/publications")) {
        await delayedAllPubs.hold();
        return { ok: true, status: 200, json: async () => [] };
      }
      return prevFetchStaleErrNotice(url, initOpts);
    };
    const staleRefresh = refreshAll(false);
    await delayedAllPubs.assertRequested();
    const newer401 = refreshAll(false);
    await newer401;
    delayedAllPubs.release();
    await staleRefresh;
    globalThis.fetch = prevFetchStaleErrNotice;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);

    // HTTP 401 from /api/v1/schedules alone resets dashboard state instead of swallowing 401.
    role = "operator";
    await refreshAll(false);
    const prevFetchSched401 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/schedules")) {
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      return prevFetchSched401(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchSched401;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    assert.equal(elements.get("run-list").children.length, 0);

    // HTTP 401 from /api/v1/publications in All Runs mode also resets dashboard state.
    await refreshAll(false);
    await pubToggle.listeners.get("click")(); // -> All Runs
    assert.equal(pubToggle.textContent, "Scope: All Runs");
    const prevFetchPub401 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/publications")) {
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      return prevFetchPub401(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchPub401;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    assert.equal(elements.get("run-list").children.length, 0);

    // HTTP 401 when toggling Publications to All Runs also resets dashboard state.
    await refreshAll(false);
    const prevFetchToggle401 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/publications")) {
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      return prevFetchToggle401(url, initOpts);
    };
    await pubToggle.listeners.get("click")();
    globalThis.fetch = prevFetchToggle401;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    assert.equal(elements.get("run-list").children.length, 0);

    // Delayed HTTP 401 from /api/v1/schedules resets dashboard even when /api/v1/runs rejects first with 500.
    await refreshAll(false);
    const delayedSched401 = deferredResponse();
    const prevFetchDelayedSched401 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs?")) {
        return { ok: false, status: 500, text: async () => "runs 500" };
      }
      if (s.endsWith("/api/v1/schedules")) {
        await delayedSched401.hold();
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      return prevFetchDelayedSched401(url, initOpts);
    };
    const refreshDelayed = refreshAll(false);
    await delayedSched401.assertRequested();
    delayedSched401.release();
    await refreshDelayed;
    globalThis.fetch = prevFetchDelayedSched401;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    assert.equal(elements.get("run-list").children.length, 0);

    // Session-authenticated refresh hitting HTTP 401 restores sign-in controls (#auth-form + #oidc-login-link).
    const prevFetchSess401 = globalThis.fetch;
    let expireSess = false;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/auth/me")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            auth_method: "session",
            oidc_login_enabled: true,
            subject: "matt@example.com",
            role: "operator",
            csrf_token: "csrf-1",
          }),
        };
      }
      if (expireSess && s.includes("/api/v1/runs?")) {
        return { ok: false, status: 401, text: async () => "expired session" };
      }
      return prevFetchSess401(url, initOpts);
    };
    await refreshAll(false);
    assert.equal(elements.get("auth-form").hidden, true);
    assert.equal(elements.get("oidc-login-link").hidden, true);
    // Transient /api/v1/auth/me HTTP 500 downgrades to viewer and clears stale session · operator pill.
    const healthySessionFetch = globalThis.fetch;
    globalThis.fetch = async (url, opts) =>
      String(url).includes("/auth/me")
        ? { ok: false, status: 500, text: async () => "auth outage" }
        : healthySessionFetch(url, opts);
    await refreshAll(false);
    assert.equal(elements.get("oidc-user-pill").hidden, true);
    assert.equal(elements.get("oidc-user-pill").textContent, "");
    assert.equal(elements.get("oidc-logout-btn").hidden, true);
    assert.equal(elements.get("auth-form").hidden, false);
    assert.match(JSON.stringify(elements.get("gates-list").children), /Read-only viewer role/);
    globalThis.fetch = healthySessionFetch;
    await refreshAll(false);
    assert.equal(elements.get("oidc-user-pill").hidden, false);
    assert.match(elements.get("oidc-user-pill").textContent, /session · operator/);
    expireSess = true;
    await refreshAll(false);
    globalThis.fetch = prevFetchSess401;
    assert.equal(elements.get("auth-form").hidden, false);
    assert.equal(elements.get("oidc-login-link").hidden, false);
    assert.equal(elements.get("oidc-auth-bar").hidden, false);
    assert.equal(elements.get("oidc-logout-btn").hidden, true);

    // selectRun() hitting HTTP 401 on /publications (alone) resets dashboard state.
    await refreshAll(false);
    const prevFetchRunPub401 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/runs/run-m9-1/publications")) {
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      return prevFetchRunPub401(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    globalThis.fetch = prevFetchRunPub401;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    assert.equal(elements.get("run-list").children.length, 0);

    // selectRun() delayed HTTP 401 on /publications resets dashboard even when /diff rejects first with 500.
    await refreshAll(false);
    const delayedRunPub401 = deferredResponse();
    const prevFetchDelayedRunPub401 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-m9-1/diff")) {
        return { ok: false, status: 500, text: async () => "diff 500" };
      }
      if (s.includes("/api/v1/runs/run-m9-1/publications")) {
        await delayedRunPub401.hold();
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      return prevFetchDelayedRunPub401(url, initOpts);
    };
    const delayedRunSelect = selectRun("run-m9-1", false);
    await delayedRunPub401.assertRequested();
    delayedRunPub401.release();
    await delayedRunSelect;
    globalThis.fetch = prevFetchDelayedRunPub401;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    assert.equal(elements.get("run-list").children.length, 0);

    // refreshAll() delayed HTTP 401 from /api/v1/workers resets dashboard even when /api/v1/runs rejects first with 500.
    await refreshAll(false);
    const delayedWorkers401 = deferredResponse();
    const prevFetchDelayedWorkers401 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs?")) {
        return { ok: false, status: 500, text: async () => "runs 500" };
      }
      if (s.endsWith("/api/v1/workers")) {
        await delayedWorkers401.hold();
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      return prevFetchDelayedWorkers401(url, initOpts);
    };
    const refreshDelayedWorkers = refreshAll(false);
    await delayedWorkers401.assertRequested();
    delayedWorkers401.release();
    await refreshDelayedWorkers;
    globalThis.fetch = prevFetchDelayedWorkers401;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    assert.equal(elements.get("run-list").children.length, 0);

    // selectBenchmark() hitting HTTP 401 on variant diff resets dashboard state.
    await refreshAll(false);
    const prevFetchBenchDiff401 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/benchmarks/bench-m9-1/variants/") && String(url).endsWith("/diff")) {
        return { ok: false, status: 401, text: async () => "unauthorized" };
      }
      return prevFetchBenchDiff401(url, initOpts);
    };
    await selectBenchmark("bench-m9-1", false);
    globalThis.fetch = prevFetchBenchDiff401;
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    assert.equal(elements.get("bench-compare").children.length, 0);

    // Non-terminal publication with origin_publication_id shows Origin ID and resumes using origin ID.
    await refreshAll(false);
    const prevFetchOriginPub = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/runs/run-m9-1/publications")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: "pub-srv-1",
              origin_publication_id: "pub-hostB-2",
              run_id: "run-m9-1",
              mode: "craft",
              publisher: "git-local",
              repo: "org/repo",
              remote: "r",
              head_branch: "oap/b",
              base_branch: "main",
              base_commit: "abc12345",
              intent_digest: "4".repeat(64),
              state: "reconciliation_required",
              created_at: "2026-12-19T00:00:00Z",
              updated_at: "2026-12-19T00:00:00Z",
            },
          ],
        };
      }
      return prevFetchOriginPub(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    globalThis.fetch = prevFetchOriginPub;
    const originPubsJSON = JSON.stringify(elements.get("publications-list").children);
    assert.match(originPubsJSON, /Origin ID: pub-hostB-2/);
    assert.match(originPubsJSON, /Resume on originating host: oap publish resume --publication pub-hostB-2 --server http:\/\/127\.0\.0\.1 --token-env OAP_API_TOKEN/);

    // Failed publications remain retryable and must keep resume guidance with --server,
    // and refreshAll() must reload selected-run publications even when the run is already terminal.
    const prevFetchRefreshRunPub = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/runs/run-m9-1/publications")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: "pub-srv-failed-1",
              origin_publication_id: "pub-hostC-3",
              run_id: "run-m9-1",
              mode: "craft",
              publisher: "git-local",
              repo: "org/repo",
              remote: "r",
              head_branch: "oap/c",
              base_branch: "main",
              base_commit: "abc12345",
              intent_digest: "5".repeat(64),
              state: "failed",
              last_error: "verify_failed",
              created_at: "2026-12-19T00:00:00Z",
              updated_at: "2026-12-19T00:01:00Z",
            },
          ],
        };
      }
      return prevFetchRefreshRunPub(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchRefreshRunPub;
    const refreshedRunPubsJSON = JSON.stringify(elements.get("publications-list").children);
    assert.match(refreshedRunPubsJSON, /pub-srv-failed-1/);
    assert.match(refreshedRunPubsJSON, /Resume on originating host: oap publish resume --publication pub-hostC-3 --server http:\/\/127\.0\.0\.1 --token-env OAP_API_TOKEN/);

    // Unauthenticated loopback servers return HTTP 401 on /api/v1/runs/<id>/publications;
    // refreshAll() resets auth state and leaves publications cleared instead of showing a tokenless hint.
    const savedLoopbackTok = sessionStorage.getItem("oap_api_token") ?? "";
    const prevFetchUnauthLoop = globalThis.fetch;
    sessionStorage.setItem("oap_api_token", "");
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/auth/me")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ authenticated: false, auth_method: "none", oidc_login_enabled: false }),
        };
      }
      if (pathOf(url).endsWith("/api/v1/runs/run-m9-1/publications")) {
        return {
          ok: false,
          status: 401,
          text: async () => '{"error":{"code":"unauthorized","message":"invalid or missing control token"}}',
        };
      }
      return prevFetchUnauthLoop(url, initOpts);
    };
    await refreshAll(false);
    assert.equal(elements.get("publications-list").children.length, 0);
    assert.match(elements.get("status-notice").textContent, /Authentication required/);
    sessionStorage.setItem("oap_api_token", savedLoopbackTok);
    globalThis.fetch = prevFetchUnauthLoop;

    // Loop #67 race regression: refreshAll() started on run A with delayed /api/v1/auth/me
    // must not increment pubScopeGeneration after switching to run B and hide B's receipt.
    let releaseRaceAuth;
    const raceAuthWait = new Promise((resolve) => {
      releaseRaceAuth = resolve;
    });
    let releaseRaceBPubs;
    const raceBPubsWait = new Promise((resolve) => {
      releaseRaceBPubs = resolve;
    });
    let raceAuthDelayed = true;
    const prevFetchRace = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (raceAuthDelayed && s.includes("/api/v1/auth/me")) {
        raceAuthDelayed = false;
        await raceAuthWait;
      }
      if (s.endsWith("/api/v1/runs/run-race-b")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "run-race-b",
            mode: "craft",
            status: "succeeded",
            repo: "org/repo",
            harness: "exec",
            created_at: "2026-12-19T00:00:00Z",
            updated_at: "2026-12-19T00:00:00Z",
          }),
        };
      }
      if (pathOf(s).endsWith("/api/v1/runs/run-race-b/publications")) {
        await raceBPubsWait;
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: "pub-race-b-1",
              run_id: "run-race-b",
              mode: "craft",
              publisher: "git-local",
              repo: "org/repo",
              remote: "r",
              head_branch: "oap/race-b",
              base_branch: "main",
              base_commit: "abc12345",
              intent_digest: "7".repeat(64),
              state: "published",
              pr_id: "42",
              created_at: "2026-12-19T00:00:00Z",
              updated_at: "2026-12-19T00:01:00Z",
            },
          ],
        };
      }
      if (s.endsWith("/api/v1/runs/run-race-b/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-race-b/")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      return prevFetchRace(url, initOpts);
    };
    const raceRefresh = refreshAll(false);
    const raceSelectB = selectRun("run-race-b", false);
    releaseRaceAuth();
    await nextTurn();
    releaseRaceBPubs();
    await Promise.all([raceRefresh, raceSelectB]);
    globalThis.fetch = prevFetchRace;
    const raceBPubsJSON = JSON.stringify(elements.get("publications-list").children);
    assert.match(raceBPubsJSON, /pub-race-b-1/);
    assert.doesNotMatch(raceBPubsJSON, /No publications recorded for this run/);

    // All Runs view surfaces an explicit truncation notice when hitting the 100-row API cap.
    const prevFetchCapPubs = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/publications")) {
        const rows = Array.from({ length: 100 }, (_, i) => ({
          id: `pub-cap-${i}`,
          run_id: `run-cap-${i}`,
          mode: "craft",
          publisher: "git-local",
          repo: "org/repo",
          remote: "r",
          head_branch: `oap/cap-${i}`,
          base_branch: "main",
          base_commit: "abc12345",
          intent_digest: "8".repeat(64),
          state: "published",
          created_at: "2026-12-19T00:00:00Z",
          updated_at: "2026-12-19T00:01:00Z",
        }));
        return { ok: true, status: 200, json: async () => rows };
      }
      return prevFetchCapPubs(url, initOpts);
    };
    await pubToggle.listeners.get("click")(); // -> All Runs
    assert.match(JSON.stringify(elements.get("publications-list").children), /Showing the 100 most recently updated publications/);
    await pubToggle.listeners.get("click")(); // -> Selected Run
    globalThis.fetch = prevFetchCapPubs;

    // Account reset clears the transcript search filter so a prior account's query never persists.
    elements.get("search-input").value = "prior-account-filter";
    resetDashboardState();
    assert.equal(elements.get("search-input").value, "");
    await refreshAll(false);

    await selectRun("run-m9-1", false);

    // Switching runs clears previous run's gate buttons synchronously before the new run resolves.
    let releaseRun2;
    const run2Wait = new Promise((resolve) => {
      releaseRun2 = resolve;
    });
    const prevFetchSwitchGates = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/runs/run-switch-2")) {
        await run2Wait;
        return { ok: true, status: 200, json: async () => ({ id: "run-switch-2", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }) };
      }
      if (String(url).includes("/api/v1/runs/run-switch-2/")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      return prevFetchSwitchGates(url, initOpts);
    };
    assert.match(JSON.stringify(elements.get("gates-list").children), /Approve/);
    const switchPromise = selectRun("run-switch-2", false);
    const switchingGatesJSON = JSON.stringify(elements.get("gates-list").children);
    assert.doesNotMatch(switchingGatesJSON, /Approve/);
    assert.doesNotMatch(switchingGatesJSON, /Reject/);
    assert.doesNotMatch(JSON.stringify(elements.get("publications-list").children), /pub-hostB-2/);
    assert.equal(elements.get("transcript-view").children.length, 0);
    assert.equal(elements.get("diff-stats").textContent, "No diff captured");
    releaseRun2();
    await switchPromise;
    globalThis.fetch = prevFetchSwitchGates;

    // Replacing a non-empty API token invalidates prior in-flight requests so a delayed
    // HTTP 401 from the old token cannot reset the newly authenticated dashboard.
    sessionStorage.setItem("oap_api_token", "old-tok");
    await selectRun("run-m9-1", false);
    const oldTok401 = deferredResponse();
    const prevFetchRotateTok = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const auth = new Headers(initOpts?.headers).get("Authorization") ?? "";
      if (auth === "Bearer old-tok" && String(url).endsWith("/api/v1/runs/run-m9-1")) {
        await oldTok401.hold();
        return { ok: false, status: 401, text: async () => "stale old token" };
      }
      return prevFetchRotateTok(url, initOpts);
    };
    const oldSelect = selectRun("run-m9-1", false);
    await oldTok401.assertRequested();
    const tokenInput = elements.get("token-input");
    tokenInput.value = "new-tok";
    steerInput.value = "old-cred-draft";
    await elements.get("auth-form").listeners.get("submit")({ preventDefault() {} });
    oldTok401.release();
    await oldSelect;
    globalThis.fetch = prevFetchRotateTok;
    assert.equal(sessionStorage.getItem("oap_api_token"), "new-tok");
    assert.equal(steerInput.value, "");
    assert.doesNotMatch(elements.get("status-notice").textContent, /Authentication required/);
    assert.ok(elements.get("run-list").children.length > 0);

    // Operator-to-viewer token rotation when BOTH run and benchmark are selected clears stale
    // benchmark actions and reloads both selections so Approve Gate cannot remain visible.
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    await selectBenchmark("bench-m9-1", false);
    assert.match(JSON.stringify(elements.get("bench-compare").children), /Approve Gate/);
    const prevFetchOpToViewer = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const auth = new Headers(initOpts?.headers).get("Authorization") ?? "";
      if (String(url).includes("/api/v1/auth/me") && auth === "Bearer viewer-tok") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            authenticated: true,
            auth_method: "bearer",
            oidc_login_enabled: false,
            subject: "viewer@example.com",
            role: "viewer",
          }),
        };
      }
      return prevFetchOpToViewer(url, initOpts);
    };
    tokenInput.value = "viewer-tok";
    await elements.get("auth-form").listeners.get("submit")({ preventDefault() {} });
    globalThis.fetch = prevFetchOpToViewer;
    const rotatedBenchJSON = JSON.stringify(elements.get("bench-compare").children);
    assert.match(rotatedBenchJSON, /pending \(read-only\)/);
    assert.doesNotMatch(rotatedBenchJSON, /Approve Gate/);

    // Rotating token clears ALL account-scoped panels and resets role/identity synchronously
    // BEFORE the deferred /api/v1/auth/me response arrives.
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    await selectBenchmark("bench-m9-1", false);
    assert.ok(elements.get("run-list").children.length > 0);
    assert.ok(elements.get("bench-list").children.length > 0);
    assert.ok(elements.get("workers-list").children.length > 0);
    assert.ok(elements.get("schedules-list").children.length > 0);
    assert.equal(elements.get("oidc-user-pill").hidden, false);
    assert.equal(steerForm.hidden, false);
    let releaseDeferredAuth;
    const deferredAuthWait = new Promise((resolve) => {
      releaseDeferredAuth = resolve;
    });
    const prevFetchDeferredAuth = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/auth/me")) {
        await deferredAuthWait;
      }
      return prevFetchDeferredAuth(url, initOpts);
    };
    tokenInput.value = "pending-tok";
    const pendingSubmit = elements.get("auth-form").listeners.get("submit")({ preventDefault() {} });
    assert.equal(elements.get("run-list").children.length, 0);
    assert.equal(elements.get("bench-list").children.length, 0);
    assert.equal(elements.get("workers-list").children.length, 0);
    assert.equal(elements.get("schedules-list").children.length, 0);
    assert.equal(elements.get("active-run-title").textContent, "Select a run");
    assert.equal(elements.get("transcript-view").children.length, 0);
    assert.equal(elements.get("diff-view").children.length, 0);
    assert.equal(elements.get("gates-list").children.length, 0);
    assert.equal(elements.get("publications-list").children.length, 0);
    assert.equal(elements.get("bench-compare").children.length, 0);
    assert.equal(elements.get("oidc-user-pill").hidden, true);
    assert.equal(elements.get("oidc-user-pill").textContent, "");
    assert.equal(elements.get("cancel-run-btn").hidden, true);
    assert.equal(steerForm.hidden, true);
    assert.equal(elements.get("queue-pill").textContent, "Craft: 0 · Chore: 0 · Workers: 0");
    assert.equal(elements.get("meat-proxy-pill").textContent, "Pending Gates: 0");
    releaseDeferredAuth();
    await pendingSubmit;
    globalThis.fetch = prevFetchDeferredAuth;

    // Popstate navigation to a benchmark clears selectedRunRecord, Cancel, and Steer
    // while immediately restoring fleet-wide Governance Gates (and keeping run controls cleared on refresh).
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    assert.equal(cancelBtn.hidden, false);
    assert.equal(steerForm.hidden, false);
    assert.match(JSON.stringify(elements.get("gates-list").children), /Approve/);
    globalThis.window.location.pathname = "/benchmarks/bench-m9-1";
    const popHandler = winListeners.get("popstate");
    assert.ok(popHandler, "expected popstate listener registered");
    const prevFetchSlowDiff = globalThis.fetch;
    const variantDiff = deferredResponse();
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/benchmarks/bench-m9-1/variants/") && String(url).endsWith("/diff")) {
        await variantDiff.hold();
      }
      return prevFetchSlowDiff(url, initOpts);
    };
    let noteInputBeforeDiff;
    try {
      popHandler();
      await variantDiff.assertRequested();
      assert.equal(elements.get("bench-compare").children.length, 0);
      assert.equal(cancelBtn.hidden, true);
      assert.equal(steerInput.disabled, true);
      assert.equal(steerSubmit.disabled, true);
      const fleetGatesImmediately = JSON.stringify(elements.get("gates-list").children);
      assert.match(fleetGatesImmediately, /gate-1/);
      assert.match(fleetGatesImmediately, /Run: run-m9-1/);
      // Loop #56 regression (P2): operator resolution note draft and input node must survive
      // completion of the delayed benchmark variant diff fetch.
      const gateCardBeforeDiff = elements.get("gates-list").children[0];
      noteInputBeforeDiff = gateCardBeforeDiff.children.find((c) => c.className === "gate-note-input");
      assert.ok(noteInputBeforeDiff, "expected gate-note-input on pending gate card");
      noteInputBeforeDiff.value = "looks good";
    } finally {
      variantDiff.release();
    }
    await nextTurn();
    assert.match(JSON.stringify(elements.get("bench-compare").children), /arm-a/);
    const gateCardAfterDiff = elements.get("gates-list").children[0];
    const noteInputAfterDiff = gateCardAfterDiff.children.find((c) => c.className === "gate-note-input");
    assert.equal(noteInputAfterDiff, noteInputBeforeDiff);
    assert.equal(noteInputAfterDiff.value, "looks good");
    // Loop #56 regression (P2): newly pending gate added by refreshAll while benchmark
    // variant diffs are delayed must NOT be removed when the diffs finish loading.
    let releaseDiffWithNewGate;
    let diffWithNewGateStarted;
    const diffWithNewGateWait = new Promise((resolve) => {
      releaseDiffWithNewGate = resolve;
    });
    const diffWithNewGateReady = new Promise((resolve) => {
      diffWithNewGateStarted = resolve;
    });
    let includeGate2 = false;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/benchmarks/bench-m9-1/variants/") && s.endsWith("/diff")) {
        diffWithNewGateStarted();
        await diffWithNewGateWait;
        return { ok: true, status: 200, text: async () => "" };
      }
      if (includeGate2 && s.endsWith("/api/v1/gates")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "review" },
            { id: "gate-2", run_id: "run-m9-2", kind: "publish", decision: "pending", reason: "new approval" },
          ],
        };
      }
      return prevFetchSlowDiff(url, initOpts);
    };
    const delayedBenchPromise = selectBenchmark("bench-m9-1", false);
    await diffWithNewGateReady;
    includeGate2 = true;
    await refreshAll(false);
    releaseDiffWithNewGate();
    await delayedBenchPromise;
    globalThis.fetch = prevFetchSlowDiff;
    const gatesAfterConcurrentRefresh = JSON.stringify(elements.get("gates-list").children);
    assert.match(gatesAfterConcurrentRefresh, /gate-1/);
    assert.match(gatesAfterConcurrentRefresh, /gate-2/);
    // Loop #58 regression (P2): adding unrelated gate-2 must preserve gate-1's existing
    // .gate-note-input DOM node and typed draft value.
    const gate1CardWithGate2 = elements.get("gates-list").children[0];
    const gate1NoteWithGate2 = gate1CardWithGate2.children.find((c) => c.className === "gate-note-input");
    assert.equal(gate1NoteWithGate2, noteInputBeforeDiff);
    assert.equal(gate1NoteWithGate2.value, "looks good");

    // Loop #57 regression (P2): unchanged refreshAll(false) must preserve the operator's
    // typed resolution note and .gate-note-input DOM node, and an older delayed refreshAll(false)
    // must NOT overwrite newer fleet gates rendered by a subsequent selectBenchmark().
    const cardBeforeRefresh = elements.get("gates-list").children[0];
    const noteBeforeRefresh = cardBeforeRefresh.children.find((c) => c.className === "gate-note-input");
    assert.ok(noteBeforeRefresh, "expected gate-note-input before unchanged refreshAll");
    noteBeforeRefresh.value = "keep my draft";
    includeGate2 = false;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/gates")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "review" },
            { id: "gate-2", run_id: "run-m9-2", kind: "publish", decision: "pending", reason: "new approval" },
          ],
        };
      }
      return prevFetchSlowDiff(url, initOpts);
    };
    await refreshAll(false);
    const cardAfterRefresh = elements.get("gates-list").children[0];
    const noteAfterRefresh = cardAfterRefresh.children.find((c) => c.className === "gate-note-input");
    assert.equal(noteAfterRefresh, noteBeforeRefresh);
    assert.equal(noteAfterRefresh.value, "keep my draft");

    let releaseLoop57RefreshGates;
    let loop57RefreshGatesStarted;
    const loop57RefreshWait = new Promise((resolve) => {
      releaseLoop57RefreshGates = resolve;
    });
    const loop57RefreshReady = new Promise((resolve) => {
      loop57RefreshGatesStarted = resolve;
    });
    let loop57GatesCall = 0;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/gates")) {
        loop57GatesCall++;
        if (loop57GatesCall === 1) {
          loop57RefreshGatesStarted();
          await loop57RefreshWait;
          return {
            ok: true,
            status: 200,
            json: async () => [
              { id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "stale" },
            ],
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "fresh" },
            { id: "gate-2", run_id: "run-m9-2", kind: "publish", decision: "pending", reason: "newer bench gate" },
          ],
        };
      }
      return prevFetchSlowDiff(url, initOpts);
    };
    const staleRefreshPromise = refreshAll(false);
    await loop57RefreshReady;
    await selectBenchmark("bench-m9-1", false);
    releaseLoop57RefreshGates();
    await staleRefreshPromise;
    globalThis.fetch = prevFetchSlowDiff;
    const gatesAfterStaleRefresh = JSON.stringify(elements.get("gates-list").children);
    assert.match(gatesAfterStaleRefresh, /gate-1/);
    assert.match(gatesAfterStaleRefresh, /gate-2/);
    await refreshAll(false);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);
    const fleetGatesAfterPopRefresh = JSON.stringify(elements.get("gates-list").children);
    assert.match(fleetGatesAfterPopRefresh, /gate-1/);
    assert.match(fleetGatesAfterPopRefresh, /Run: run-m9-1/);

    // Steer switching runs clears previous draft, blocks duplicate submits while in flight,
    // and never clears the new run's draft or reports success against the wrong run.
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    let releaseSteer;
    let steerCalls = 0;
    const steerWait = new Promise((resolve) => {
      releaseSteer = resolve;
    });
    const prevFetchSteerRace = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-m9-1/steer")) {
        steerCalls++;
        await steerWait;
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      if (s.endsWith("/api/v1/runs/run-other-steer")) {
        return { ok: true, status: 200, json: async () => ({ id: "run-other-steer", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }) };
      }
      if (s.endsWith("/api/v1/runs/run-other-steer/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-other-steer/")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      return prevFetchSteerRace(url, initOpts);
    };
    steerInput.value = "msg-for-run-1";
    const steerSubmitP = steerForm.listeners.get("submit")({ preventDefault() {} });
    assert.equal(steerSubmit.disabled, true);
    await steerForm.listeners.get("submit")({ preventDefault() {} });
    assert.equal(steerCalls, 1);
    // Reselecting the SAME active run retains the draft but MUST keep duplicate-submit blocked.
    await selectRun("run-m9-1", false);
    assert.equal(steerInput.value, "msg-for-run-1");
    assert.equal(steerSubmit.disabled, true);
    await steerForm.listeners.get("submit")({ preventDefault() {} });
    assert.equal(steerCalls, 1);
    await selectRun("run-other-steer", false);
    assert.match(elements.get("active-run-title").textContent, /run-other-steer · craft · running/);
    assert.equal(steerInput.disabled, false);
    assert.equal(steerSubmit.disabled, false);
    assert.equal(steerInput.value, "");
    steerInput.value = "draft-for-run-2";
    releaseSteer();
    await steerSubmitP;
    globalThis.fetch = prevFetchSteerRace;
    assert.equal(steerInput.value, "draft-for-run-2");
    assert.doesNotMatch(elements.get("status-notice").textContent, /run-m9-1/);

    // Steering run B while run A is pending keeps A's pending guard intact when returning to A,
    // and completing a steer after reselecting the same run clears the unchanged submitted draft.
    let releaseA;
    let releaseB;
    let callsA = 0;
    const waitA = new Promise((resolve) => { releaseA = resolve; });
    const waitB = new Promise((resolve) => { releaseB = resolve; });
    const prevFetchMultiSteer = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-m9-1/steer")) {
        callsA++;
        await waitA;
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      if (s.includes("/api/v1/runs/run-other-steer/steer")) {
        await waitB;
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      if (s.endsWith("/api/v1/runs/run-other-steer")) {
        return { ok: true, status: 200, json: async () => ({ id: "run-other-steer", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }) };
      }
      if (s.endsWith("/api/v1/runs/run-other-steer/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-other-steer/")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      return prevFetchMultiSteer(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    steerInput.value = "steer-a";
    const pA = steerForm.listeners.get("submit")({ preventDefault() {} });
    await selectRun("run-other-steer", false);
    steerInput.value = "steer-b";
    const pB = steerForm.listeners.get("submit")({ preventDefault() {} });
    await selectRun("run-m9-1", false);
    assert.equal(steerSubmit.disabled, true);
    steerInput.value = "steer-a";
    await steerForm.listeners.get("submit")({ preventDefault() {} });
    assert.equal(callsA, 1);
    releaseA();
    await pA;
    assert.equal(steerInput.value, "");
    assert.match(elements.get("status-notice").textContent, /Steer accepted for run-m9-1 \(queued\/sent to worker\)/);
    assert.equal(steerSubmit.disabled, false);
    releaseB();
    await pB;
    globalThis.fetch = prevFetchMultiSteer;

    for (const mutCase of [
      {
        name: "gate-approve-401",
        match: (s) => s.includes("/api/v1/gates/gate-1/approve"),
        run: async () => {
          await refreshAll(false);
          await selectRun("run-m9-1", false);
          const gCard = elements.get("gates-list").children[0];
          const gActions = gCard.children[gCard.children.length - 1];
          const gApprove = gActions.children.find((c) => c.textContent === "Approve");
          await gApprove.listeners.get("click")();
        },
      },
      {
        name: "bench-gate-approve-401",
        match: (s) => s.includes("/api/v1/gates/gate-1/approve"),
        run: async () => {
          await refreshAll(false);
          await selectBenchmark("bench-m9-1", false);
          const bCard = elements.get("bench-compare").children[0];
          const bActions = bCard.children[bCard.children.length - 1];
          const bApprove = bActions.children.find((c) => c.textContent === "Approve Gate");
          await bApprove.listeners.get("click")();
        },
      },
      {
        name: "cancel-401",
        match: (s) => s.includes("/api/v1/runs/run-m9-1/cancel"),
        run: async () => {
          await refreshAll(false);
          await selectRun("run-m9-1", false);
          await cancelBtn.listeners.get("click")();
        },
      },
      {
        name: "steer-401",
        match: (s) => s.includes("/api/v1/runs/run-m9-1/steer"),
        run: async () => {
          await refreshAll(false);
          await selectRun("run-m9-1", false);
          steerInput.value = "steer-401-msg";
          await steerForm.listeners.get("submit")({ preventDefault() {} });
        },
      },
    ]) {
      const prevF = globalThis.fetch;
      globalThis.fetch = async (url, initOpts) => {
        if (mutCase.match(String(url))) {
          return { ok: false, status: 401, text: async () => "expired" };
        }
        return prevF(url, initOpts);
      };
      await mutCase.run();
      globalThis.fetch = prevF;
      assert.match(elements.get("status-notice").textContent, /Authentication required/, mutCase.name);
      assert.equal(elements.get("run-list").children.length, 0, mutCase.name);
    }

    // Without SSE events, refreshAll() synchronizes selectedRunRecord from the refreshed
    // run list so a running -> succeeded transition hides Cancel, disables Steer, updates
    // the active-run title, and reloads the final transcript and diff.
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    assert.equal(cancelBtn.hidden, false);
    assert.equal(steerInput.disabled, false);
    assert.equal(steerSubmit.disabled, false);
    const prevFetchTerminal = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-m9-1/events")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { seq: 1, run_id: "run-m9-1", type: "run.completed", summary: "final-event", ts: "2026-12-19T00:00:01Z" },
          ],
        };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1/diff")) {
        return {
          ok: true,
          status: 200,
          text: async () => "diff --git a/final.txt b/final.txt\n+final-diff\n",
        };
      }
      return prevFetchTerminal(url, initOpts);
    };
    runStatus = "succeeded";
    await refreshAll(false);
    globalThis.fetch = prevFetchTerminal;
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("transcript-view").children), /final-event/);
    assert.match(JSON.stringify(elements.get("diff-view").children), /final-diff/);

    // A delayed active listRuns snapshot from an earlier refreshAll() must NEVER overwrite
    // a newer terminal selectedRunRecord or re-enable Cancel/Steer.
    resetDashboardState();
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    assert.equal(cancelBtn.hidden, false);
    assert.equal(steerInput.disabled, false);
    let releaseStaleList;
    const staleListWait = new Promise((resolve) => {
      releaseStaleList = resolve;
    });
    const prevFetchStaleActive = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs?limit=")) {
        await staleListWait;
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
          ],
        };
      }
      return prevFetchStaleActive(url, initOpts);
    };
    const delayedRefresh = refreshAll(false);
    await nextTurn();
    globalThis.fetch = prevFetchStaleActive;
    runStatus = "succeeded";
    await selectRun("run-m9-1", false);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    releaseStaleList();
    await delayedRefresh;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-succeeded/);
    assert.doesNotMatch(JSON.stringify(elements.get("run-list").children), /status-running/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);

    // Reverse race: if selectRun()'s getRun() is delayed returning "running" while refreshAll()
    // sees "succeeded", refreshAll() invalidates that in-flight selection and reloads terminal
    // details so the delayed active response cannot restore Cancel/Steer or reconnect SSE.
    resetDashboardState();
    runStatus = "running";
    await refreshAll(false);
    let releaseSlowDetail;
    const slowDetailWait = new Promise((resolve) => {
      releaseSlowDetail = resolve;
    });
    const prevFetchSlowDetail = globalThis.fetch;
    let delayedOnce = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (delayedOnce && s.endsWith("/api/v1/runs/run-m9-1")) {
        delayedOnce = false;
        await slowDetailWait;
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }),
        };
      }
      return prevFetchSlowDetail(url, initOpts);
    };
    const slowSelect = selectRun("run-m9-1", false);
    await nextTurn();
    runStatus = "succeeded";
    await refreshAll(false);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    releaseSlowDetail();
    await slowSelect;
    globalThis.fetch = prevFetchSlowDetail;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);

    // Ordering: if selectRun() clears selectedRunRecord while its terminal getRun() is in
    // flight and a stale active listRuns snapshot resolves in that gap, the subsequent
    // terminal detail resolution must update the sidebar status badge as well as the title.
    resetDashboardState();
    runStatus = "running";
    await refreshAll(false);
    let releaseStaleListGap;
    const staleListGapWait = new Promise((resolve) => {
      releaseStaleListGap = resolve;
    });
    let releaseTermDetailGap;
    const termDetailGapWait = new Promise((resolve) => {
      releaseTermDetailGap = resolve;
    });
    const prevFetchGap = globalThis.fetch;
    let gapDetailOnce = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs?limit=")) {
        await staleListGapWait;
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" },
          ],
        };
      }
      if (gapDetailOnce && s.endsWith("/api/v1/runs/run-m9-1")) {
        gapDetailOnce = false;
        await termDetailGapWait;
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }),
        };
      }
      return prevFetchGap(url, initOpts);
    };
    const gapRefresh = refreshAll(false);
    const gapSelect = selectRun("run-m9-1", false);
    await nextTurn();
    releaseStaleListGap();
    await gapRefresh;
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);
    releaseTermDetailGap();
    await gapSelect;
    globalThis.fetch = prevFetchGap;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-succeeded/);
    assert.doesNotMatch(JSON.stringify(elements.get("run-list").children), /status-running/);

    // Concurrent race: delayed selectRun() started BEFORE a newer refreshAll() that
    // returns terminal status; the older active getRun() response must be ignored so
    // terminal title, sidebar badge, and disabled Cancel/Steer controls stay intact.
    resetDashboardState();
    runStatus = "running";
    await refreshAll(false);
    let releaseStaleActiveDetail;
    const staleActiveDetailWait = new Promise((resolve) => {
      releaseStaleActiveDetail = resolve;
    });
    const prevFetchKnownTerm = globalThis.fetch;
    let returnActiveOnce = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (returnActiveOnce && s.endsWith("/api/v1/runs/run-m9-1")) {
        returnActiveOnce = false;
        await staleActiveDetailWait;
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }),
        };
      }
      return prevFetchKnownTerm(url, initOpts);
    };
    const staleSelectAfterTerm = selectRun("run-m9-1", false);
    runStatus = "succeeded";
    await refreshAll(false);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-succeeded/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    releaseStaleActiveDetail();
    await staleSelectAfterTerm;
    await nextTurn();
    globalThis.fetch = prevFetchKnownTerm;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-succeeded/);
    assert.doesNotMatch(JSON.stringify(elements.get("run-list").children), /status-running/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);

    // Loop #35 regression A: active refreshAll() during a delayed selectRun() must NOT
    // enable Cancel/Steer or populate gates while loading, and must NOT supersede the
    // pending selectRun() detail response or suppress SSE connection.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    let releaseActiveSelect;
    const activeSelectWait = new Promise((resolve) => {
      releaseActiveSelect = resolve;
    });
    let sseRequested = false;
    const prevFetchActiveOverlap = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        await activeSelectWait;
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }),
        };
      }
      if (s.includes("/api/v1/runs/run-m9-1/events") && s.includes("stream=1")) {
        sseRequested = true;
        return {
          ok: true,
          status: 200,
          body: new ReadableStream({
            start(ctrl) {
              initOpts?.signal?.addEventListener?.("abort", () => {
                try { ctrl.close(); } catch {}
              }, { once: true });
            },
          }),
        };
      }
      return prevFetchActiveOverlap(url, initOpts);
    };
    const pendingActiveSelect = selectRun("run-m9-1", false);
    await nextTurn();
    await refreshAll(false);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);
    assert.match(JSON.stringify(elements.get("gates-list").children), /No gates for this scope/);
    assert.doesNotMatch(JSON.stringify(elements.get("gates-list").children), /Approve/);
    releaseActiveSelect();
    await pendingActiveSelect;
    await nextTurn();
    globalThis.fetch = prevFetchActiveOverlap;
    assert.match(elements.get("active-run-title").textContent, /run-m9-1 · craft · running/);
    assert.equal(cancelBtn.hidden, false);
    assert.equal(cancelBtn.disabled, false);
    assert.equal(steerInput.disabled, false);
    assert.equal(steerSubmit.disabled, false);
    assert.equal(sseRequested, true);

    // Loop #35 regression B: refreshAll() started with delayed /api/v1/auth/me BEFORE a later
    // selectRun() whose getRun() returns stale "running" still wins once refreshAll() sees
    // "succeeded"; terminal title, sidebar badge, and disabled controls stay intact with no SSE.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    let releaseAuthGate;
    const authGateWait = new Promise((resolve) => {
      releaseAuthGate = resolve;
    });
    let releaseStaleRunningDetail;
    const staleRunningDetailWait = new Promise((resolve) => {
      releaseStaleRunningDetail = resolve;
    });
    let authDelayedOnce = true;
    let staleRunningOnce = true;
    let unexpectedSSE = false;
    const prevFetchReversed = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (authDelayedOnce && s.includes("/api/v1/auth/me")) {
        authDelayedOnce = false;
        await authGateWait;
      }
      if (staleRunningOnce && s.endsWith("/api/v1/runs/run-m9-1")) {
        staleRunningOnce = false;
        await staleRunningDetailWait;
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }),
        };
      }
      if (s.includes("/api/v1/runs/run-m9-1/events") && s.includes("stream=1")) {
        unexpectedSSE = true;
        return { ok: false, status: 404, text: async () => "no stream" };
      }
      return prevFetchReversed(url, initOpts);
    };
    const authDelayedRefresh = refreshAll(false);
    const laterStaleSelect = selectRun("run-m9-1", false);
    await nextTurn();
    runStatus = "succeeded";
    releaseAuthGate();
    await authDelayedRefresh;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-succeeded/);
    assert.doesNotMatch(JSON.stringify(elements.get("run-list").children), /status-running/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    releaseStaleRunningDetail();
    await laterStaleSelect;
    await nextTurn();
    globalThis.fetch = prevFetchReversed;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-succeeded/);
    assert.doesNotMatch(JSON.stringify(elements.get("run-list").children), /status-running/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);
    assert.equal(unexpectedSSE, false);

    // Bounded retry under persistent stale getRun() for a known-terminal run.
    let staleGetRunCalls = 0;
    let persistentRetrySSE = false;
    const prevFetchPersistentStale = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        staleGetRunCalls++;
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }),
        };
      }
      if (s.includes("/api/v1/runs/run-m9-1/events") && s.includes("stream=1")) {
        persistentRetrySSE = true;
        return { ok: false, status: 404, text: async () => "no stream" };
      }
      return prevFetchPersistentStale(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    await nextTurn();
    globalThis.fetch = prevFetchPersistentStale;
    assert.ok(staleGetRunCalls >= 1 && staleGetRunCalls <= 2, `expected bounded retries, got ${staleGetRunCalls}`);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);
    assert.equal(persistentRetrySSE, false);

    // Loop #36 regression 1 (P1): if initial diff returns 404 before getRun() confirms
    // succeeded, selectRun() performs one post-terminal reload and renders the final patch.
    resetDashboardState();
    role = "operator";
    let diffCalls = 0;
    const prevFetchDiffRace = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" }),
        };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1/diff")) {
        diffCalls++;
        if (diffCalls === 1) {
          return { ok: false, status: 404, text: async () => "" };
        }
        return { ok: true, status: 200, text: async () => "diff --git a/done.txt b/done.txt\n+post-terminal-patch\n" };
      }
      return prevFetchDiffRace(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    globalThis.fetch = prevFetchDiffRace;
    assert.equal(diffCalls, 2);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("diff-view").children), /post-terminal-patch/);

    // Loop #36 regression 2 (P2): flat HTTP 200 Cancel Run response enforces monotonicity
    // immediately even when the follow-up listRuns snapshot is delayed and stale-active.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    let releaseCancelFollowup;
    const cancelFollowupWait = new Promise((resolve) => {
      releaseCancelFollowup = resolve;
    });
    const prevFetchFlatCancel = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-m9-1/cancel")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "cancelled", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" }),
        };
      }
      if (s.includes("/api/v1/runs?limit=")) {
        await cancelFollowupWait;
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }],
        };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "cancelled", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" }),
        };
      }
      return prevFetchFlatCancel(url, initOpts);
    };
    const flatCancelPromise = cancelBtn.listeners.get("click")();
    await nextTurn();
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-cancelled/);
    releaseCancelFollowup();
    await flatCancelPromise;
    globalThis.fetch = prevFetchFlatCancel;
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-cancelled/);
    assert.doesNotMatch(JSON.stringify(elements.get("run-list").children), /status-running/);

    // Loop #36 regression 3 (P2): if selectRun() fails on /diff HTTP 500 after getRun()
    // confirmed terminal status, an overlapping stale-active refresh must not regress it.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    const prevFetchPartialFail = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" }),
        };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1/diff")) {
        return { ok: false, status: 500, text: async () => "diff boom" };
      }
      if (s.includes("/api/v1/runs?limit=")) {
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: "run-m9-1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }],
        };
      }
      return prevFetchPartialFail(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-succeeded/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    await refreshAll(false);
    globalThis.fetch = prevFetchPartialFail;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("run-list").children), /status-succeeded/);
    assert.doesNotMatch(JSON.stringify(elements.get("run-list").children), /status-running/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(steerInput.disabled, true);
    assert.equal(steerSubmit.disabled, true);

    // Loop #36 regression 4 (P2): delayed refreshAll() that captured a pending gate while
    // selectRun() was loading must NOT overwrite the approved gate once selectRun() finishes.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    let releaseDelayedRefreshGates;
    const delayedRefreshGatesWait = new Promise((resolve) => {
      releaseDelayedRefreshGates = resolve;
    });
    let releaseSelectApprovedGate;
    const selectApprovedGateWait = new Promise((resolve) => {
      releaseSelectApprovedGate = resolve;
    });
    let gateReqCount = 0;
    const prevFetchGateRace = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/gates?run_id=run-m9-1")) {
        gateReqCount++;
        if (gateReqCount === 1) {
          await selectApprovedGateWait;
          return {
            ok: true,
            status: 200,
            json: async () => [{ id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "approved", reason: "approved in detail", resolved_by: "alice" }],
          };
        }
        await delayedRefreshGatesWait;
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "stale pending from refresh" }],
        };
      }
      return prevFetchGateRace(url, initOpts);
    };
    const selectApprovedP = selectRun("run-m9-1", false);
    const delayedRefreshP = refreshAll(false);
    await nextTurn();
    releaseSelectApprovedGate();
    await selectApprovedP;
    assert.match(JSON.stringify(elements.get("gates-list").children), /approved/);
    assert.doesNotMatch(JSON.stringify(elements.get("gates-list").children), /Approve/);
    releaseDelayedRefreshGates();
    await delayedRefreshP;
    globalThis.fetch = prevFetchGateRace;
    assert.match(JSON.stringify(elements.get("gates-list").children), /approved/);
    assert.doesNotMatch(JSON.stringify(elements.get("gates-list").children), /Approve/);
    assert.doesNotMatch(JSON.stringify(elements.get("gates-list").children), /Reject/);

    // Loop #36 regression 5 (P2): approving a benchmark-linked gate through the run panel
    // updates cached benchmark gate state so subsequent auth syncs never restore Approve Gate.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    await selectBenchmark("bench-m9-1", false);
    assert.match(JSON.stringify(elements.get("bench-compare").children), /Approve Gate/);
    const prevFetchBenchGateSync = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/gates/gate-1/approve")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "approved", resolved_by: "web-reviewer" }),
        };
      }
      if (s.includes("/api/v1/gates?run_id=run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "approved", resolved_by: "web-reviewer" }],
        };
      }
      return prevFetchBenchGateSync(url, initOpts);
    };
    const runGateCard = elements.get("gates-list").children[0];
    const runGateActions = runGateCard.children[runGateCard.children.length - 1];
    const runApproveBtn = runGateActions.children.find((c) => c.textContent === "Approve");
    await runApproveBtn.listeners.get("click")();
    globalThis.fetch = prevFetchBenchGateSync;
    const benchAfterRunApprove = JSON.stringify(elements.get("bench-compare").children);
    assert.match(benchAfterRunApprove, /Gate gate-1: approved/);
    assert.doesNotMatch(benchAfterRunApprove, /Approve Gate/);
    assert.doesNotMatch(benchAfterRunApprove, /Reject Gate/);

    // Loop #36 regression 6 (P3): active refresh updates title when status advances pending -> running.
    resetDashboardState();
    role = "operator";
    runStatus = "pending";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    assert.match(elements.get("active-run-title").textContent, /pending/);
    runStatus = "running";
    await refreshAll(false);
    assert.match(elements.get("active-run-title").textContent, /running/);
    assert.doesNotMatch(elements.get("active-run-title").textContent, /pending/);

    // Loop #37 regression 1 (P2): approving a gate from the run panel while selectBenchmark()
    // is awaiting variant diffs must NOT let the delayed benchmark snapshot restore Approve Gate.
    resetDashboardState();
    role = "operator";
    runStatus = "succeeded";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    let releaseSlowBenchDiff;
    let slowBenchDiffStarted;
    const slowBenchDiffWait = new Promise((resolve) => {
      releaseSlowBenchDiff = resolve;
    });
    const slowBenchDiffReady = new Promise((resolve) => {
      slowBenchDiffStarted = resolve;
    });
    const prevFetchSlowBenchGate = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/variants/")) {
        slowBenchDiffStarted();
        await slowBenchDiffWait;
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/gates/gate-1/approve")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "gate-1", decision: "approved", resolved_by: "web-reviewer" }),
        };
      }
      if (s.includes("/api/v1/gates?run_id=run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "approved", resolved_by: "web-reviewer" }],
        };
      }
      return prevFetchSlowBenchGate(url, initOpts);
    };
    const slowBenchPromise = selectBenchmark("bench-m9-1", false);
    await slowBenchDiffReady;
    const gateCardInFlight = elements.get("gates-list").children[0];
    const gateActionsInFlight = gateCardInFlight.children[gateCardInFlight.children.length - 1];
    const approveInFlightBtn = gateActionsInFlight.children.find((c) => c.textContent === "Approve");
    await approveInFlightBtn.listeners.get("click")();
    releaseSlowBenchDiff();
    await slowBenchPromise;
    globalThis.fetch = prevFetchSlowBenchGate;
    const benchAfterInFlightApprove = JSON.stringify(elements.get("bench-compare").children);
    assert.match(benchAfterInFlightApprove, /Gate gate-1: approved/);
    assert.doesNotMatch(benchAfterInFlightApprove, /Approve Gate/);
    assert.doesNotMatch(benchAfterInFlightApprove, /Reject Gate/);

    // Loop #37 regression 2 (P2): if refreshAll() fails (e.g. /workers HTTP 500) right after
    // approving a gate, both run panel and benchmark panel must stay approved without actions.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    await selectBenchmark("bench-m9-1", false);
    const prevFetchRefreshFailGate = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/gates/gate-1/approve")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "gate-1", decision: "approved", resolved_by: "web-reviewer" }),
        };
      }
      if (s.endsWith("/api/v1/workers")) {
        return { ok: false, status: 500, text: async () => "workers outage" };
      }
      return prevFetchRefreshFailGate(url, initOpts);
    };
    const gateCardFailRefresh = elements.get("gates-list").children[0];
    const gateActionsFailRefresh = gateCardFailRefresh.children[gateCardFailRefresh.children.length - 1];
    const approveFailRefreshBtn = gateActionsFailRefresh.children.find((c) => c.textContent === "Approve");
    await approveFailRefreshBtn.listeners.get("click")();
    globalThis.fetch = prevFetchRefreshFailGate;
    const runGatesAfterRefreshFail = JSON.stringify(elements.get("gates-list").children);
    assert.match(runGatesAfterRefreshFail, /approved/);
    assert.doesNotMatch(runGatesAfterRefreshFail, /Approve/);
    assert.doesNotMatch(runGatesAfterRefreshFail, /Reject/);
    const benchAfterRefreshFail = JSON.stringify(elements.get("bench-compare").children);
    assert.match(benchAfterRefreshFail, /Gate gate-1: approved/);
    assert.doesNotMatch(benchAfterRefreshFail, /Approve Gate/);
    assert.doesNotMatch(benchAfterRefreshFail, /Reject Gate/);

    // Loop #38 regression (P2): >500 gates must NOT evict an approved gate while
    // selectBenchmark() is awaiting variant diffs and the operator switches runs.
    resetDashboardState();
    role = "operator";
    runStatus = "succeeded";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    const manyPendingGates = Array.from({ length: 500 }, (_, i) => ({
      id: `gate-extra-${i}`,
      run_id: "run-other-gate",
      kind: "taste",
      decision: "pending",
      reason: "extra",
      created_at: "2026-12-19T00:00:00Z",
    }));
    manyPendingGates.push({
      id: "gate-1",
      run_id: "run-m9-1",
      kind: "taste",
      decision: "pending",
      reason: "review",
      created_at: "2026-12-19T00:00:00Z",
    });
    let releaseManyBenchDiff;
    let manyBenchDiffStarted;
    const manyBenchDiffWait = new Promise((resolve) => {
      releaseManyBenchDiff = resolve;
    });
    const manyBenchDiffReady = new Promise((resolve) => {
      manyBenchDiffStarted = resolve;
    });
    const prevFetchManyGates = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/gates")) {
        return { ok: true, status: 200, json: async () => manyPendingGates };
      }
      if (s.includes("/variants/")) {
        manyBenchDiffStarted();
        await manyBenchDiffWait;
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/gates/gate-1/approve")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "gate-1", decision: "approved", resolved_by: "web-reviewer" }),
        };
      }
      if (s.includes("/api/v1/gates?run_id=run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "approved", resolved_by: "web-reviewer" }],
        };
      }
      if (s.endsWith("/api/v1/runs/run-other-gate")) {
        return { ok: true, status: 200, json: async () => ({ id: "run-other-gate", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }) };
      }
      if (s.endsWith("/api/v1/runs/run-other-gate/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-other-gate/")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      return prevFetchManyGates(url, initOpts);
    };
    const manyBenchPromise = selectBenchmark("bench-m9-1", false);
    await manyBenchDiffReady;
    const manyGateCard = elements.get("gates-list").children[0];
    const manyGateActions = manyGateCard.children[manyGateCard.children.length - 1];
    const manyApproveBtn = manyGateActions.children.find((c) => c.textContent === "Approve");
    await manyApproveBtn.listeners.get("click")();
    await selectRun("run-other-gate", false);
    releaseManyBenchDiff();
    await manyBenchPromise;
    globalThis.fetch = prevFetchManyGates;
    const benchAfterManyGates = JSON.stringify(elements.get("bench-compare").children);
    assert.match(benchAfterManyGates, /Gate gate-1: approved/);
    assert.doesNotMatch(benchAfterManyGates, /Approve Gate/);
    assert.doesNotMatch(benchAfterManyGates, /Reject Gate/);

    // Loop #41 regression (P2): when selecting an uncached terminal run triggers a post-terminal
    // reload and that second request fails with HTTP 500, confirmed transcript/diff stay visible.
    resetDashboardState();
    role = "operator";
    let termReloadDiffCalls = 0;
    const prevFetchPostTerm500 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" }),
        };
      }
      if (s.includes("/api/v1/runs/run-m9-1/events")) {
        return {
          ok: true,
          status: 200,
          json: async () => [{ seq: 1, run_id: "run-m9-1", type: "run.completed", summary: "ev-initial", ts: "2026-12-19T00:00:01Z" }],
        };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1/diff")) {
        termReloadDiffCalls++;
        if (termReloadDiffCalls === 1) {
          return { ok: true, status: 200, text: async () => "diff --git a/init.txt b/init.txt\n+initial-patch\n" };
        }
        return { ok: false, status: 500, text: async () => "retry diff outage" };
      }
      return prevFetchPostTerm500(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    globalThis.fetch = prevFetchPostTerm500;
    assert.equal(termReloadDiffCalls, 2);
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("transcript-view").children), /ev-initial/);
    assert.match(JSON.stringify(elements.get("diff-view").children), /initial-patch/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.match(elements.get("status-notice").textContent, /Failed to refresh run run-m9-1/);

    // Loop #42 regression 1 (P2): publication-only HTTP 500 on post-terminal reload preserves
    // the confirmed receipt instead of replacing it with an empty error state.
    resetDashboardState();
    role = "operator";
    let termReloadPubCalls = 0;
    const prevFetchPostTermPub500 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-m9-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" }),
        };
      }
      if (pathOf(s).endsWith("/api/v1/runs/run-m9-1/publications")) {
        termReloadPubCalls++;
        if (termReloadPubCalls === 1) {
          return {
            ok: true,
            status: 200,
            json: async () => [
              { id: "pub-init-1", run_id: "run-m9-1", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/1", base_branch: "main", base_commit: "abc12345", intent_digest: "a".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" },
            ],
          };
        }
        return { ok: false, status: 500, text: async () => "publications outage" };
      }
      return prevFetchPostTermPub500(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    globalThis.fetch = prevFetchPostTermPub500;
    assert.equal(termReloadPubCalls, 2);
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-init-1/);
    assert.match(elements.get("status-notice").textContent, /Failed to refresh publications for run run-m9-1/);

    // Loop #42 regression 2 (P2): refreshAll() observing terminal transition and triggering a
    // failing detail reload preserves previously confirmed transcript, diff, and publications.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    await refreshAll(false);
    const prevFetchRefreshTerm500 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-m9-1/events") && !s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [{ seq: 1, run_id: "run-m9-1", type: "progress", summary: "kept-ev", ts: "2026-12-19T00:00:00Z" }],
        };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1/diff")) {
        return { ok: true, status: 200, text: async () => "diff --git a/kept.txt b/kept.txt\n+kept-diff\n" };
      }
      return prevFetchRefreshTerm500(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    assert.match(JSON.stringify(elements.get("transcript-view").children), /kept-ev/);
    assert.match(JSON.stringify(elements.get("diff-view").children), /kept-diff/);
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-run-1/);
    runStatus = "succeeded";
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/runs/run-m9-1/diff")) {
        return { ok: false, status: 500, text: async () => "transient diff failure" };
      }
      return prevFetchRefreshTerm500(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchRefreshTerm500;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("transcript-view").children), /kept-ev/);
    assert.match(JSON.stringify(elements.get("diff-view").children), /kept-diff/);
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-run-1/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.match(elements.get("status-notice").textContent, /Failed to refresh run run-m9-1/);

    // Loop #80 regression: once /diff recovers, the next refreshAll() reloads final terminal details.
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/runs/run-m9-1/diff")) {
        return { ok: true, status: 200, text: async () => "diff --git a/final b/final\n+final-patch\n" };
      }
      return prevFetchRefreshTerm500(url, initOpts);
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchRefreshTerm500;
    assert.match(JSON.stringify(elements.get("diff-view").children), /final-patch/);

    // Loop #43 regression (P2): explicitly clicking the already-selected terminal sidebar item
    // preserves confirmed transcript, diff, and publications on publication-only or detail HTTP 500.
    resetDashboardState();
    role = "operator";
    runStatus = "succeeded";
    await refreshAll(false);
    const prevFetchSidebarReselect = globalThis.fetch;
    const withKeptData = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-m9-1/events") && !s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [{ seq: 1, run_id: "run-m9-1", type: "run.completed", summary: "kept-click-ev", ts: "2026-12-19T00:00:01Z" }],
        };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1/diff")) {
        return { ok: true, status: 200, text: async () => "diff --git a/click.txt b/click.txt\n+kept-click-diff\n" };
      }
      if (pathOf(s).endsWith("/api/v1/runs/run-m9-1/publications")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "pub-click-1", run_id: "run-m9-1", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/1", base_branch: "main", base_commit: "abc12345", intent_digest: "a".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" },
          ],
        };
      }
      return prevFetchSidebarReselect(url, initOpts);
    };
    globalThis.fetch = withKeptData;
    await selectRun("run-m9-1", false);
    assert.match(JSON.stringify(elements.get("transcript-view").children), /kept-click-ev/);
    assert.match(JSON.stringify(elements.get("diff-view").children), /kept-click-diff/);
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-click-1/);
    const getSidebarBtn = () => elements.get("run-list").children[0];
    // Click 1: publication-only HTTP 500.
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/runs/run-m9-1/publications")) {
        return { ok: false, status: 500, text: async () => "pubs 500" };
      }
      return withKeptData(url, initOpts);
    };
    getSidebarBtn().listeners.get("click")();
    await nextTurn();
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-click-1/);
    assert.match(elements.get("status-notice").textContent, /Failed to refresh publications for run run-m9-1/);
    // Click 2: /diff HTTP 500.
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/runs/run-m9-1/diff")) {
        return { ok: false, status: 500, text: async () => "diff 500" };
      }
      return withKeptData(url, initOpts);
    };
    getSidebarBtn().listeners.get("click")();
    await nextTurn();
    globalThis.fetch = prevFetchSidebarReselect;
    assert.match(elements.get("active-run-title").textContent, /succeeded/);
    assert.match(JSON.stringify(elements.get("transcript-view").children), /kept-click-ev/);
    assert.match(JSON.stringify(elements.get("diff-view").children), /kept-click-diff/);
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-click-1/);
    assert.equal(cancelBtn.hidden, true);
    assert.equal(steerInput.disabled, true);
    assert.match(elements.get("status-notice").textContent, /Failed to refresh run run-m9-1/);

    // Loop #44 regression (P2): switching All Runs -> Selected Run while the scope request is
    // pending and then reselecting the same terminal run with a publication HTTP 500 must NOT
    // retain All Runs receipts from another run under Selected Run scope.
    resetDashboardState();
    role = "operator";
    runStatus = "succeeded";
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    // Toggle to All Runs (renders pub-all-1 belonging to run-other).
    await pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: All Runs");
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-all-1/);
    let releasePendingRunScope;
    const pendingRunScopeWait = new Promise((resolve) => {
      releasePendingRunScope = resolve;
    });
    const prevFetchScopeLeak = globalThis.fetch;
    let firstScopeRunReq = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (pathOf(s).endsWith("/api/v1/runs/run-m9-1/publications")) {
        if (firstScopeRunReq) {
          firstScopeRunReq = false;
          await pendingRunScopeWait;
          return {
            ok: true,
            status: 200,
            json: async () => [
              { id: "pub-run-1", run_id: "run-m9-1", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/1", base_branch: "main", base_commit: "abc12345", intent_digest: "a".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" },
            ],
          };
        }
        return { ok: false, status: 500, text: async () => "pubs outage" };
      }
      return prevFetchScopeLeak(url, initOpts);
    };
    const scopeToRunPromise = pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: Selected Run");
    // Stale All Runs receipts must disappear immediately while the Selected Run fetch is pending.
    const pubsWhileScopePending = JSON.stringify(elements.get("publications-list").children);
    assert.doesNotMatch(pubsWhileScopePending, /pub-all-1/);
    assert.doesNotMatch(pubsWhileScopePending, /run-other/);
    assert.match(pubsWhileScopePending, /Loading run publications/);
    await selectRun("run-m9-1", false);
    releasePendingRunScope();
    await scopeToRunPromise;
    globalThis.fetch = prevFetchScopeLeak;
    const pubsAfterScopeLeakAttempt = JSON.stringify(elements.get("publications-list").children);
    assert.doesNotMatch(pubsAfterScopeLeakAttempt, /pub-all-1/);
    assert.doesNotMatch(pubsAfterScopeLeakAttempt, /run-other/);
    assert.match(pubsAfterScopeLeakAttempt, /Failed to load publications/);

    // Loop #51 regression (P3): published PR with requested draft=true and pr_draft=false
    // must NOT display "(draft)".
    const prevFetchReadyPR = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/runs/run-m9-1/publications")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: "pub-ready-1",
              run_id: "run-m9-1",
              mode: "craft",
              publisher: "github",
              repo: "org/repo",
              remote: "origin",
              head_branch: "oap/1",
              base_branch: "main",
              base_commit: "abc12345",
              commit_sha: "def67890",
              intent_digest: "b".repeat(64),
              state: "published",
              draft: true,
              pr_draft: false,
              pr_id: "42",
              pr_number: 42,
              pr_url: "https://github.com/org/repo/pull/42",
              created_at: "2026-12-19T00:00:00Z",
              updated_at: "2026-12-19T00:00:01Z",
            },
          ],
        };
      }
      return prevFetchReadyPR(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    globalThis.fetch = prevFetchReadyPR;
    const readyPRText = JSON.stringify(elements.get("publications-list").children);
    assert.match(readyPRText, /PR 42/);
    assert.doesNotMatch(readyPRText, /\(draft\)/);

    // Loop #53 regression (P3): published PR receipt with only pr_id (empty pr_url)
    // must still display PR receipt identifier.
    const prevFetchPRIDOnly = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url).endsWith("/api/v1/runs/run-m9-1/publications")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: "pub-prid-only-1",
              run_id: "run-m9-1",
              mode: "craft",
              publisher: "github",
              repo: "org/repo",
              remote: "origin",
              head_branch: "oap/1",
              base_branch: "main",
              base_commit: "abc12345",
              commit_sha: "def67890",
              intent_digest: "c".repeat(64),
              state: "published",
              draft: false,
              pr_draft: false,
              pr_id: "77",
              pr_number: 77,
              pr_url: "",
              created_at: "2026-12-19T00:00:00Z",
              updated_at: "2026-12-19T00:00:01Z",
            },
          ],
        };
      }
      return prevFetchPRIDOnly(url, initOpts);
    };
    await selectRun("run-m9-1", false);
    globalThis.fetch = prevFetchPRIDOnly;
    const prIDOnlyText = JSON.stringify(elements.get("publications-list").children);
    assert.match(prIDOnlyText, /PR receipt: 77/);

    // Loop #49 regression (P2): same scenario followed by HTTP 500 on run details
    // must also clear stale All Runs receipts instead of preserving them under Selected Run.
    await pubToggle.listeners.get("click")(); // -> All Runs
    assert.equal(pubToggle.textContent, "Scope: All Runs");
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-all-1/);
    let releasePendingRunScope2;
    const pendingRunScopeWait2 = new Promise((resolve) => {
      releasePendingRunScope2 = resolve;
    });
    const prevFetchScopeDetails500 = globalThis.fetch;
    let firstScopeRunReq2 = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (pathOf(s).endsWith("/api/v1/runs/run-m9-1/publications") && firstScopeRunReq2) {
        firstScopeRunReq2 = false;
        await pendingRunScopeWait2;
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "pub-run-1", run_id: "run-m9-1", mode: "craft", publisher: "git-local", repo: "org/repo", remote: "r", head_branch: "oap/1", base_branch: "main", base_commit: "abc12345", intent_digest: "a".repeat(64), state: "published", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:01Z" },
          ],
        };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        return { ok: false, status: 500, text: async () => "run details outage" };
      }
      return prevFetchScopeDetails500(url, initOpts);
    };
    const scopeToRunPromise2 = pubToggle.listeners.get("click")();
    assert.equal(pubToggle.textContent, "Scope: Selected Run");
    await selectRun("run-m9-1", false);
    releasePendingRunScope2();
    await scopeToRunPromise2;
    globalThis.fetch = prevFetchScopeDetails500;
    const pubsAfterDetails500 = JSON.stringify(elements.get("publications-list").children);
    assert.doesNotMatch(pubsAfterDetails500, /pub-all-1/);
    assert.doesNotMatch(pubsAfterDetails500, /run-other/);
    assert.match(pubsAfterDetails500, /Failed to load publications/);

    // Loop #53 regression (P2): opening a benchmark directly (no selectedRunId) must load
    // fleet-wide gates from /api/v1/gates rather than replacing the panel with an empty list.
    resetDashboardState();
    role = "operator";
    const prevFetchBenchGates = globalThis.fetch;
    let sawFleetGatesReq = false;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/gates")) {
        sawFleetGatesReq = true;
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: "gate-fleet-1",
              run_id: "run-m9-1",
              kind: "publish",
              action: "publish",
              status: "pending",
              reason: "fleet approval needed",
              created_at: "2026-12-19T00:00:00Z",
            },
          ],
        };
      }
      return prevFetchBenchGates(url, initOpts);
    };
    await selectBenchmark("bench-m9-1", false);
    await refreshAll(false);
    globalThis.fetch = prevFetchBenchGates;
    assert.equal(sawFleetGatesReq, true);
    const benchGatesText = JSON.stringify(elements.get("gates-list").children);
    assert.match(benchGatesText, /fleet approval needed/);

    // Loop #59 regression (P2): reselecting the same pending run preserves typed resolution
    // notes, and refreshAll() refreshes benchmark gates even when selectedRunId differs
    // from the displayed benchmark's source_run_id.
    resetDashboardState();
    role = "operator";
    runStatus = "pending";
    let gateOtherApproved = false;
    const prevFetchLoop59 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/gates")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-other", run_id: "run-other", kind: "taste", decision: gateOtherApproved ? "approved" : "pending" },
          ],
        };
      }
      if (s.endsWith("/api/v1/gates?run_id=run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "awaiting approval" },
          ],
        };
      }
      if (s.endsWith("/api/v1/benchmarks/bench-m9-1")) {
        const base = await (await prevFetchLoop59(url, initOpts)).json();
        base.source_run_id = "run-other";
        base.variants[0].gate_id = "gate-other";
        return { ok: true, status: 200, json: async () => base };
      }
      return prevFetchLoop59(url, initOpts);
    };
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    await selectBenchmark("bench-m9-1", false);
    const pendingNoteBeforeReselect = elements.get("gates-list").children[0].children.find((c) => c.className === "gate-note-input");
    assert.ok(pendingNoteBeforeReselect, "expected pending gate-note-input before reselect");
    pendingNoteBeforeReselect.value = "draft";
    gateOtherApproved = true;
    await selectRun("run-m9-1", false);
    await refreshAll(false);
    globalThis.fetch = prevFetchLoop59;
    const pendingNoteAfterReselect = elements.get("gates-list").children[0].children.find((c) => c.className === "gate-note-input");
    assert.equal(pendingNoteAfterReselect, pendingNoteBeforeReselect);
    assert.equal(pendingNoteAfterReselect.value, "draft");
    const benchCompareAfterRefresh = JSON.stringify(elements.get("bench-compare").children);
    assert.doesNotMatch(benchCompareAfterRefresh, /Approve Gate/);
    assert.doesNotMatch(benchCompareAfterRefresh, /Reject Gate/);

    // Loop #60 regression (P2): verify BOTH benchmark and run panels reconcile symmetrically
    // when fleet and scoped gate responses disagree on the same gate bound to bench-m9-1.
    for (const tc of [
      { name: "fleet_approved_scoped_pending", fleetDecision: "approved", scopedDecision: "pending" },
      { name: "scoped_approved_fleet_pending", fleetDecision: "pending", scopedDecision: "approved" },
    ]) {
      resetDashboardState();
      role = "operator";
      runStatus = "pending";
      let resolvedNow = false;
      const prevFetchLoop60 = globalThis.fetch;
      globalThis.fetch = async (url, initOpts) => {
        const s = String(url);
        if (s.endsWith("/api/v1/gates")) {
          return {
            ok: true,
            status: 200,
            json: async () => [
              {
                id: "gate-1",
                run_id: "run-m9-1",
                kind: "taste",
                decision: resolvedNow ? tc.fleetDecision : "pending",
                resolved_by: resolvedNow && tc.fleetDecision === "approved" ? "other-op" : undefined,
              },
            ],
          };
        }
        if (s.endsWith("/api/v1/gates?run_id=run-m9-1")) {
          return {
            ok: true,
            status: 200,
            json: async () => [
              {
                id: "gate-1",
                run_id: "run-m9-1",
                kind: "taste",
                decision: resolvedNow ? tc.scopedDecision : "pending",
                resolved_by: resolvedNow && tc.scopedDecision === "approved" ? "other-op" : undefined,
              },
            ],
          };
        }
        return prevFetchLoop60(url, initOpts);
      };
      await refreshAll(false);
      await selectRun("run-m9-1", false);
      await selectBenchmark("bench-m9-1", false);
      assert.match(JSON.stringify(elements.get("bench-compare").children), /Approve Gate/, tc.name);
      assert.match(JSON.stringify(elements.get("gates-list").children), /"Approve"/, tc.name);
      resolvedNow = true;
      await refreshAll(false);
      globalThis.fetch = prevFetchLoop60;
      const benchAfter = JSON.stringify(elements.get("bench-compare").children);
      const runAfter = JSON.stringify(elements.get("gates-list").children);
      assert.match(benchAfter, /approved/, tc.name);
      assert.doesNotMatch(benchAfter, /Approve Gate/, tc.name);
      assert.doesNotMatch(benchAfter, /Reject Gate/, tc.name);
      assert.match(runAfter, /approved/, tc.name);
      assert.doesNotMatch(runAfter, /"Approve"/, tc.name);
      assert.doesNotMatch(runAfter, /"Reject"/, tc.name);
    }

    // Loop #62 regression (P2): when concurrent same-run reselection completes during an in-flight
    // refreshAll() (making selectionStable=false), newly resolved gate decisions learned by
    // refreshAll() must still rerender #gates-list to remove Approve/Reject buttons.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    let releaseLoop62Refresh;
    let loop62RefreshStarted;
    const loop62RefreshWait = new Promise((resolve) => {
      releaseLoop62Refresh = resolve;
    });
    const loop62RefreshReady = new Promise((resolve) => {
      loop62RefreshStarted = resolve;
    });
    let delayLoop62Refresh = false;
    const prevFetchLoop62 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/gates?run_id=run-m9-1")) {
        if (delayLoop62Refresh) {
          delayLoop62Refresh = false;
          loop62RefreshStarted();
          await loop62RefreshWait;
          return {
            ok: true,
            status: 200,
            json: async () => [
              { id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "approved", resolved_by: "other-op" },
            ],
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-1", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "still pending" },
          ],
        };
      }
      return prevFetchLoop62(url, initOpts);
    };
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    delayLoop62Refresh = true;
    const loop62RefreshPromise = refreshAll(false);
    await loop62RefreshReady;
    await selectRun("run-m9-1", false);
    releaseLoop62Refresh();
    await loop62RefreshPromise;
    globalThis.fetch = prevFetchLoop62;
    const runGatesLoop62 = JSON.stringify(elements.get("gates-list").children);
    assert.match(runGatesLoop62, /approved/);
    assert.doesNotMatch(runGatesLoop62, /"Approve"/);
    assert.doesNotMatch(runGatesLoop62, /"Reject"/);

    // Loop #73 regressions:
    // (1) Reselecting a non-terminal run during a transient /diff HTTP 500 preserves pending gate
    // cards and the operator's unsaved note draft.
    // (2) refreshAll() preserves confirmed run-scoped publication receipts on HTTP 500.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    let failDiffOnce = false;
    let failRunPubsOnce = false;
    const prevFetchLoop73 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (failDiffOnce && s.endsWith("/api/v1/runs/run-m9-1/diff")) {
        failDiffOnce = false;
        return { ok: false, status: 500, text: async () => "diff outage" };
      }
      if (s.endsWith("/api/v1/gates?run_id=run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-loop73", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "review draft" },
          ],
        };
      }
      if (pathOf(s).endsWith("/api/v1/runs/run-m9-1/publications")) {
        if (failRunPubsOnce) {
          failRunPubsOnce = false;
          return { ok: false, status: 500, text: async () => "pubs outage" };
        }
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: "pub-loop73-1",
              run_id: "run-m9-1",
              mode: "craft",
              publisher: "git-local",
              repo: "org/repo",
              remote: "r",
              head_branch: "oap/l73",
              base_branch: "main",
              base_commit: "abc12345",
              intent_digest: "9".repeat(64),
              state: "published",
              pr_id: "73",
              created_at: "2026-12-20T00:00:00Z",
              updated_at: "2026-12-20T00:01:00Z",
            },
          ],
        };
      }
      return prevFetchLoop73(url, initOpts);
    };
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    const noteBefore73 = elements.get("gates-list").children[0].children.find((c) => c.className === "gate-note-input");
    assert.ok(noteBefore73, "expected pending gate-note-input before transient diff 500");
    noteBefore73.value = "draft";
    failDiffOnce = true;
    await selectRun("run-m9-1", false);
    const noteAfter73 = elements.get("gates-list").children[0].children.find((c) => c.className === "gate-note-input");
    assert.equal(noteAfter73, noteBefore73);
    assert.equal(noteAfter73.value, "draft");
    await selectRun("run-m9-1", false);
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-loop73-1/);
    failRunPubsOnce = true;
    await refreshAll(false);
    globalThis.fetch = prevFetchLoop73;
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-loop73-1/);
    assert.match(elements.get("status-notice").textContent, /Failed to refresh publications for run run-m9-1/);

    // Loop #74 regressions:
    // (1) refreshAll() must keep Cancel disabled while a cancel request is in flight so a
    // second click cannot issue a duplicate cancellation request.
    // (2) Transient /auth/me HTTP 500 fails closed to viewer mode yet preserves unsaved
    // gate note drafts once operator auth recovers, and resetDashboardState() clears them.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    let cancelCalls = 0;
    let releaseCancelReq;
    const cancelReqWait = new Promise((resolve) => {
      releaseCancelReq = resolve;
    });
    let failAuthOnce = false;
    const prevFetchLoop74 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (failAuthOnce && s.includes("/api/v1/auth/me")) {
        failAuthOnce = false;
        return { ok: false, status: 500, text: async () => "auth outage" };
      }
      if (s.endsWith("/api/v1/runs/run-m9-1/cancel") && initOpts?.method === "POST") {
        cancelCalls++;
        await cancelReqWait;
        return { ok: true, status: 202, json: async () => ({ run_id: "run-m9-1", cancel_requested: true, http_status: 202 }) };
      }
      if (s.endsWith("/api/v1/gates?run_id=run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-loop74", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "draft across auth outage" },
          ],
        };
      }
      return prevFetchLoop74(url, initOpts);
    };
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    const firstCancel = cancelBtn.listeners.get("click")();
    await refreshAll(false);
    assert.equal(cancelBtn.disabled, true);
    await cancelBtn.listeners.get("click")();
    assert.equal(cancelCalls, 1);
    releaseCancelReq();
    await firstCancel;

    const noteBefore74 = elements.get("gates-list").children[0].children.find((c) => c.className === "gate-note-input");
    assert.ok(noteBefore74, "expected pending gate-note-input before transient auth 500");
    noteBefore74.value = "draft";
    failAuthOnce = true;
    await refreshAll(false);
    assert.match(JSON.stringify(elements.get("gates-list").children), /Read-only viewer role/);
    await refreshAll(false);
    const noteAfter74 = elements.get("gates-list").children[0].children.find((c) => c.className === "gate-note-input");
    assert.ok(noteAfter74, "expected operator gate-note-input after auth recovery");
    assert.equal(noteAfter74.value, "draft");

    resetDashboardState();
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    const noteAfterReset74 = elements.get("gates-list").children[0].children.find((c) => c.className === "gate-note-input");
    assert.equal(noteAfterReset74.value, "");
    globalThis.fetch = prevFetchLoop74;

    // Loop #77 regression: if a benchmark's referenced gate was missing from the initial
    // selectBenchmark() snapshot, a later refreshAll() returning that gate adds approval controls.
    resetDashboardState();
    role = "operator";
    let includeLateGate77 = false;
    const prevFetchLoop77 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/benchmarks/bench-m9-1")) {
        const base = await (await prevFetchLoop77(url, initOpts)).json();
        base.variants[0].gate_id = "gate-late-77";
        return { ok: true, status: 200, json: async () => base };
      }
      if (s.endsWith("/api/v1/gates")) {
        return {
          ok: true,
          status: 200,
          json: async () =>
            includeLateGate77
              ? [{ id: "gate-late-77", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "late gate" }]
              : [],
        };
      }
      return prevFetchLoop77(url, initOpts);
    };
    await refreshAll(false);
    await selectBenchmark("bench-m9-1", false);
    assert.doesNotMatch(JSON.stringify(elements.get("bench-compare").children), /Approve Gate/);
    includeLateGate77 = true;
    await refreshAll(false);
    globalThis.fetch = prevFetchLoop77;
    const benchAfterLateGate = JSON.stringify(elements.get("bench-compare").children);
    assert.match(benchAfterLateGate, /Approve Gate/);
    assert.match(benchAfterLateGate, /Reject Gate/);

    // Loop #79 regressions:
    // (1) HTTP 401 clears any stale bearer token from sessionStorage so OIDC sign-in recovery
    // is not shadowed by the expired Authorization header.
    // (2) syncSelectedRunStatus() updates active title and sidebar when a pending run starts running.
    resetDashboardState();
    role = "operator";
    runStatus = "pending";
    const prevFetchLoop79 = globalThis.fetch;
    t.mock.timers.enable({ apis: ["setInterval"] });
    let streamController79;
    let statusReads = 0;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/runs/run-m9-1")) {
        statusReads++;
      }
      if (s.includes("stream=1")) {
        return new Response(
          new ReadableStream({
            start(c) {
              streamController79 = c;
            },
          }),
        );
      }
      return prevFetchLoop79(url, initOpts);
    };
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    assert.match(elements.get("active-run-title").textContent, /pending/);
    runStatus = "running";
    // Leave SSE open with zero events to verify pending status polling transitions to running.
    t.mock.timers.tick(650);
    await nextTurn();
    assert.match(elements.get("active-run-title").textContent, /running/);
    assert.match(JSON.stringify(elements.get("run-list").children), /running/);
    const readsWhileRunning = statusReads;
    t.mock.timers.tick(1000);
    await nextTurn();
    assert.equal(statusReads, readsWhileRunning, "a running stream must stop pending-status polls");
    t.mock.timers.reset();
    streamController79.close();
    // Let the closed stream's status probe finish before swapping fetch for the 401 scenario below.
    await nextTurn();

    sessionStorage.setItem("oap_api_token", "expired-tok");
    globalThis.fetch = async (url) => {
      if (String(url).includes("/api/v1/auth/me")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ authenticated: false, auth_method: "none", oidc_login_enabled: true }),
        };
      }
      return { ok: false, status: 401, text: async () => "expired" };
    };
    await refreshAll(false);
    globalThis.fetch = prevFetchLoop79;
    assert.equal(sessionKV.has("oap_api_token"), false);
    assert.equal(elements.get("oidc-login-link").hidden, false);
    assert.match(elements.get("status-notice").textContent, /Authentication required/);

    // Loop #84 regression: delayed global gates response resolving a gate must re-render
    // active pending gate controls even when the selected run changed during the refresh.
    resetDashboardState();
    role = "operator";
    runStatus = "running";
    let releaseDelayedGlobalGates;
    const delayedGlobalGatesWait = new Promise((resolve) => {
      releaseDelayedGlobalGates = resolve;
    });
    const prevFetchLoop84 = globalThis.fetch;
    let delayNextGlobalGates = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("stream=1")) {
        return new Response("");
      }
      if (s.endsWith("/api/v1/gates")) {
        if (delayNextGlobalGates) {
          delayNextGlobalGates = false;
          await delayedGlobalGatesWait;
          return {
            ok: true,
            status: 200,
            json: async () => [
              { id: "gate-84", run_id: "run-m9-1", kind: "taste", decision: "approved", reason: "loop84" },
            ],
          };
        }
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.endsWith("/api/v1/gates?run_id=run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "gate-84", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "loop84" },
          ],
        };
      }
      return prevFetchLoop84(url, initOpts);
    };
    const delayedRefresh84 = refreshAll(false);
    await selectRun("run-m9-1", false);
    assert.match(JSON.stringify(elements.get("gates-list").children), /"textContent":"Approve"/);
    releaseDelayedGlobalGates();
    await delayedRefresh84;
    globalThis.fetch = prevFetchLoop84;
    const gatesAfterLoop84 = JSON.stringify(elements.get("gates-list").children);
    assert.match(gatesAfterLoop84, /approved/);
    assert.doesNotMatch(gatesAfterLoop84, /"textContent":"Approve"/);
    assert.doesNotMatch(gatesAfterLoop84, /"textContent":"Reject"/);

    // Loop #91 regression: benchmark loading must retain referenced gates discovered by a
    // concurrent refreshAll() while variant diffs were still in flight.
    resetDashboardState();
    role = "operator";
    let releaseBenchDiff91;
    const benchDiffWait91 = new Promise((resolve) => {
      releaseBenchDiff91 = resolve;
    });
    let includeGate91 = false;
    const prevFetchLoop91 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/benchmarks/bench-91/variants/") && s.endsWith("/diff")) {
        await benchDiffWait91;
        return { ok: true, status: 200, text: async () => "diff --git a/a b/a\n" };
      }
      if (s.endsWith("/api/v1/benchmarks/bench-91")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "bench-91",
            source_run_id: "run-m9-1",
            repo: "org/repo",
            base_commit: "abc1234567890",
            created_at: "2026-12-20T00:00:00Z",
            overall_verdict: "AMBIGUOUS",
            variants: [{ variant: "v1", run_id: "run-v1", verdict: "AMBIGUOUS", gate_id: "gate-91", score: 0.5 }],
          }),
        };
      }
      if (s.endsWith("/api/v1/gates") || s.endsWith("/api/v1/gates?run_id=run-m9-1")) {
        return {
          ok: true,
          status: 200,
          json: async () =>
            includeGate91
              ? [{ id: "gate-91", run_id: "run-m9-1", kind: "taste", decision: "pending", reason: "loop91" }]
              : [],
        };
      }
      return prevFetchLoop91(url, initOpts);
    };
    const pendingBench91 = selectBenchmark("bench-91", false);
    includeGate91 = true;
    await refreshAll(false);
    releaseBenchDiff91();
    await pendingBench91;
    globalThis.fetch = prevFetchLoop91;
    const benchAfterLoop91 = JSON.stringify(elements.get("bench-compare").children);
    assert.match(benchAfterLoop91, /Approve Gate/);
    assert.match(benchAfterLoop91, /Reject Gate/);

    // Loop #98 regression: command-backed resume hint includes --publisher-cmd and --verify-runner-cmd.
    resetDashboardState();
    role = "operator";
    const prevFetchLoop98 = globalThis.fetch;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (pathOf(s).endsWith("/api/v1/runs/run-m9-1/publications")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: "pub-cmd-98",
              run_id: "run-m9-1",
              mode: "craft",
              publisher: "COMMAND",
              verify_runner: "COMMAND",
              repo: "org/repo",
              remote: "r",
              head_branch: "oap/cmd98",
              base_branch: "main",
              base_commit: "abc12345",
              intent_digest: "a".repeat(64),
              state: "failed",
              created_at: "2026-12-20T00:00:00Z",
              updated_at: "2026-12-20T00:00:00Z",
            },
            {
              id: "pub-local-98",
              run_id: "run-m9-1",
              mode: "craft",
              publisher: "git-local",
              verify_runner: "docker",
              repo: "org/repo",
              remote: "r",
              head_branch: "oap/loc98",
              base_branch: "main",
              base_commit: "abc12345",
              intent_digest: "b".repeat(64),
              state: "failed",
              created_at: "2026-12-20T00:00:00Z",
              updated_at: "2026-12-20T00:00:00Z",
            },
          ],
        };
      }
      return prevFetchLoop98(url, initOpts);
    };
    await refreshAll(false);
    await selectRun("run-m9-1", false);
    globalThis.fetch = prevFetchLoop98;
    const pubCards98 = elements.get("publications-list").children;
    const cmdCard98 = JSON.stringify(pubCards98[0]);
    const localCard98 = JSON.stringify(pubCards98[1]);
    assert.match(cmdCard98, /--publisher-cmd <path>/);
    assert.match(cmdCard98, /--verify-runner-cmd <path>/);
    assert.doesNotMatch(localCard98, /--publisher-cmd/);
    assert.doesNotMatch(localCard98, /--verify-runner-cmd/);
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});

test("NOW A continuity: preserves deep links across 401, appends transcript without replacing nodes, labels spawn/publish gates, and retains stale evidence", async () => {
  const makeNode = (tag) => {
    const attrs = new Map();
    return {
      tagName: tag,
      className: "",
      textContent: "",
      href: "",
      type: "",
      value: "",
      hidden: false,
      scrollTop: 0,
      scrollHeight: 100,
      clientHeight: 100,
      children: [],
      listeners: new Map(),
      appendChild(child) {
        if (child && child.isFragment) {
          this.children.push(...child.children);
        } else {
          this.children.push(child);
        }
        return child;
      },
      replaceChildren(...nodes) {
        this.children = [...nodes];
      },
      addEventListener(ev, fn) {
        this.listeners.set(ev, fn);
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      getAttribute(k) {
        return attrs.get(k) ?? null;
      },
      scrollIntoView() {
        scrolledIntoView.push(this);
      },
      focus(opts) {
        focusCalls.push({ el: this, opts });
      },
      querySelector() {
        return null;
      },
    };
  };

  const scrolledIntoView = [];
  const focusCalls = [];
  const elements = new Map(
    [
      "auth-form",
      "token-input",
      "token-clear-btn",
      "oidc-auth-bar",
      "oidc-user-pill",
      "oidc-login-link",
      "oidc-logout-btn",
      "queue-pill",
      "meat-proxy-pill",
      "status-notice",
      "run-list",
      "bench-list",
      "active-run-title",
      "run-meta",
      "sync-status",
      "cancel-run-btn",
      "copy-link-btn",
      "steer-form",
      "steer-input",
      "search-input",
      "search-matches",
      "copy-transcript-btn",
      "transcript-view",
      "jump-latest-btn",
      "verify-status",
      "diff-stats",
      "copy-diff-btn",
      "diff-view",
      "gates-list",
      "pub-scope-toggle",
      "publications-list",
      "workers-list",
      "schedules-list",
      "bench-title",
      "bench-summary",
      "bench-compare",
    ].map((id) => [id, makeNode("div")]),
  );

  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;
  const origClearInterval = globalThis.clearInterval;

  const store = new Map();
  globalThis.sessionStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };
  const pushed = [];
  const windowListeners = new Map();
  const intervalCallbacks = new Map();
  let nextIntervalId = 1;
  const applyLocation = (rawTarget) => {
    const u = new URL(rawTarget, "http://127.0.0.1");
    globalThis.window.location.pathname = u.pathname;
    globalThis.window.location.hash = u.hash;
    globalThis.window.location.href = u.href;
  };
  globalThis.clearInterval = (id) => {
    intervalCallbacks.delete(id);
  };
  globalThis.window = {
    location: { pathname: "/runs/run-deep-1", hash: "#seq=2", origin: "http://127.0.0.1", href: "http://127.0.0.1/runs/run-deep-1#seq=2" },
    history: {
      pushState: (_s, _t, p) => {
        pushed.push(p);
        applyLocation(p);
      },
    },
    setInterval: (fn) => {
      const id = nextIntervalId++;
      intervalCallbacks.set(id, fn);
      return id;
    },
    clearInterval: (id) => {
      intervalCallbacks.delete(id);
    },
    addEventListener: (ev, fn) => {
      windowListeners.set(ev, fn);
    },
  };
  globalThis.document = {
    visibilityState: "visible",
    getElementById: (id) => elements.get(id) ?? null,
    createElement: (tag) => makeNode(tag),
    createDocumentFragment: () => ({ isFragment: true, children: [], appendChild(c) { this.children.push(c); } }),
  };

  let authOK = false;
  let networkDown = false;
  let runEvents = [
    { id: "e1", run_id: "run-deep-1", seq: 1, type: "output.stdout", timestamp: "2026-12-21T14:00:00Z", summary: "line 1" },
    { id: "e2", run_id: "run-deep-1", seq: 2, type: "output.stdout", timestamp: "2026-12-21T14:00:01Z", summary: "line 2" },
    { id: "e3", run_id: "run-deep-1", seq: 3, type: "verify.finished", timestamp: "2026-12-21T14:00:02Z", summary: "verify exited with code 0", metadata: { exit_code: "0" } },
  ];
  let otherEvents = [
    { id: "o1", run_id: "run-other-2", seq: 1, type: "output.stdout", timestamp: "2026-12-21T14:01:00Z", summary: "other 1" },
  ];
  let runStatus = "running";
  let streamOpenCount = 0;
  let failNextStream = false;
  let nextStreamStatus = 0;
  let failInitialLoad = false;
  let failGatesPoll = false;
  let gatesFixture = [
    { id: "g-spawn", run_id: "run-deep-1", kind: "accountability", decision: "pending", reason: "spawn child", metadata: { action: "spawn", child_run_id: "run-c1" }, created_at: "2026-12-21T14:00:00Z" },
    { id: "g-pub", run_id: "run-deep-1", kind: "accountability", decision: "pending", reason: "publish pr", metadata: { action: "publish" }, created_at: "2026-12-21T14:00:01Z" },
  ];
  let gateStatsFixture = { total: 2, pending: 2, approved: 0, rejected: 0, by_kind: {}, meat_proxy_count: 0, meat_proxy_ratio: 0 };
  let deferredHealth;
  let healthCalls = 0;
  let workerCountOverride = 1;
  const encoder = new TextEncoder();
  let streamController;

  const fireFleetTick = async () => {
    assert.equal(intervalCallbacks.size, 1, "expected a single active fleet poll");
    const [tick] = intervalCallbacks.values();
    tick();
    await nextTurn();
  };

  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("/api/v1/auth/me")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ authenticated: authOK, auth_method: authOK ? "bearer" : "none", role: "operator", oidc_login_enabled: true }),
      };
    }
    if (!authOK) {
      return { ok: false, status: 401, json: async () => ({ error: "unauthorized" }) };
    }
    if (networkDown) {
      throw new TypeError("Failed to fetch");
    }
    if (s.includes("stream=1")) {
      if (nextStreamStatus > 0) {
        const st = nextStreamStatus;
        nextStreamStatus = 0;
        return { ok: false, status: st, text: async () => "forbidden" };
      }
      if (failNextStream) {
        failNextStream = false;
        throw new TypeError("SSE dropped");
      }
      streamOpenCount++;
      const body = new ReadableStream({
        start(ctrl) {
          streamController = ctrl;
        },
      });
      return { ok: true, status: 200, body };
    }
    if (s.includes("/api/v1/health")) {
      healthCalls++;
      if (deferredHealth) {
        const d = deferredHealth;
        deferredHealth = undefined;
        return d.promise;
      }
      return { ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 0, chore_queued: 0 }, workers_online: workerCountOverride }) };
    }
    if (s.includes("/api/v1/workers")) {
      return {
        ok: true,
        status: 200,
        json: async () => Array.from({ length: workerCountOverride }, (_, i) => ({ id: `w-${i}`, status: "online", active_runs: 0, max_concurrent: 1, last_seen_at: "2026-12-21T14:00:00Z" })),
      };
    }
    if (s.includes("/api/v1/gates/stats")) {
      return { ok: true, status: 200, json: async () => gateStatsFixture };
    }
    if (s.includes("/api/v1/runs/run-other-2/events")) {
      return { ok: true, status: 200, json: async () => otherEvents };
    }
    if (s.includes("/api/v1/runs/run-other-2/diff")) {
      return { ok: true, status: 200, text: async () => "" };
    }
    if (s.includes("/api/v1/runs/run-other-2/publications")) {
      return { ok: true, status: 200, json: async () => [] };
    }
    if (s.includes("/api/v1/runs/run-other-2")) {
      return { ok: true, status: 200, json: async () => ({ id: "run-other-2", worker_id: "worker-other", mode: "craft", status: "failed", repo: "org/repo", harness: "exec", created_at: "2026-12-21T14:01:00Z", updated_at: "2026-12-21T14:01:02Z" }) };
    }
    if (s.includes("/api/v1/runs/run-incomplete-4/events")) {
      return {
        ok: true,
        status: 200,
        json: async () => [
          { id: "i1", run_id: "run-incomplete-4", seq: 1, type: "verify.finished", timestamp: "2026-12-21T14:00:02Z", summary: "verify exited with code 0", metadata: { exit_code: "0" } },
          { id: "i2", run_id: "run-incomplete-4", seq: 2, type: "verify.started", timestamp: "2026-12-21T14:00:03Z", summary: "starting verify" },
        ],
      };
    }
    if (s.includes("/api/v1/runs/run-incomplete-4/diff")) {
      return { ok: true, status: 200, text: async () => "" };
    }
    if (s.includes("/api/v1/runs/run-incomplete-4/publications")) {
      return { ok: true, status: 200, json: async () => [] };
    }
    if (s.includes("/api/v1/runs/run-incomplete-4")) {
      return { ok: true, status: 200, json: async () => ({ id: "run-incomplete-4", worker_id: "worker-fedora-01", mode: "craft", status: "failed", repo: "org/repo", harness: "exec", created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:03Z" }) };
    }
    if (s.includes("/api/v1/benchmarks/bench-42")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ id: "bench-42", repo: "org/repo", base_commit: "abc", status: "completed", variants: [], created_at: "2026-12-21T14:00:00Z" }),
      };
    }
    if (s.includes("/api/v1/runs/run-deep-1") && failInitialLoad) {
      throw new TypeError("temporary blip");
    }
    if (s.includes("/api/v1/runs/run-deep-1/events")) {
      return { ok: true, status: 200, json: async () => runEvents };
    }
    if (s.includes("/api/v1/runs/run-deep-1/diff")) {
      return { ok: true, status: 200, text: async () => "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n" };
    }
    if (s.includes("/api/v1/runs/run-deep-1/publications")) {
      return { ok: true, status: 200, json: async () => [] };
    }
    if (s.includes("/api/v1/runs/run-deep-1")) {
      return { ok: true, status: 200, json: async () => ({ id: "run-deep-1", worker_id: "worker-fedora-01", mode: "craft", status: runStatus, repo: "org/repo", harness: "exec", created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:02Z" }) };
    }
    if (s.includes("/api/v1/runs?")) {
      return { ok: true, status: 200, json: async () => [{ id: "run-deep-1", worker_id: "worker-fedora-01", mode: "craft", status: runStatus, repo: "org/repo", harness: "exec", created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:02Z" }] };
    }
    if (s.includes("/api/v1/gates")) {
      if (failGatesPoll) {
        return { ok: false, status: 503, json: async () => ({ error: "gates unavailable" }) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => gatesFixture,
      };
    }
    return { ok: true, status: 200, json: async () => [] };
  };

  try {
    // 1. Unauthenticated deep link MUST NOT push "/" and MUST wire OIDC login href with next + seq.
    await init();
    assert.equal(pushed.length, 0, "401 must not wipe deep-link route");
    assert.equal(elements.get("oidc-login-link").href, "/auth/login?next=%2Fruns%2Frun-deep-1&seq=2");

    // 2. After auth succeeds, loads deep-linked run, scrolls anchor #seq=2 into view, surfaces worker, verify badge, and action-specific gates.
    authOK = true;
    store.set("oap_api_token", "tok-ok");
    await refreshAll(true);
    await selectRun("run-deep-1", false);
    assert.match(JSON.stringify(elements.get("run-meta").children), /worker-fedora-01/);
    assert.equal(elements.get("verify-status").textContent, "Verification passed");
    assert.equal(elements.get("transcript-view").children[1].className, "log-line anchored");
    assert.equal(scrolledIntoView.at(-1), elements.get("transcript-view").children[1], "initial anchored row must scroll into view");
    const gatesJSON = JSON.stringify(elements.get("gates-list").children);
    assert.match(gatesJSON, /Approve child execution/);
    assert.match(gatesJSON, /Approve publication intent/);
    assert.match(gatesJSON, /host-local publish gates remain on the publishing host/);

    // 3. Append-only SSE update preserves existing DOM nodes and shows jump-latest when scrolled up (anchored on #seq=2).
    const transcriptEl = elements.get("transcript-view");
    const firstRowBefore = transcriptEl.children[0];
    transcriptEl.scrollHeight = 500;
    transcriptEl.clientHeight = 100;
    transcriptEl.scrollTop = 20;
    assert.equal(streamController !== undefined, true);
    const ev4 = { id: "e4", run_id: "run-deep-1", seq: 4, type: "output.stdout", timestamp: "2026-12-21T14:00:03Z", summary: "line 4" };
    streamController.enqueue(encoder.encode(`id: 4\nevent: oap-event\ndata: ${JSON.stringify(ev4)}\n\n`));
    await nextTurn();
    assert.equal(transcriptEl.children.length, 4);
    assert.equal(transcriptEl.children[0], firstRowBefore, "existing transcript DOM node must be preserved on SSE append");
    assert.equal(transcriptEl.scrollTop, 20, "scrolled-up reader must not be pulled to tail");
    assert.equal(elements.get("jump-latest-btn").hidden, false);
    assert.match(elements.get("jump-latest-btn").textContent, /1 new event/);

    // 4. Jump to latest clears anchor highlight, removes #seq from route, and resumes tail-follow.
    elements.get("jump-latest-btn").listeners.get("click")();
    assert.equal(transcriptEl.children[1].className, "log-line");
    assert.equal(globalThis.window.location.hash, "");
    assert.equal(globalThis.window.location.pathname, "/runs/run-deep-1");

    // 5. Same-run popstate restores #seq=1 highlight and scroll position; returning to unanchored route scrolls to tail and clears unseen count.
    applyLocation("/runs/run-deep-1#seq=1");
    windowListeners.get("popstate")();
    assert.equal(transcriptEl.children[0].className, "log-line anchored");
    assert.equal(scrolledIntoView.at(-1), transcriptEl.children[0]);
    transcriptEl.scrollHeight = 600;
    transcriptEl.scrollTop = 10;
    applyLocation("/runs/run-deep-1");
    windowListeners.get("popstate")();
    assert.equal(transcriptEl.children[0].className, "log-line");
    assert.equal(transcriptEl.scrollTop, 600);
    assert.equal(elements.get("jump-latest-btn").hidden, true);

    // 6. Switching to another run clears the previous run's hash anchor and reports unrecorded verify properly.
    await selectRun("run-other-2", true);
    assert.equal(globalThis.window.location.pathname, "/runs/run-other-2");
    assert.equal(globalThis.window.location.hash, "", "explicit run switch must not leak previous #seq hash");
    assert.equal(elements.get("verify-status").textContent, "Not recorded");
    assert.equal(elements.get("transcript-view").children[0].className, "log-line");

    // 7. Newer verify.started overrides older verify.finished (incomplete, not passed).
    await selectRun("run-incomplete-4", true);
    assert.equal(elements.get("verify-status").textContent, "Verification incomplete");

    // 8. Return to running run-deep-1: unrelated fleet poll success MUST NOT clear an active SSE stream failure.
    failNextStream = true;
    await selectRun("run-deep-1", true);
    await nextTurn();
    assert.match(elements.get("status-notice").textContent, /Disconnected/, "SSE failure must mark view stale");
    const gapNodesBefore = elements.get("transcript-view").children.filter((n) => n.className === "transcript-gap").length;
    assert.equal(gapNodesBefore, 1);
    await fireFleetTick();
    assert.match(elements.get("status-notice").textContent, /Disconnected/, "fleet poll success must not clear active SSE failure");

    // 9. Refresh failure on already-loaded run retains transcript; subsequent fleet poll retries selectRun and reconnects SSE.
    const streamsBeforeOffline = streamOpenCount;
    networkDown = true;
    await selectRun("run-deep-1", false);
    assert.equal(elements.get("transcript-view").children.length >= 3, true, "offline refresh must retain previously loaded transcript");
    assert.match(elements.get("status-notice").textContent, /Disconnected — Failed to refresh run run-deep-1; showing stale data/);
    assert.equal(elements.get("cancel-run-btn").disabled, true);
    networkDown = false;
    await fireFleetTick();
    assert.equal(streamOpenCount > streamsBeforeOffline, true, "fleet recovery must retry selectRun and reconnect SSE");
    assert.match(elements.get("status-notice").textContent, /Reconnected — synced/);

    // 10. Overlapping fleet polls serialize so a delayed earlier poll cannot overwrite newer state.
    let resolveSlow;
    deferredHealth = { promise: new Promise((resolve) => { resolveSlow = resolve; }) };
    const callsBeforePoll = healthCalls;
    await fireFleetTick();
    assert.equal(healthCalls, callsBeforePoll + 1, "the first poll must reach the held health request");
    const callsWhileInFlight = healthCalls;
    await fireFleetTick();
    assert.equal(healthCalls, callsWhileInFlight, "overlapping fleet poll tick must not fire while previous tick is in flight");
    workerCountOverride = 2;
    resolveSlow({ ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 0, chore_queued: 0 }, workers_online: 1 }) });
    await nextTurn();

    // 11. SSE 403 marks stream stale and disables controls even when fleet polls succeed;
    // switching to another run clears the stopped-stream banner and previous run timestamps.
    nextStreamStatus = 403;
    await selectRun("run-deep-1", true);
    await nextTurn();
    assert.match(elements.get("status-notice").textContent, /Live stream stopped \(HTTP 403\)/);
    assert.equal(elements.get("cancel-run-btn").disabled, true);
    await fireFleetTick();
    assert.match(elements.get("status-notice").textContent, /Live stream stopped \(HTTP 403\)/);
    await selectRun("run-other-2", true);
    assert.equal(elements.get("status-notice").textContent, "", "switching runs must clear previous run stale banner");
    await selectRun("run-deep-1", true);

    // 12. Benchmark route takes precedence for OIDC login link even while a run stays selected.
    applyLocation("/benchmarks/bench-42");
    await selectBenchmark("bench-42", false);
    assert.equal(elements.get("oidc-login-link").href, "/auth/login?next=%2Fbenchmarks%2Fbench-42");
    applyLocation("/runs/run-deep-1");

    // 13. Resetting dashboard state clears previous account run metadata immediately;
    // retryable initial load failure retries on fleet poll, and permanent 404 stops retrying.
    assert.match(JSON.stringify(elements.get("run-meta").children), /worker-fedora-01/);
    resetDashboardState();
    assert.equal(elements.get("run-meta").children.length, 0, "resetDashboardState must clear previous account metadata");
    failInitialLoad = true;
    await selectRun("run-deep-1", false);
    assert.match(elements.get("status-notice").textContent, /Failed to load run run-deep-1/);
    failInitialLoad = false;
    await fireFleetTick();
    assert.match(JSON.stringify(elements.get("run-meta").children), /worker-fedora-01/, "fleet poll must retry failed initial run load");

    // 14. Full-refresh retry respects fleetPollInFlight serialization.
    resetDashboardState();
    networkDown = true;
    await refreshAll(true);
    networkDown = false;
    let resolveInitialRetry;
    deferredHealth = { promise: new Promise((resolve) => { resolveInitialRetry = resolve; }) };
    const callsBeforeRetry = healthCalls;
    await fireFleetTick();
    assert.equal(healthCalls, callsBeforeRetry + 1, "the recovery poll must reach the held health request");
    const retryCalls = healthCalls;
    await fireFleetTick();
    assert.equal(healthCalls, retryCalls, "overlapping full-refresh retry tick must wait for in-flight refresh");
    resolveInitialRetry({ ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 0, chore_queued: 0 }, workers_online: 1 }) });
    await nextTurn();

    // 15. Retryable 503 followed by permanent 404 stops automatic retries, and switching runs clears the 404 error notice.
    resetDashboardState();
    const baseFetch = globalThis.fetch;
    let permanentCalls = 0;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/runs/run-deep-1")) {
        permanentCalls++;
        return { ok: false, status: permanentCalls === 1 ? 503 : 404, json: async () => ({ error: "err" }) };
      }
      return baseFetch(url, initOpts);
    };
    await selectRun("run-deep-1", true);
    await fireFleetTick();
    await fireFleetTick();
    globalThis.fetch = baseFetch;
    assert.equal(permanentCalls, 2, "permanent HTTP 404 after 503 must stop automatic retries");
    assert.match(elements.get("status-notice").textContent, /Failed to load run run-deep-1/);
    await selectRun("run-other-2", true);
    assert.equal(elements.get("status-notice").textContent, "", "switching runs must clear previous permanent 404 notice");

    // 16. Already-loaded run receiving 503 then 404 retains transcript, stays stale (controls disabled), and stops automatic retries.
    resetDashboardState();
    await selectRun("run-deep-1", true);
    const loadedTranscriptCount = elements.get("transcript-view").children.length;
    assert.equal(loadedTranscriptCount >= 3, true);
    let refreshPermanentCalls = 0;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).endsWith("/api/v1/runs/run-deep-1")) {
        refreshPermanentCalls++;
        return { ok: false, status: refreshPermanentCalls === 1 ? 503 : 404, json: async () => ({ error: "err" }) };
      }
      return baseFetch(url, initOpts);
    };
    await selectRun("run-deep-1", false);
    runStatus = "succeeded";
    await fireFleetTick();
    await fireFleetTick();
    globalThis.fetch = baseFetch;
    assert.equal(refreshPermanentCalls, 2, "preserveExistingOnError must stop retrying after permanent 404 even on terminal transition");
    assert.equal(elements.get("transcript-view").children.length, loadedTranscriptCount, "permanent refresh 404 must retain existing transcript");
    assert.match(elements.get("sync-status").textContent, /Stale/, "permanent refresh 404 must keep cached run marked stale");
    assert.equal(elements.get("cancel-run-btn").disabled, true, "permanent refresh 404 must keep mutating controls disabled");
    assert.equal(elements.get("steer-input").disabled, true, "permanent refresh 404 must keep steer input disabled");

    // 17. Disconnected stream whose run turns terminal reconciles banner cleanly instead of keeping "Disconnected".
    resetDashboardState();
    let termRunStatus = "running";
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-term-gap") && s.includes("stream=1")) {
        throw new TypeError("SSE dropped");
      }
      if (s.includes("/api/v1/runs/run-term-gap/events")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.includes("/api/v1/runs/run-term-gap/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-term-gap/publications")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.includes("/api/v1/runs/run-term-gap")) {
        return { ok: true, status: 200, json: async () => ({ id: "run-term-gap", worker_id: "w1", mode: "craft", status: termRunStatus, repo: "org/repo", harness: "exec", created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:02Z" }) };
      }
      return baseFetch(url, initOpts);
    };
    await selectRun("run-term-gap", true);
    await nextTurn();
    assert.match(elements.get("status-notice").textContent, /Disconnected/);
    termRunStatus = "succeeded";
    await selectRun("run-term-gap", false);
    globalThis.fetch = baseFetch;
    assert.match(elements.get("status-notice").textContent, /Reconnected — synced/, "terminal refresh after SSE drop must clear Disconnected banner");
    assert.doesNotMatch(elements.get("status-notice").textContent, /Disconnected/);

    // 18. Fleet polling refreshes gates & gate stats while preserving pending note drafts,
    // restores run-list and gate-note focus with { preventScroll: true }, and marks fleet stale if gates fail.
    resetDashboardState();
    runStatus = "running";
    await selectRun("run-deep-1", true);
    await refreshAll(false);
    const activeRunBtn = elements.get("run-list").children[0];
    assert.equal(activeRunBtn !== undefined, true);
    globalThis.document.activeElement = activeRunBtn;
    focusCalls.length = 0;
    await fireFleetTick();
    assert.equal(focusCalls.length >= 1, true, "expected run-list focus restoration during fleet poll");
    assert.deepEqual(focusCalls.at(-1).opts, { preventScroll: true }, "run-list focus restore must pass preventScroll: true");

    // Draft note on g-pub while CLI resolves g-spawn; focus inside g-pub note input must restore with preventScroll: true.
    const pubCardBefore = elements.get("gates-list").children[1];
    const pubNoteInput = pubCardBefore.children.find((c) => c.className === "gate-note-input");
    assert.equal(pubNoteInput !== undefined, true);
    pubNoteInput.value = "hold until staging check";
    pubNoteInput.listeners.get("input")();
    globalThis.document.activeElement = pubNoteInput;
    focusCalls.length = 0;
    gatesFixture = [
      { id: "g-spawn", run_id: "run-deep-1", kind: "accountability", decision: "approved", reason: "spawn child", resolved_by: "matt-cli", resolution_note: "cli ok", metadata: { action: "spawn", child_run_id: "run-c1" }, created_at: "2026-12-21T14:00:00Z" },
      { id: "g-pub", run_id: "run-deep-1", kind: "accountability", decision: "pending", reason: "publish pr", metadata: { action: "publish" }, created_at: "2026-12-21T14:00:01Z" },
    ];
    gateStatsFixture = { total: 2, pending: 1, approved: 1, rejected: 0, by_kind: {}, meat_proxy_count: 0, meat_proxy_ratio: 0 };
    await fireFleetTick();
    assert.match(elements.get("meat-proxy-pill").textContent, /Pending Gates: 1/);
    const gatesAfterJSON = JSON.stringify(elements.get("gates-list").children);
    assert.match(gatesAfterJSON, /Resolved by matt-cli: cli ok/);
    assert.doesNotMatch(gatesAfterJSON, /Approve child execution/);
    const pubCardAfter = elements.get("gates-list").children[1];
    const pubNoteAfter = pubCardAfter.children.find((c) => c.className === "gate-note-input");
    assert.equal(pubNoteAfter.value, "hold until staging check", "fleet gate refresh must preserve in-progress note draft");
    assert.deepEqual(focusCalls.at(-1).opts, { preventScroll: true }, "gate note focus restore must pass preventScroll: true");

    failGatesPoll = true;
    await fireFleetTick();
    failGatesPoll = false;
    assert.match(elements.get("status-notice").textContent, /Disconnected/, "gates poll failure must mark fleet stale");
    globalThis.document.activeElement = null;

    // 19. Cancelled never-started run (exit_code=0) displays 'Exit: —' in run metadata.
    resetDashboardState();
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-cancel-0/events")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.includes("/api/v1/runs/run-cancel-0/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-cancel-0/publications")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.includes("/api/v1/runs/run-cancel-0")) {
        return { ok: true, status: 200, json: async () => ({ id: "run-cancel-0", mode: "chore", status: "cancelled", repo: "org/repo", harness: "exec", exit_code: 0, created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:01Z" }) };
      }
      return baseFetch(url, initOpts);
    };
    await selectRun("run-cancel-0", true);
    globalThis.fetch = baseFetch;
    assert.match(JSON.stringify(elements.get("run-meta").children), /Exit: —/, "never-started cancelled run must display unknown exit");

    // 20. Copy Run URL without a selected run returns canonical origin route (no userinfo/query/fragment).
    const origNav = globalThis.navigator;
    let copiedText = "";
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { clipboard: { writeText: async (t) => { copiedText = t; } } },
    });
    resetDashboardState();
    globalThis.window.location.href = "http://alice:s3cr3t@127.0.0.1/?token=leak#frag";
    globalThis.window.location.origin = "http://127.0.0.1";
    await elements.get("copy-link-btn").listeners.get("click")();
    assert.equal(copiedText, "http://127.0.0.1/", "copy-link fallback must never copy raw window.location.href");
    if (origNav === undefined) {
      delete globalThis.navigator;
    } else {
      Object.defineProperty(globalThis, "navigator", { configurable: true, value: origNav });
    }

    // 21. Unchanged benchmark gates during fleet polling preserve variant diff DOM node and scrollTop.
    resetDashboardState();
    await refreshAll(false);
    let gateReads = 0;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.endsWith("/api/v1/gates")) {
        gateReads++;
      }
      if (s.endsWith("/api/v1/benchmarks/bench-scroll")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "bench-scroll",
            source_run_id: "run-deep-1",
            repo: "org/repo",
            base_commit: "abc123456789",
            created_at: "2026-12-21T14:00:00Z",
            overall_verdict: "AMBIGUOUS",
            variants: [{ variant: "arm-a", run_id: "run-deep-1", harness: "exec", status: "succeeded", exit_code: 0, duration_ms: 10, diff_bytes: 5, verdict: "AMBIGUOUS", gate_id: "g-spawn" }],
          }),
        };
      }
      if (s.includes("/variants/arm-a/diff")) {
        return { ok: true, status: 200, text: async () => "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n" };
      }
      return baseFetch(url, initOpts);
    };
    await selectBenchmark("bench-scroll", false);
    const benchCardBefore = elements.get("bench-compare").children[0];
    assert.equal(benchCardBefore !== undefined, true);
    const diffBoxBefore = benchCardBefore.children.find((c) => c.getAttribute("data-bench-variant") === "arm-a");
    assert.equal(diffBoxBefore !== undefined, true);
    assert.ok(diffBoxBefore.children.some((line) => line.textContent === "+b"));
    diffBoxBefore.scrollTop = 120;
    const readsBeforePoll = gateReads;
    await fireFleetTick();
    assert.ok(gateReads > readsBeforePoll, "fleet poll must refresh the benchmark gates");
    assert.equal(elements.get("bench-compare").children[0], benchCardBefore, "unchanged gates must not rebuild benchmark cards");
    assert.ok(benchCardBefore.children.includes(diffBoxBefore), "the scrolled diff must stay attached");
    assert.equal(diffBoxBefore.scrollTop, 120);
    globalThis.fetch = baseFetch;

    // 22. Parent button in #run-meta keeps focus across SSE events and fleet polls (preventScroll: true on rebuild).
    resetDashboardState();
    let childUsageReq = 1;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-child-meta/events") && !s.includes("stream=1")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.includes("/api/v1/runs/run-child-meta/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-child-meta/publications")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.includes("/api/v1/runs/run-child-meta") && !s.includes("stream=1")) {
        const rec = { id: "run-child-meta", parent_run_id: "run-parent-1", worker_id: "w1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", usage: { requests: childUsageReq }, created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:01Z" };
        return { ok: true, status: 200, json: async () => rec };
      }
      if (s.includes("/api/v1/runs?")) {
        const rec = { id: "run-child-meta", parent_run_id: "run-parent-1", worker_id: "w1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", usage: { requests: childUsageReq }, created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:01Z" };
        return { ok: true, status: 200, json: async () => [rec] };
      }
      return baseFetch(url, initOpts);
    };
    await selectRun("run-child-meta", true);
    const parentBtnBefore = elements.get("run-meta").children.find((c) => c.getAttribute("data-parent-run-id") === "run-parent-1");
    assert.equal(parentBtnBefore !== undefined, true);
    globalThis.document.activeElement = parentBtnBefore;
    await fireFleetTick();
    assert.equal(elements.get("run-meta").children.find((c) => c.getAttribute("data-parent-run-id") === "run-parent-1"), parentBtnBefore, "unchanged metadata must reuse Parent button node");
    childUsageReq = 2;
    focusCalls.length = 0;
    await fireFleetTick();
    const parentBtnAfter = elements.get("run-meta").children.find((c) => c.getAttribute("data-parent-run-id") === "run-parent-1");
    assert.equal(focusCalls.some((fc) => fc.el === parentBtnAfter && fc.opts?.preventScroll === true), true, "changed metadata rebuild must restore Parent focus with preventScroll: true");
    globalThis.document.activeElement = null;
    globalThis.fetch = baseFetch;

    // 23. Stalled fleet poll request times out, marks fleet stale, clears in-flight lock, and next tick recovers.
    resetDashboardState();
    let spy = installReadTimeoutSpy();
    let stallGates = false;
    globalThis.fetch = async (url, initOpts) => {
      if (stallGates && String(url).includes("/api/v1/gates") && !String(url).includes("stats")) {
        return new Promise((_resolve, reject) => {
          initOpts?.signal?.addEventListener?.("abort", () => reject(new DOMException("aborted", "AbortError")), { once: true });
        });
      }
      return baseFetch(url, initOpts);
    };
    try {
      await selectRun("run-deep-1", true);
      await refreshAll(false);
      stallGates = true;
      await fireFleetTick();
      assert.equal(spy.pendingCount() > 0, true, "expected 7000ms read timeout timer");
      spy.firePendingReadTimeouts();
      await nextTurn();
      assert.match(elements.get("status-notice").textContent, /request timed out after 7000ms/, "timed-out fleet poll must mark fleet stale");
      stallGates = false;
      await fireFleetTick();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after recovery");
      assert.match(elements.get("status-notice").textContent, /Reconnected — synced/, "subsequent fleet poll after timeout must recover");
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 24. Initial recovery refreshAll() timing out releases fleetPollInFlight, ignores late response, and recovers next tick.
    resetDashboardState();
    networkDown = true;
    await refreshAll(true);
    networkDown = false;
    spy = installReadTimeoutSpy();
    let resolveStalledHealth;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/health") && !resolveStalledHealth) {
        return new Promise((resolve) => {
          resolveStalledHealth = resolve;
        });
      }
      return baseFetch(url, initOpts);
    };
    try {
      await fireFleetTick();
      assert.equal(spy.pendingCount() > 0, true, "expected 7000ms timeout on initialRefreshPending recovery");
      spy.firePendingReadTimeouts();
      await nextTurn();
      assert.match(elements.get("status-notice").textContent, /request timed out after 7000ms/);
      resolveStalledHealth({ ok: true, status: 200, json: async () => ({ status: "ok", queue: { craft_queued: 9, chore_queued: 0 }, workers_online: 9 }) });
      await nextTurn();
      assert.doesNotMatch(elements.get("queue-pill").textContent, /(?:Craft|Workers): 9/, "late timed-out recovery response must be ignored");
      await fireFleetTick();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after recovery");
      assert.match(elements.get("status-notice").textContent, /Reconnected — synced/, "subsequent tick after recovery timeout must succeed");
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 25. HTTP 401 on one fleet poll request triggers handleUnauthorized() immediately even if another request stalls.
    resetDashboardState();
    await selectRun("run-deep-1", true);
    await refreshAll(false);
    assert.equal(elements.get("run-meta").children.length > 0, true);
    spy = installReadTimeoutSpy();
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/workers")) {
        return { ok: false, status: 401, json: async () => ({ error: "unauthorized" }) };
      }
      if (s.includes("/api/v1/gates") && !s.includes("stats")) {
        return new Promise((_resolve, reject) => {
          initOpts?.signal?.addEventListener?.("abort", () => reject(new DOMException("aborted", "AbortError")), { once: true });
        });
      }
      return baseFetch(url, initOpts);
    };
    try {
      await fireFleetTick();
      assert.equal(elements.get("run-meta").children.length, 0, "401 must immediately clear account-scoped metadata even when another poll request stalls");
      assert.match(elements.get("status-notice").textContent, /Authentication required/);
      spy.firePendingReadTimeouts();
      await nextTurn();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after 401 teardown");
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 26. Recovery timeout during auto-selected selectRun() aborts the stalled transcript fetch,
    // keeps connection stale until the run loads, and retries selectRun() + SSE on the next tick.
    resetDashboardState();
    runStatus = "running";
    networkDown = true;
    await refreshAll(true);
    networkDown = false;
    spy = installReadTimeoutSpy();
    let eventsFetchCount = 0;
    let streamFetchCount = 0;
    let abortedEvents = false;
    let stallEvents = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-deep-1/events") && s.includes("stream=1")) {
        streamFetchCount++;
        return {
          ok: true,
          status: 200,
          body: {
            getReader() {
              return {
                async read() {
                  return new Promise((resolve) => {
                    initOpts?.signal?.addEventListener?.("abort", () => resolve({ done: true, value: undefined }), { once: true });
                  });
                },
              };
            },
          },
        };
      }
      if (s.includes("/api/v1/runs/run-deep-1/events") && !s.includes("stream=1")) {
        eventsFetchCount++;
        if (stallEvents) {
          return new Promise((_resolve, reject) => {
            initOpts?.signal?.addEventListener?.("abort", () => {
              abortedEvents = true;
              reject(new DOMException("aborted", "AbortError"));
            }, { once: true });
          });
        }
      }
      return baseFetch(url, initOpts);
    };
    try {
      await fireFleetTick();
      assert.equal(spy.pendingCount() > 0, true, "expected 7000ms read timeout timer");
      assert.equal(eventsFetchCount, 1, "expected auto-selected run transcript request");
      spy.firePendingReadTimeouts();
      await nextTurn();
      assert.equal(abortedEvents, true, "read timeout must abort stalled selectRun() requests");
      assert.match(elements.get("status-notice").textContent, /request timed out after 7000ms/);
      assert.doesNotMatch(elements.get("status-notice").textContent, /Reconnected — synced/);
      stallEvents = false;
      await fireFleetTick();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after recovery");
      assert.equal(eventsFetchCount >= 2, true, "subsequent recovery tick must retry stalled selectRun()");
      assert.equal(elements.get("transcript-view").children.length > 0, true, "retried selectRun() must populate transcript rows");
      assert.equal(streamFetchCount >= 1, true, "retried selectRun() must open SSE stream for running run");
      assert.match(elements.get("status-notice").textContent, /Reconnected — synced/);
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 27. Initial dashboard load init() bounds stalled /auth/me (degrading to viewer and recovering operator
    // via authSyncPending) and deep-linked /health, starting fleet polling and recovering on the next tick.
    resetDashboardState();
    applyLocation("/");
    spy = installReadTimeoutSpy();
    let abortedInitAuth = false;
    let stallInitAuth = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/auth/me")) {
        if (stallInitAuth) {
          return new Promise((_resolve, reject) => {
            initOpts?.signal?.addEventListener?.("abort", () => {
              abortedInitAuth = true;
              reject(new DOMException("aborted", "AbortError"));
            }, { once: true });
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({ authenticated: true, auth_method: "bearer", role: "operator", subject: "init-op", oidc_login_enabled: true }),
        };
      }
      if (s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          body: {
            getReader() {
              return {
                async read() {
                  return new Promise((resolve) => {
                    initOpts?.signal?.addEventListener?.("abort", () => resolve({ done: true, value: undefined }), { once: true });
                  });
                },
              };
            },
          },
        };
      }
      return baseFetch(url, initOpts);
    };
    try {
      const initAuthP = init();
      await nextTurn();
      assert.equal(spy.pendingCount() > 0, true, "expected 7000ms read timeout on /api/v1/auth/me");
      spy.firePendingReadTimeouts();
      await initAuthP;
      assert.equal(abortedInitAuth, true, "read timeout must abort stalled /api/v1/auth/me");
      assert.equal(intervalCallbacks.size > 0, true, "init must start fleet polling for recovery");
      assert.match(JSON.stringify(elements.get("gates-list").children), /Read-only viewer role/, "failed /auth/me must degrade to viewer");
      stallInitAuth = false;
      await fireFleetTick();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after recovery");
      assert.match(elements.get("oidc-user-pill").textContent, /init-op/, "next fleet poll must retry auth and restore operator identity");
      assert.match(JSON.stringify(elements.get("gates-list").children), /Approve/, "restored operator role must re-enable gate Approve controls");
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    resetDashboardState();
    applyLocation("/runs/run-deep-1");
    spy = installReadTimeoutSpy();
    let abortedDeepHealth = false;
    let stallDeepHealth = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (stallDeepHealth && s.includes("/api/v1/health")) {
        return new Promise((_resolve, reject) => {
          initOpts?.signal?.addEventListener?.("abort", () => {
            abortedDeepHealth = true;
            reject(new DOMException("aborted", "AbortError"));
          }, { once: true });
        });
      }
      if (s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          body: {
            getReader() {
              return {
                async read() {
                  return new Promise((resolve) => {
                    initOpts?.signal?.addEventListener?.("abort", () => resolve({ done: true, value: undefined }), { once: true });
                  });
                },
              };
            },
          },
        };
      }
      return baseFetch(url, initOpts);
    };
    try {
      const deepInitP = init();
      await nextTurn();
      assert.equal(spy.pendingCount() > 0, true, "expected 7000ms read timeout on deep-linked /api/v1/health");
      spy.firePendingReadTimeouts();
      await deepInitP;
      assert.equal(abortedDeepHealth, true, "read timeout must abort stalled /api/v1/health");
      assert.match(elements.get("status-notice").textContent, /request timed out after 7000ms/);
      stallDeepHealth = false;
      await fireFleetTick();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after recovery");
      assert.equal(elements.get("transcript-view").children.length > 0, true, "deep-linked run must load on recovery tick");
      assert.match(elements.get("status-notice").textContent, /Reconnected — synced/);
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 28. Loop 4 P1 regression: ordinary fleet poll terminal transition runs bounded selectRun();
    // stalled /events times out, marks run Stale, and next poll retries and updates verify badge.
    resetDashboardState();
    runStatus = "running";
    await selectRun("run-deep-1", true);
    assert.equal(elements.get("verify-status").textContent, "Verification passed");
    spy = installReadTimeoutSpy();
    let termEventsCalls = 0;
    let stallTermEvents = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          body: {
            getReader() {
              return {
                async read() {
                  return new Promise((resolve) => {
                    initOpts?.signal?.addEventListener?.("abort", () => resolve({ done: true, value: undefined }), { once: true });
                  });
                },
              };
            },
          },
        };
      }
      if (s.includes("/api/v1/runs/run-deep-1/events") && !s.includes("stream=1")) {
        termEventsCalls++;
        if (stallTermEvents) {
          return new Promise((_resolve, reject) => {
            initOpts?.signal?.addEventListener?.("abort", () => reject(new DOMException("aborted", "AbortError")), { once: true });
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "f1", run_id: "run-deep-1", seq: 1, type: "verify.finished", timestamp: "2026-12-21T14:00:05Z", summary: "verify exited with code 1", metadata: { exit_code: "1" } },
          ],
        };
      }
      return baseFetch(url, initOpts);
    };
    try {
      runStatus = "failed";
      await fireFleetTick();
      assert.equal(termEventsCalls, 1, "terminal transition must trigger selectRun() events fetch");
      assert.equal(spy.pendingCount() > 0, true, "terminal transition selectRun() must install read timeout");
      spy.firePendingReadTimeouts();
      await nextTurn();
      assert.match(elements.get("sync-status").textContent, /Stale/, "timed-out terminal reload must mark sync status Stale");
      assert.match(elements.get("status-notice").textContent, /Disconnected — Failed to refresh run run-deep-1/);
      stallTermEvents = false;
      await fireFleetTick();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after terminal retry");
      assert.equal(termEventsCalls >= 2, true, "subsequent poll must retry stalled terminal reload");
      assert.notEqual(elements.get("verify-status").textContent, "Verification passed", "obsolete passing verify badge must update after reload");
      assert.match(elements.get("verify-status").textContent, /fail/i);
      assert.match(elements.get("status-notice").textContent, /Reconnected — synced/);
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 29. Loop 4 P2 regression: timeout during post-terminal reload of an off-list terminal run
    // preserves pass-1 transcript, stays stale (not Reconnected), and retries on the next poll.
    resetDashboardState();
    applyLocation("/runs/run-offlist-term");
    spy = installReadTimeoutSpy();
    let offlistEventsCalls = 0;
    let stallOfflistPass2 = true;
    let offlistPass2 = false;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-offlist-term/events") && !s.includes("stream=1")) {
        offlistEventsCalls++;
        if (offlistEventsCalls === 1) {
          return {
            ok: true,
            status: 200,
            json: async () => [
              { id: "o1", run_id: "run-offlist-term", seq: 1, type: "output.stdout", timestamp: "2026-12-21T10:00:02Z", summary: "offlist-pass1" },
            ],
          };
        }
        if (stallOfflistPass2) {
          return new Promise((_resolve, reject) => {
            initOpts?.signal?.addEventListener?.("abort", () => reject(new DOMException("aborted", "AbortError")), { once: true });
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "o1", run_id: "run-offlist-term", seq: 1, type: "output.stdout", timestamp: "2026-12-21T10:00:02Z", summary: "offlist-pass1" },
            { id: "o2", run_id: "run-offlist-term", seq: 2, type: "output.stdout", timestamp: "2026-12-21T10:00:05Z", summary: "offlist-final" },
          ],
        };
      }
      if (s.includes("/api/v1/runs/run-offlist-term/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-offlist-term/publications")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.includes("/api/v1/runs/run-offlist-term") && !s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "run-offlist-term",
            worker_id: offlistPass2 ? "worker-final" : "",
            mode: "craft",
            status: "succeeded",
            repo: "org/repo",
            harness: "exec",
            created_at: "2026-12-21T10:00:00Z",
            updated_at: "2026-12-21T10:00:05Z",
          }),
        };
      }
      return baseFetch(url, initOpts);
    };
    try {
      const offlistInitP = init();
      await nextTurn();
      assert.equal(offlistEventsCalls, 2, "uncached terminal run must perform post-terminal reload");
      spy.firePendingReadTimeouts();
      await offlistInitP;
      assert.match(JSON.stringify(elements.get("transcript-view").children), /offlist-pass1/, "timed-out post-terminal reload must preserve pass-1 transcript");
      assert.match(elements.get("status-notice").textContent, /Disconnected — Failed to refresh run run-offlist-term/);
      assert.doesNotMatch(elements.get("status-notice").textContent, /Reconnected — synced/);
      stallOfflistPass2 = false;
      offlistPass2 = true;
      await fireFleetTick();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after off-list recovery");
      assert.equal(offlistEventsCalls >= 3, true, "next poll must retry timed-out off-list post-terminal reload");
      assert.match(JSON.stringify(elements.get("transcript-view").children), /offlist-final/);
      assert.match(JSON.stringify(elements.get("run-meta").children), /worker-final/);
      assert.match(elements.get("status-notice").textContent, /Reconnected — synced/);
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 30. Loop 4 P2 regression: bearer sign-in with stalled /api/v1/auth/me times out,
    // starts fleet polling, and recovers operator role and run details on the next tick.
    resetDashboardState();
    applyLocation("/runs/run-deep-1");
    runStatus = "running";
    authOK = false;
    await init();
    assert.equal(intervalCallbacks.size, 0, "unauthenticated initial load must leave polling stopped");
    authOK = true;
    spy = installReadTimeoutSpy();
    let stallBearerAuth = true;
    let abortedBearerAuth = false;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/auth/me")) {
        if (stallBearerAuth) {
          return new Promise((_resolve, reject) => {
            initOpts?.signal?.addEventListener?.("abort", () => {
              abortedBearerAuth = true;
              reject(new DOMException("aborted", "AbortError"));
            }, { once: true });
          });
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({ authenticated: true, auth_method: "bearer", role: "operator", subject: "bearer-op", oidc_login_enabled: true }),
        };
      }
      if (s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          body: {
            getReader() {
              return {
                async read() {
                  return new Promise((resolve) => {
                    initOpts?.signal?.addEventListener?.("abort", () => resolve({ done: true, value: undefined }), { once: true });
                  });
                },
              };
            },
          },
        };
      }
      return baseFetch(url, initOpts);
    };
    try {
      elements.get("token-input").value = "tok-bearer-recover";
      const submitP = elements.get("auth-form").listeners.get("submit")({ preventDefault() {} });
      await nextTurn();
      assert.equal(spy.pendingCount() > 0, true, "bearer sign-in /api/v1/auth/me must install read timeout");
      spy.firePendingReadTimeouts();
      await submitP;
      assert.equal(abortedBearerAuth, true, "read timeout must abort stalled bearer sign-in /api/v1/auth/me");
      assert.equal(intervalCallbacks.size > 0, true, "bearer sign-in timeout must still start fleet polling");
      assert.match(JSON.stringify(elements.get("gates-list").children), /Read-only viewer role/);
      stallBearerAuth = false;
      await fireFleetTick();
      assert.equal(spy.pendingCount(), 0, "all read timeout timers must clear after bearer recovery");
      assert.match(elements.get("oidc-user-pill").textContent, /bearer-op/);
      assert.match(JSON.stringify(elements.get("gates-list").children), /Approve/);
      assert.equal(elements.get("transcript-view").children.length > 0, true);
    } finally {
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 31. Clean SSE EOF marks running stream stale instead of Synced, bounds stalled reconnect handshake,
    // and removes reconnect abort listeners when the 1s delay expires normally.
    resetDashboardState();
    runStatus = "running";
    authOK = true;
    spy = installReadTimeoutSpy();
    let sseAttempt = 0;
    let abortedReconnect = false;
    let reconnectTimerCb;
    const savedSetTimeout31 = globalThis.setTimeout;
    const savedClearTimeout31 = globalThis.clearTimeout;
    globalThis.setTimeout = (fn, ms, ...args) => {
      if (ms === 1000) {
        reconnectTimerCb = () => fn(...args);
        return 888001;
      }
      return savedSetTimeout31(fn, ms, ...args);
    };
    globalThis.clearTimeout = (id) => {
      if (id === 888001) {
        reconnectTimerCb = undefined;
        return;
      }
      return savedClearTimeout31(id);
    };
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("stream=1")) {
        sseAttempt++;
        if (sseAttempt <= 2) {
          return {
            ok: true,
            status: 200,
            body: {
              getReader() {
                return { async read() { return { done: true, value: undefined }; } };
              },
            },
          };
        }
        if (sseAttempt === 3) {
          return new Promise((_resolve, reject) => {
            initOpts?.signal?.addEventListener?.("abort", () => {
              abortedReconnect = true;
              reject(new DOMException("aborted", "AbortError"));
            }, { once: true });
          });
        }
        return {
          ok: true,
          status: 200,
          body: {
            getReader() {
              return {
                async read() {
                  return new Promise((resolve) => {
                    initOpts?.signal?.addEventListener?.("abort", () => resolve({ done: true, value: undefined }), { once: true });
                  });
                },
              };
            },
          },
        };
      }
      return baseFetch(url, initOpts);
    };
    try {
      await selectRun("run-deep-1", true);
      await nextTurn();
      assert.equal(sseAttempt, 1);
      assert.match(elements.get("sync-status").textContent, /Stale/, "clean SSE EOF on running run must mark sync status Stale");
      assert.match(elements.get("status-notice").textContent, /Live stream ended/);
      assert.equal(typeof reconnectTimerCb, "function", "expected 1s SSE reconnect timer");
      // Second immediate clean EOF without advancing cursor must NOT append a duplicate gap row.
      reconnectTimerCb();
      reconnectTimerCb = undefined;
      await nextTurn();
      assert.equal(sseAttempt, 2);
      const gapMatches = JSON.stringify(elements.get("transcript-view").children).match(/connection lost; reconnecting from seq #/g) ?? [];
      assert.equal(gapMatches.length, 1, "consecutive clean EOFs at same cursor must deduplicate transcript gap row");
      assert.equal(typeof reconnectTimerCb, "function", "expected 1s SSE reconnect timer after second EOF");
      reconnectTimerCb();
      reconnectTimerCb = undefined;
      await nextTurn();
      assert.equal(sseAttempt, 3, "reconnect attempt must fire after delay");
      assert.equal(spy.pendingCount() > 0, true, "stalled SSE reconnect handshake must install 7s timeout");
      await fireFleetTick();
      assert.match(elements.get("sync-status").textContent, /Stale/, "fleet poll success must not clear stale SSE stream");
      spy.firePendingReadTimeouts();
      await nextTurn();
      assert.equal(abortedReconnect, true, "handshake timeout must abort stalled SSE reconnect");
      assert.equal(typeof reconnectTimerCb, "function", "expected retry after handshake timeout");
      reconnectTimerCb();
      reconnectTimerCb = undefined;
      await nextTurn();
      assert.equal(sseAttempt, 4);
      assert.equal(spy.pendingCount(), 0, "all handshake timeout timers must clear once SSE opens");
      assert.match(elements.get("sync-status").textContent, /^Synced /);
    } finally {
      globalThis.setTimeout = savedSetTimeout31;
      globalThis.clearTimeout = savedClearTimeout31;
      spy.restore();
      globalThis.fetch = baseFetch;
    }

    // 32. Initial /auth/me failure followed by 401 keeps auth-only discovery polling active so
    // OIDC sign-in reappears once connectivity returns, then stops polling.
    resetDashboardState();
    applyLocation("/runs/run-deep-1");
    authOK = false;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/auth/me")) {
        return { ok: true, status: 200, json: async () => ({ authenticated: false, auth_method: "none", oidc_login_enabled: false }) };
      }
      return baseFetch(url, initOpts);
    };
    await init();
    assert.equal(elements.get("oidc-login-link").hidden, true);
    let authOutage = true;
    globalThis.fetch = async (url, initOpts) => {
      if (String(url).includes("/api/v1/auth/me")) {
        if (authOutage) {
          return { ok: false, status: 503, json: async () => ({ error: "unavailable" }) };
        }
        return { ok: true, status: 200, json: async () => ({ authenticated: false, auth_method: "none", oidc_login_enabled: true }) };
      }
      return baseFetch(url, initOpts);
    };
    try {
      await init();
      assert.equal(elements.get("oidc-login-link").hidden, true, "OIDC link stays hidden while /auth/me fails");
      assert.equal(intervalCallbacks.size > 0, true, "401 after failed /auth/me must keep auth discovery polling active");
      authOutage = false;
      await fireFleetTick();
      assert.equal(elements.get("oidc-login-link").hidden, false, "recovered /auth/me must unhide OIDC login link");
      assert.equal(intervalCallbacks.size, 0, "auth-only discovery polling must stop once /auth/me succeeds");
    } finally {
      globalThis.fetch = baseFetch;
    }

    // 33. Automatic benchmark retry clears its own failure notice on success.
    resetDashboardState();
    authOK = true;
    let failBenchOnce = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/benchmarks/bench-rec")) {
        if (failBenchOnce) {
          failBenchOnce = false;
          return { ok: false, status: 503, json: async () => ({ error: "temporary outage" }) };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "bench-rec",
            source_run_id: "run-deep-1",
            repo: "org/repo",
            base_commit: "abc123456789",
            created_at: "2026-12-21T14:00:00Z",
            overall_verdict: "PASS",
            variants: [],
          }),
        };
      }
      return baseFetch(url, initOpts);
    };
    try {
      await selectBenchmark("bench-rec", false);
      assert.match(elements.get("status-notice").textContent, /Failed to load benchmark bench-rec:/);
      await fireFleetTick();
      assert.equal(elements.get("bench-title").textContent, "A/B Benchmark bench-rec");
      assert.equal(elements.get("status-notice").textContent, "", "successful benchmark retry must clear its failure notice");
    } finally {
      globalThis.fetch = baseFetch;
    }

    // 35. Failed run with post-verify workspace mutation summary shows Verification failed
    // even if the last event is verify.finished with exit_code 0.
    resetDashboardState();
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-verify-mut/events") && !s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [{ id: "vm-1", run_id: "run-verify-mut", seq: 1, type: "verify.finished", timestamp: "2026-12-21T14:00:00Z", summary: "verify exited with code 0", metadata: { exit_code: "0" } }],
        };
      }
      if (s.includes("/api/v1/runs/run-verify-mut/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      if (s.includes("/api/v1/runs/run-verify-mut/publications")) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (s.includes("/api/v1/runs/run-verify-mut") && !s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ id: "run-verify-mut", mode: "craft", status: "failed", repo: "org/repo", harness: "exec", exit_code: 1, summary: "verification modified tracked files", created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:01Z" }),
        };
      }
      return baseFetch(url, initOpts);
    };
    try {
      await selectRun("run-verify-mut", false);
      assert.equal(elements.get("verify-status").textContent, "Verification failed");
    } finally {
      globalThis.fetch = baseFetch;
    }

    // 36. Loop 12 regressions:
    // (a) Filtered live transcript appends update #search-matches incrementally without rebuilding existing nodes.
    // (b) Copy patch / Copy log on empty content must not call navigator.clipboard.writeText("").
    resetDashboardState();
    runStatus = "running";
    let streamCtrl36;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("/api/v1/runs/run-deep-1/events") && s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          body: new ReadableStream({
            start(ctrl) {
              streamCtrl36 = ctrl;
            },
          }),
        };
      }
      if (s.includes("/api/v1/runs/run-deep-1/events") && !s.includes("stream=1")) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            { id: "f1", run_id: "run-deep-1", seq: 1, type: "output.stdout", timestamp: "2026-12-21T14:00:00Z", summary: "needle first" },
            { id: "f2", run_id: "run-deep-1", seq: 2, type: "output.stdout", timestamp: "2026-12-21T14:00:01Z", summary: "unrelated line" },
          ],
        };
      }
      if (s.includes("/api/v1/runs/run-deep-1/diff")) {
        return { ok: true, status: 200, text: async () => "" };
      }
      return baseFetch(url, initOpts);
    };
    const origClipboard = globalThis.navigator?.clipboard;
    const origNavigator = globalThis.navigator;
    const clipboardCalls = [];
    const fakeClipboard = {
      writeText: async (text) => {
        clipboardCalls.push(text);
      },
    };
    Object.defineProperty(globalThis, "navigator", {
      value: { ...(origNavigator ?? {}), clipboard: fakeClipboard },
      configurable: true,
    });
    const enc36 = new TextEncoder();
    try {
      await selectRun("run-deep-1", true);
      elements.get("search-input").value = "needle";
      elements.get("search-input").listeners.get("input")?.();
      assert.equal(elements.get("search-matches").textContent, "1 matches");
      const firstRowBefore = elements.get("transcript-view").children[0];
      streamCtrl36.enqueue(enc36.encode('event: oap-event\ndata: {"id":"f3","run_id":"run-deep-1","seq":3,"type":"output.stdout","timestamp":"2026-12-21T14:00:02Z","summary":"still unrelated"}\n\n'));
      await nextTurn();
      assert.equal(elements.get("search-matches").textContent, "1 matches");
      assert.equal(elements.get("transcript-view").children.length, 1);
      assert.equal(elements.get("transcript-view").children[0], firstRowBefore, "filtered append must keep existing DOM node");
      streamCtrl36.enqueue(enc36.encode('event: oap-event\ndata: {"id":"f4","run_id":"run-deep-1","seq":4,"type":"output.stdout","timestamp":"2026-12-21T14:00:03Z","summary":"needle needle"}\n\n'));
      await nextTurn();
      assert.equal(elements.get("search-matches").textContent, "3 matches");
      assert.equal(elements.get("transcript-view").children.length, 2);
      assert.equal(elements.get("transcript-view").children[0], firstRowBefore, "matching filtered append must keep existing DOM node");

      elements.get("copy-diff-btn").listeners.get("click")?.();
      assert.equal(elements.get("status-notice").textContent, "No patch to copy");
      assert.equal(clipboardCalls.length, 0, "Copy patch with empty diff must not clear clipboard");

      elements.get("search-input").value = "no-such-token-xyz";
      elements.get("search-input").listeners.get("input")?.();
      elements.get("copy-transcript-btn").listeners.get("click")?.();
      assert.equal(elements.get("status-notice").textContent, "No transcript lines to copy");
      assert.equal(clipboardCalls.length, 0, "Copy log with zero matching lines must not clear clipboard");

      // Verify O(1) per-event work on a 500-event unmatched filtered transcript (zero quadratic scans).
      let priorSeqReads = 0;
      let priorTypeReads = 0;
      const initial500 = Array.from({ length: 500 }, (_, idx) => {
        const seqVal = idx + 1;
        const typeVal = "output.stdout";
        return {
          id: `q-${seqVal}`,
          run_id: "run-o1",
          get seq() {
            priorSeqReads++;
            return seqVal;
          },
          get type() {
            priorTypeReads++;
            return typeVal;
          },
          timestamp: "2026-12-21T14:00:00Z",
          summary: "ordinary output line",
        };
      });
      let streamCtrlO1;
      globalThis.fetch = async (url, initOpts) => {
        const s = String(url);
        if (s.includes("/api/v1/runs/run-o1/events") && s.includes("stream=1")) {
          return {
            ok: true,
            status: 200,
            body: new ReadableStream({
              start(ctrl) {
                streamCtrlO1 = ctrl;
              },
            }),
          };
        }
        if (s.includes("/api/v1/runs/run-o1/events") && !s.includes("stream=1")) {
          return { ok: true, status: 200, json: async () => initial500 };
        }
        if (s.includes("/api/v1/runs/run-o1/diff")) {
          return { ok: true, status: 200, text: async () => "" };
        }
        if (s.includes("/api/v1/runs/run-o1/publications")) {
          return { ok: true, status: 200, json: async () => [] };
        }
        if (s.includes("/api/v1/runs/run-o1") && !s.includes("stream=1")) {
          return { ok: true, status: 200, json: async () => ({ id: "run-o1", mode: "craft", status: "running", repo: "org/repo", harness: "exec", created_at: "2026-12-21T14:00:00Z", updated_at: "2026-12-21T14:00:00Z" }) };
        }
        return baseFetch(url, initOpts);
      };
      await selectRun("run-o1", false);
      elements.get("search-input").value = "unmatched-needle-zzz";
      elements.get("search-input").listeners.get("input")?.();
      assert.equal(elements.get("search-matches").textContent, "0 matches");
      priorSeqReads = 0;
      priorTypeReads = 0;
      for (let i = 1; i <= 20; i++) {
        streamCtrlO1.enqueue(enc36.encode(`event: oap-event\ndata: {"id":"n-${500 + i}","run_id":"run-o1","seq":${500 + i},"type":"output.stdout","timestamp":"2026-12-21T14:00:05Z","summary":"ordinary live line"}\n\n`));
      }
      await nextTurn();
      assert.equal(priorSeqReads <= 60, true, `expected O(1) prior seq reads (<=60), got ${priorSeqReads}`);
      assert.equal(priorTypeReads, 0, `expected 0 prior type reads during live append, got ${priorTypeReads}`);
      assert.equal(elements.get("search-matches").textContent, "0 matches");
    } finally {
      if (origNavigator === undefined) {
        delete globalThis.navigator;
      } else {
        Object.defineProperty(globalThis, "navigator", { value: origNavigator, configurable: true });
      }
      if (origClipboard !== undefined && globalThis.navigator) {
        globalThis.navigator.clipboard = origClipboard;
      }
      globalThis.fetch = baseFetch;
    }
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
    globalThis.clearInterval = origClearInterval;
  }
});

test("M13 Web UI: run filters, run/publication keyset pagination, and operator-gated launch/schedule/drain management", async () => {
  // Unit-check shell-style command parser used by Launch Run and Schedule forms.
  assert.deepEqual(parseCommandArgs('sh -c "echo hello world" --flag=\'a b\''), {
    args: ["sh", "-c", "echo hello world", "--flag=a b"],
  });
  // Non-special backslashes inside double quotes (e.g. regexes) must be preserved literally.
  assert.deepEqual(parseCommandArgs('grep -E "foo\\.bar" "a\\"b\\\\c" file'), {
    args: ["grep", "-E", "foo\\.bar", 'a"b\\c', "file"],
  });
  assert.match(parseCommandArgs('sh -c "unclosed').error ?? "", /unclosed quote/);

  const html = await fs.readFile(path.resolve(__dirname, "../public/index.html"), "utf8");
  assert.match(html, /<section id="launch-run-panel"[^>]*\bhidden\b/);
  assert.match(html, /<form id="schedule-form"[^>]*\bhidden\b/);
  assert.match(html, /<button id="launch-run-submit-btn"[^>]*\bdisabled\b/);
  assert.match(html, /<button id="schedule-submit-btn"[^>]*\bdisabled\b/);

  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;

  const makeEl = (tag) => {
    const node = {
      tagName: tag.toUpperCase(),
      type: "",
      className: "",
      textContent: "",
      hidden: false,
      disabled: false,
      checked: true,
      placeholder: "",
      value: "",
      children: [],
      listeners: new Map(),
      attrs: new Map(),
      addEventListener(ev, fn) {
        this.listeners.set(ev, fn);
      },
      setAttribute(k, v) {
        this.attrs.set(k, v);
      },
      getAttribute(k) {
        return this.attrs.get(k) ?? null;
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        this.children = [...nodes];
      },
      querySelector() {
        return null;
      },
    };
    return node;
  };

  const ids = [
    "active-run-title",
    "status-notice",
    "queue-pill",
    "meat-proxy-pill",
    "run-list",
    "bench-list",
    "bench-title",
    "bench-summary",
    "bench-compare",
    "transcript-view",
    "search-input",
    "search-matches",
    "diff-view",
    "diff-stats",
    "gates-list",
    "publications-list",
    "workers-list",
    "schedules-list",
    "oidc-auth-bar",
    "oidc-user-pill",
    "oidc-login-link",
    "oidc-logout-btn",
    "auth-form",
    "steer-form",
    "steer-input",
    "token-input",
    "cancel-run-btn",
    "pub-scope-toggle",
    "run-filter-form",
    "run-filter-status",
    "run-filter-mode",
    "run-filter-repo",
    "run-filter-clear-btn",
    "runs-prev-btn",
    "runs-next-btn",
    "runs-page-info",
    "pubs-prev-btn",
    "pubs-next-btn",
    "pubs-page-info",
    "launch-run-panel",
    "launch-run-form",
    "launch-run-repo",
    "launch-run-mode",
    "launch-run-harness",
    "launch-run-command",
    "launch-run-prompt",
    "launch-run-required-labels",
    "launch-run-submit-btn",
    "schedule-form",
    "schedule-id",
    "schedule-cron",
    "schedule-repos",
    "schedule-harness",
    "schedule-command",
    "schedule-labels",
    "schedule-enabled",
    "schedule-submit-btn",
  ];
  const elements = new Map(ids.map((id) => [id, makeEl("div")]));
  elements.get("launch-run-panel").hidden = true;
  elements.get("schedule-form").hidden = true;
  elements.get("launch-run-mode").value = "craft";
  elements.get("launch-run-harness").value = "exec";
  elements.get("schedule-harness").value = "exec";
  elements.get("schedule-enabled").checked = true;

  let role = "operator";
  let workerDraining = false;
  let schedulesData = [
    {
      id: "sched-nightly",
      cron: "0 3 * * *",
      repos: ["org/repo"],
      mode: "chore",
      harness: "exec",
      command: ["echo", "ok"],
      enabled: true,
      created_at: "2026-12-18T00:00:00Z",
    },
  ];
  const capturedRunQueries = [];
  const capturedPubQueries = [];
  const capturedMutations = [];

  const sessionKV = new Map();
  globalThis.sessionStorage = {
    getItem: (k) => sessionKV.get(k) ?? null,
    setItem: (k, v) => { sessionKV.set(k, v); },
    removeItem: (k) => { sessionKV.delete(k); },
  };
  globalThis.window = {
    location: { pathname: "/", origin: "http://127.0.0.1", href: "http://127.0.0.1/" },
    history: { pushState: () => {} },
    addEventListener: () => {},
  };
  globalThis.document = {
    getElementById: (id) => elements.get(id) ?? null,
    createElement: (tag) => makeEl(tag),
    createDocumentFragment: () => makeEl("fragment"),
  };

  const makePub = (id, runId) => ({
    id,
    run_id: runId,
    mode: "craft",
    publisher: "git-local",
    repo: "org/repo",
    remote: "r",
    head_branch: `oap/${id}`,
    base_branch: "main",
    base_commit: "abc12345",
    intent_digest: "a".repeat(64),
    state: "published",
    created_at: "2026-12-19T00:00:00Z",
    updated_at: "2026-12-19T00:00:00Z",
  });

  globalThis.fetch = async (url, initOpts) => {
    const s = String(url);
    const p = pathOf(s);
    const parsed = new URL(s, "http://127.0.0.1");
    const method = (initOpts?.method ?? "GET").toUpperCase();
    const csrf = initOpts?.headers?.get?.("X-OAP-CSRF") ?? "";

    if (p === "/api/v1/auth/me") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          auth_method: "session",
          oidc_login_enabled: true,
          subject: role === "viewer" ? "bob@example.com" : "alice@example.com",
          role,
          csrf_token: "csrf-m13-token",
        }),
      };
    }
    if (p === "/api/v1/health") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          status: "ok",
          queue: { craft_queued: 0, chore_queued: 0 },
          workers_online: 1,
          workers_draining: workerDraining ? 1 : 0,
        }),
      };
    }
    if (p === "/api/v1/workers") {
      return {
        ok: true,
        status: 200,
        json: async () => [
          {
            id: "wrk-1",
            labels: { gpu: "true" },
            status: workerDraining ? "draining" : "online",
            draining: workerDraining,
            active_runs: 1,
            max_concurrent: 2,
            connected_at: "2026-12-19T00:00:00Z",
            last_heartbeat_at: "2026-12-19T00:01:00Z",
          },
        ],
      };
    }
    if (p === "/api/v1/workers/wrk-1/drain" && method === "POST") {
      capturedMutations.push({ path: p, method, csrf });
      workerDraining = true;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          id: "wrk-1",
          status: "draining",
          draining: true,
          active_runs: 1,
          max_concurrent: 2,
          connected_at: "2026-12-19T00:00:00Z",
          last_heartbeat_at: "2026-12-19T00:01:00Z",
        }),
      };
    }
    if (p === "/api/v1/workers/wrk-1/undrain" && method === "POST") {
      capturedMutations.push({ path: p, method, csrf });
      workerDraining = false;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          id: "wrk-1",
          status: "online",
          draining: false,
          active_runs: 1,
          max_concurrent: 2,
          connected_at: "2026-12-19T00:00:00Z",
          last_heartbeat_at: "2026-12-19T00:01:00Z",
        }),
      };
    }
    if (p === "/api/v1/schedules" && method === "GET") {
      return { ok: true, status: 200, json: async () => schedulesData };
    }
    if (p === "/api/v1/schedules" && method === "POST") {
      const body = JSON.parse(String(initOpts?.body ?? "{}"));
      capturedMutations.push({ path: p, method, csrf, body });
      const idx = schedulesData.findIndex((item) => item.id === body.id);
      const saved = { ...body, created_at: "2026-12-19T00:00:00Z" };
      if (idx >= 0) {
        schedulesData[idx] = saved;
      } else {
        schedulesData = [...schedulesData, saved];
      }
      return { ok: true, status: 201, json: async () => saved };
    }
    if (p.startsWith("/api/v1/schedules/") && p.endsWith("/enabled") && method === "POST") {
      const schedId = decodeURIComponent(p.slice("/api/v1/schedules/".length, -"/enabled".length));
      const body = JSON.parse(String(initOpts?.body ?? "{}"));
      capturedMutations.push({ path: p, method, csrf, body });
      const idx = schedulesData.findIndex((item) => item.id === schedId);
      if (idx < 0) {
        return { ok: false, status: 404, text: async () => "not found" };
      }
      schedulesData[idx] = { ...schedulesData[idx], enabled: Boolean(body.enabled) };
      return { ok: true, status: 200, json: async () => schedulesData[idx] };
    }
    if (p.startsWith("/api/v1/schedules/") && method === "DELETE") {
      const schedId = decodeURIComponent(p.slice("/api/v1/schedules/".length));
      capturedMutations.push({ path: p, method, csrf });
      schedulesData = schedulesData.filter((item) => item.id !== schedId);
      return { ok: true, status: 200, json: async () => ({ deleted: schedId }) };
    }
    if (p === "/api/v1/runs" && method === "POST") {
      const body = JSON.parse(String(initOpts?.body ?? "{}"));
      capturedMutations.push({ path: p, method, csrf, body });
      const created = {
        id: "run-launched-1",
        mode: body.mode,
        status: "pending",
        repo: body.repos[0],
        harness: body.harness,
        created_at: "2026-12-20T00:00:00Z",
        updated_at: "2026-12-20T00:00:00Z",
      };
      return { ok: true, status: 201, json: async () => ({ run: created, runs: [created] }) };
    }
    if (p === "/api/v1/runs" && method === "GET") {
      const q = {
        status: parsed.searchParams.get("status") ?? "",
        mode: parsed.searchParams.get("mode") ?? "",
        repo: parsed.searchParams.get("repo") ?? "",
        cursor: parsed.searchParams.get("cursor") ?? "",
        paginated: parsed.searchParams.get("paginated") ?? "",
      };
      capturedRunQueries.push(q);
      if (q.status === "failed" && q.mode === "chore" && q.repo === "org/alpha") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            runs: [{ id: "run-filtered-1", mode: "chore", status: "failed", repo: "org/alpha", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }],
            next_cursor: "",
            has_more: false,
          }),
        };
      }
      if (q.cursor === "cur-runs-p2") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            runs: [{ id: "run-p2-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-18T00:00:00Z", updated_at: "2026-12-18T00:00:00Z" }],
            next_cursor: "",
            has_more: false,
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          runs: [{ id: "run-p1-1", mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }],
          next_cursor: "cur-runs-p2",
          has_more: true,
        }),
      };
    }
    if (p.startsWith("/api/v1/runs/") && p.endsWith("/publications")) {
      const cur = parsed.searchParams.get("cursor") ?? "";
      capturedPubQueries.push({ path: p, cursor: cur, paginated: parsed.searchParams.get("paginated") ?? "" });
      if (cur === "cur-run-pubs-p2") {
        return { ok: true, status: 200, json: async () => ({ publications: [makePub("pub-run-p2", "run-p1-1")], next_cursor: "", has_more: false }) };
      }
      return { ok: true, status: 200, json: async () => ({ publications: [makePub("pub-run-p1", "run-p1-1")], next_cursor: "cur-run-pubs-p2", has_more: true }) };
    }
    if (p === "/api/v1/publications") {
      const cur = parsed.searchParams.get("cursor") ?? "";
      capturedPubQueries.push({ path: p, cursor: cur, paginated: parsed.searchParams.get("paginated") ?? "" });
      if (cur === "cur-all-pubs-p2") {
        return { ok: true, status: 200, json: async () => ({ publications: [makePub("pub-all-p2", "run-other")], next_cursor: "", has_more: false }) };
      }
      return { ok: true, status: 200, json: async () => ({ publications: [makePub("pub-all-p1", "run-other")], next_cursor: "cur-all-pubs-p2", has_more: true }) };
    }
    if (p.startsWith("/api/v1/runs/") && p.endsWith("/events")) {
      return { ok: true, status: 200, json: async () => [] };
    }
    if (p.startsWith("/api/v1/runs/") && p.endsWith("/diff")) {
      return { ok: true, status: 200, text: async () => "" };
    }
    if (p.startsWith("/api/v1/runs/")) {
      const id = p.slice("/api/v1/runs/".length);
      return { ok: true, status: 200, json: async () => ({ id, mode: "craft", status: "succeeded", repo: "org/repo", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }) };
    }
    if (p === "/api/v1/gates/stats") {
      return { ok: true, status: 200, json: async () => ({ total: 0, pending: 0, approved: 0, rejected: 0, by_kind: {}, meat_proxy_count: 0, meat_proxy_ratio: 0 }) };
    }
    if (p === "/api/v1/gates" || p === "/api/v1/benchmarks") {
      return { ok: true, status: 200, json: async () => [] };
    }
    return { ok: false, status: 404, text: async () => "not found" };
  };

  const findButtonByAttr = (root, attr, val) => {
    for (const child of root.children ?? []) {
      if (child.getAttribute?.(attr) === val) return child;
      const nested = findButtonByAttr(child, attr, val);
      if (nested) return nested;
    }
    return null;
  };

  try {
    await init();

    // Operator sees Launch Run panel, Schedule form, and Worker/Schedule action buttons.
    assert.equal(elements.get("launch-run-panel").hidden, false);
    assert.equal(elements.get("launch-run-submit-btn").disabled, false);
    assert.equal(elements.get("schedule-form").hidden, false);
    assert.equal(elements.get("schedule-submit-btn").disabled, false);

    // Run pagination: page 1 -> Next -> page 2 -> Previous -> page 1.
    assert.equal(elements.get("runs-prev-btn").disabled, true);
    assert.equal(elements.get("runs-next-btn").disabled, false);
    assert.equal(elements.get("runs-page-info").textContent, "Page 1");
    assert.match(JSON.stringify(elements.get("run-list").children), /run-p1-1/);

    elements.get("runs-next-btn").listeners.get("click")();
    await nextTurn();
    await nextTurn();
    assert.equal(elements.get("runs-prev-btn").disabled, false);
    assert.equal(elements.get("runs-next-btn").disabled, true);
    assert.equal(elements.get("runs-page-info").textContent, "Page 2");
    assert.match(JSON.stringify(elements.get("run-list").children), /run-p2-1/);

    elements.get("runs-prev-btn").listeners.get("click")();
    await nextTurn();
    await nextTurn();
    assert.equal(elements.get("runs-prev-btn").disabled, true);
    assert.equal(elements.get("runs-page-info").textContent, "Page 1");
    assert.match(JSON.stringify(elements.get("run-list").children), /run-p1-1/);

    // Server-side run filters: submit status + mode + repo, verify query params & filtered results, then Reset.
    elements.get("run-filter-status").value = "failed";
    elements.get("run-filter-mode").value = "chore";
    elements.get("run-filter-repo").value = "org/alpha";
    await elements.get("run-filter-form").listeners.get("submit")({ preventDefault() {} });
    assert.match(JSON.stringify(elements.get("run-list").children), /run-filtered-1/);
    assert.equal(capturedRunQueries.at(-1).status, "failed");
    assert.equal(capturedRunQueries.at(-1).mode, "chore");
    assert.equal(capturedRunQueries.at(-1).repo, "org/alpha");
    assert.equal(capturedRunQueries.at(-1).paginated, "1");

    elements.get("run-filter-clear-btn").listeners.get("click")();
    await nextTurn();
    await nextTurn();
    assert.equal(elements.get("run-filter-status").value, "");
    assert.equal(elements.get("run-filter-repo").value, "");
    assert.match(JSON.stringify(elements.get("run-list").children), /run-p1-1/);

    // Publications keyset pagination in Selected Run scope & All Runs scope.
    assert.equal(elements.get("pubs-prev-btn").disabled, true);
    assert.equal(elements.get("pubs-next-btn").disabled, false);
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-run-p1/);
    elements.get("pubs-next-btn").listeners.get("click")();
    await nextTurn();
    await nextTurn();
    assert.equal(elements.get("pubs-page-info").textContent, "Page 2");
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-run-p2/);

    await elements.get("pub-scope-toggle").listeners.get("click")();
    assert.equal(elements.get("pubs-page-info").textContent, "Page 1");
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-all-p1/);
    elements.get("pubs-next-btn").listeners.get("click")();
    await nextTurn();
    await nextTurn();
    assert.equal(elements.get("pubs-page-info").textContent, "Page 2");
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-all-p2/);
    assert.equal(capturedPubQueries.at(-1).cursor, "cur-all-pubs-p2");

    // Operator drains and undrains worker with CSRF header.
    const drainBtn = findButtonByAttr(elements.get("workers-list"), "data-worker-drain-id", "wrk-1");
    assert.ok(drainBtn, "expected Drain button on worker card for operator");
    assert.equal(drainBtn.textContent, "Drain");
    await drainBtn.listeners.get("click")();
    assert.equal(capturedMutations.at(-1).path, "/api/v1/workers/wrk-1/drain");
    assert.equal(capturedMutations.at(-1).csrf, "csrf-m13-token");
    assert.match(elements.get("queue-pill").textContent, /\(1 draining\)/);
    const undrainBtn = findButtonByAttr(elements.get("workers-list"), "data-worker-drain-id", "wrk-1");
    assert.equal(undrainBtn.textContent, "Undrain");
    await undrainBtn.listeners.get("click")();
    assert.equal(capturedMutations.at(-1).path, "/api/v1/workers/wrk-1/undrain");
    assert.doesNotMatch(elements.get("queue-pill").textContent, /draining/);

    // Operator launches a run via Launch Run form (with CSRF header).
    elements.get("launch-run-repo").value = "org/repo";
    elements.get("launch-run-mode").value = "craft";
    elements.get("launch-run-harness").value = "exec";
    elements.get("launch-run-command").value = 'sh -c "go test ./..."';
    elements.get("launch-run-prompt").value = "Verify M13";
    elements.get("launch-run-required-labels").value = "gpu=true";
    await elements.get("launch-run-form").listeners.get("submit")({ preventDefault() {} });
    const launchMut = capturedMutations.find((m) => m.path === "/api/v1/runs");
    assert.ok(launchMut, "expected POST /api/v1/runs mutation");
    assert.equal(launchMut.csrf, "csrf-m13-token");
    assert.deepEqual(launchMut.body.command, ["sh", "-c", "go test ./..."]);
    assert.equal(launchMut.body.prompt, "Verify M13");
    assert.deepEqual(launchMut.body.required_labels, { gpu: "true" });

    // Operator creates, pauses, and deletes a recurring schedule via UI (with CSRF header).
    elements.get("schedule-id").value = "sched-hourly";
    elements.get("schedule-cron").value = "0 * * * *";
    elements.get("schedule-repos").value = "org/repo-a, org/repo-b";
    elements.get("schedule-command").value = "echo hourly";
    elements.get("schedule-labels").value = "tier=hourly";
    elements.get("schedule-enabled").checked = true;
    await elements.get("schedule-form").listeners.get("submit")({ preventDefault() {} });
    const createSchedMut = capturedMutations.find((m) => m.path === "/api/v1/schedules" && m.body?.id === "sched-hourly");
    assert.ok(createSchedMut, "expected POST /api/v1/schedules");
    assert.equal(createSchedMut.csrf, "csrf-m13-token");
    assert.deepEqual(createSchedMut.body.repos, ["org/repo-a", "org/repo-b"]);

    // Atomic Pause/Resume calls POST /api/v1/schedules/{id}/enabled without clobbering concurrent server edits.
    const serverEditedSchedule = schedulesData.find((item) => item.id === "sched-hourly");
    serverEditedSchedule.command = ["echo", "concurrently-edited-by-op2"];
    const pauseBtn = findButtonByAttr(elements.get("schedules-list"), "data-schedule-toggle-id", "sched-hourly");
    assert.equal(pauseBtn.textContent, "Pause");
    await pauseBtn.listeners.get("click")();
    assert.equal(capturedMutations.at(-1).path, "/api/v1/schedules/sched-hourly/enabled");
    assert.equal(capturedMutations.at(-1).csrf, "csrf-m13-token");
    assert.deepEqual(capturedMutations.at(-1).body, { enabled: false });
    assert.deepEqual(
      schedulesData.find((item) => item.id === "sched-hourly").command,
      ["echo", "concurrently-edited-by-op2"],
      "Pause must not overwrite another operator's concurrent schedule edit",
    );
    const resumeBtn = findButtonByAttr(elements.get("schedules-list"), "data-schedule-toggle-id", "sched-hourly");
    assert.equal(resumeBtn.textContent, "Resume");

    const delBtn = findButtonByAttr(elements.get("schedules-list"), "data-schedule-delete-id", "sched-hourly");
    await delBtn.listeners.get("click")();
    assert.equal(capturedMutations.at(-1).path, "/api/v1/schedules/sched-hourly");
    assert.equal(capturedMutations.at(-1).method, "DELETE");
    assert.equal(capturedMutations.at(-1).csrf, "csrf-m13-token");

    // Regression (Finding 7): overlapping refreshAll started mid-runs-pagination with page 1's cursor
    // must NOT overwrite page 2 after explicit Next commits.
    const baseFetchM13 = globalThis.fetch;
    let releaseP2Run;
    const p2RunGate = new Promise((resolve) => { releaseP2Run = resolve; });
    let releaseStaleP1Run;
    const staleP1RunGate = new Promise((resolve) => { releaseStaleP1Run = resolve; });
    let holdFirstP1 = true;
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (pathOf(s) === "/api/v1/runs" && (initOpts?.method ?? "GET").toUpperCase() === "GET") {
        if (s.includes("cursor=cur-runs-p2")) {
          await p2RunGate;
        } else if (holdFirstP1) {
          holdFirstP1 = false;
          await staleP1RunGate;
        }
      }
      return baseFetchM13(url, initOpts);
    };
    // Ensure we are on page 1, click Next (blocks on p2RunGate), then trigger refreshAll (captures page 1 cursor, blocks on staleP1RunGate).
    elements.get("runs-next-btn").listeners.get("click")();
    await nextTurn();
    const staleRefresh = refreshAll(false);
    await nextTurn();
    releaseP2Run();
    await nextTurn();
    await nextTurn();
    assert.equal(elements.get("runs-page-info").textContent, "Page 2");
    assert.match(JSON.stringify(elements.get("run-list").children), /run-p2-1/);
    releaseStaleP1Run();
    await staleRefresh;
    assert.equal(elements.get("runs-page-info").textContent, "Page 2");
    assert.match(JSON.stringify(elements.get("run-list").children), /run-p2-1/, "stale page-1 refresh must not overwrite page 2");
    globalThis.fetch = baseFetchM13;

    // Regression (Finding 8): explicit publication Next during a delayed /api/v1/auth/me in refreshAll
    // must take precedence and never be discarded.
    await elements.get("pub-scope-toggle").listeners.get("click")(); // back to Selected Run page 1
    let releaseDelayedAuth;
    const delayedAuthGate = new Promise((resolve) => { releaseDelayedAuth = resolve; });
    let releaseDelayedPubP2;
    const delayedPubP2Gate = new Promise((resolve) => { releaseDelayedPubP2 = resolve; });
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (pathOf(s) === "/api/v1/auth/me") {
        await delayedAuthGate;
      }
      if (s.includes("cursor=cur-run-pubs-p2")) {
        await delayedPubP2Gate;
      }
      return baseFetchM13(url, initOpts);
    };
    const delayedRefresh = refreshAll(false);
    elements.get("pubs-next-btn").listeners.get("click")();
    await nextTurn();
    releaseDelayedAuth();
    await delayedRefresh;
    releaseDelayedPubP2();
    await nextTurn();
    await nextTurn();
    assert.equal(elements.get("pubs-page-info").textContent, "Page 2");
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-run-p2/);
    globalThis.fetch = baseFetchM13;

    // Regression (Round 2 Finding 4): background refreshAll (e.g. after worker drain completes)
    // must NOT cancel an in-flight explicit publication Next navigation.
    await elements.get("pub-scope-toggle").listeners.get("click")(); // -> All Runs page 1
    await elements.get("pub-scope-toggle").listeners.get("click")(); // -> Selected Run page 1
    let releasePubP2Nav;
    const pubP2NavGate = new Promise((resolve) => { releasePubP2Nav = resolve; });
    globalThis.fetch = async (url, initOpts) => {
      const s = String(url);
      if (s.includes("cursor=cur-run-pubs-p2")) {
        await pubP2NavGate;
      }
      return baseFetchM13(url, initOpts);
    };
    elements.get("pubs-next-btn").listeners.get("click")();
    await nextTurn();
    await refreshAll(false);
    releasePubP2Nav();
    await nextTurn();
    await nextTurn();
    assert.equal(elements.get("pubs-page-info").textContent, "Page 2");
    assert.match(JSON.stringify(elements.get("publications-list").children), /pub-run-p2/);
    globalThis.fetch = baseFetchM13;

    // Regression (Round 2 Findings 5 & 6): delayed Launch Run response must preserve newer prompt edits,
    // must not override an intervening run selection, and a pre-reset stale completion must not unlock
    // a new session's in-flight launch request.
    let releaseLaunch1;
    const launch1Gate = new Promise((resolve) => { releaseLaunch1 = resolve; });
    let releaseLaunch2;
    const launch2Gate = new Promise((resolve) => { releaseLaunch2 = resolve; });
    let launchCallCount = 0;
    globalThis.fetch = async (url, initOpts) => {
      const p = pathOf(url);
      if (p === "/api/v1/runs" && (initOpts?.method ?? "GET").toUpperCase() === "POST") {
        launchCallCount++;
        const n = launchCallCount;
        await (n === 1 ? launch1Gate : launch2Gate);
      }
      return baseFetchM13(url, initOpts);
    };
    elements.get("launch-run-repo").value = "org/repo";
    elements.get("launch-run-command").value = "echo first";
    elements.get("launch-run-prompt").value = "prompt-one";
    const launch1Promise = elements.get("launch-run-form").listeners.get("submit")({ preventDefault() {} });
    await nextTurn();
    // User edits prompt and selects another run while launch 1 is in flight.
    elements.get("launch-run-prompt").value = "next-draft-prompt";
    await selectRun("run-p2-1", false);
    releaseLaunch1();
    await launch1Promise;
    assert.equal(elements.get("launch-run-prompt").value, "next-draft-prompt", "newer prompt draft must not be erased");
    assert.match(elements.get("active-run-title").textContent, /run-p2-1/, "intervening run selection must not be overridden");

    // Stale launch completion across credential reset must not clear active lock for session 2's launch.
    let releaseStaleLaunch;
    const staleLaunchGate = new Promise((resolve) => { releaseStaleLaunch = resolve; });
    let releaseSession2Launch;
    const session2LaunchGate = new Promise((resolve) => { releaseSession2Launch = resolve; });
    let crossSessCalls = 0;
    globalThis.fetch = async (url, initOpts) => {
      const p = pathOf(url);
      if (p === "/api/v1/runs" && (initOpts?.method ?? "GET").toUpperCase() === "POST") {
        crossSessCalls++;
        const n = crossSessCalls;
        await (n === 1 ? staleLaunchGate : session2LaunchGate);
      }
      return baseFetchM13(url, initOpts);
    };
    elements.get("launch-run-repo").value = "org/repo";
    elements.get("launch-run-command").value = "echo old-sess";
    const staleLaunchPromise = elements.get("launch-run-form").listeners.get("submit")({ preventDefault() {} });
    await nextTurn();
    resetDashboardState();
    await refreshAll(false);
    elements.get("launch-run-repo").value = "org/repo";
    elements.get("launch-run-command").value = "echo new-sess";
    const sess2LaunchPromise = elements.get("launch-run-form").listeners.get("submit")({ preventDefault() {} });
    await nextTurn();
    assert.equal(elements.get("launch-run-submit-btn").disabled, true);
    releaseStaleLaunch();
    await staleLaunchPromise;
    assert.equal(elements.get("launch-run-submit-btn").disabled, true, "stale launch finally must not unlock session 2 submit button");
    releaseSession2Launch();
    await sess2LaunchPromise;
    assert.equal(elements.get("launch-run-submit-btn").disabled, false);
    globalThis.fetch = baseFetchM13;

    // Regression (Round 2 Finding 8): older server returning a bare array to a filtered/cursor query fails closed.
    globalThis.fetch = async (url, initOpts) => {
      if (pathOf(url) === "/api/v1/runs" && (initOpts?.method ?? "GET").toUpperCase() === "GET") {
        return { ok: true, status: 200, json: async () => [{ id: "unfiltered-legacy", mode: "craft", status: "running", repo: "org/other", harness: "exec", created_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }] };
      }
      return baseFetchM13(url, initOpts);
    };
    await assert.rejects(() => listRunsPage({ limit: 10, status: "failed" }), /does not support run filtering/);
    globalThis.fetch = baseFetchM13;

    // Regression (Finding 9): resetDashboardState clears Launch Run and Schedule form drafts across logout/reauth.
    elements.get("launch-run-repo").value = "org/secret-draft";
    elements.get("launch-run-command").value = "echo draft";
    elements.get("launch-run-prompt").value = "private prompt";
    elements.get("launch-run-required-labels").value = "env=prod";
    elements.get("launch-run-mode").value = "chore";
    elements.get("schedule-id").value = "draft-sched";
    elements.get("schedule-cron").value = "0 1 * * *";
    elements.get("schedule-repos").value = "org/private";
    elements.get("schedule-command").value = "echo sched";
    elements.get("schedule-labels").value = "k=v";
    elements.get("schedule-enabled").checked = false;
    resetDashboardState();
    assert.equal(elements.get("launch-run-repo").value, "");
    assert.equal(elements.get("launch-run-command").value, "");
    assert.equal(elements.get("launch-run-prompt").value, "");
    assert.equal(elements.get("launch-run-required-labels").value, "");
    assert.equal(elements.get("launch-run-mode").value, "craft");
    assert.equal(elements.get("schedule-id").value, "");
    assert.equal(elements.get("schedule-cron").value, "");
    assert.equal(elements.get("schedule-repos").value, "");
    assert.equal(elements.get("schedule-command").value, "");
    assert.equal(elements.get("schedule-labels").value, "");
    assert.equal(elements.get("schedule-enabled").checked, true);

    // Demoting role to viewer immediately hides Launch Run, Schedule form, Worker Drain, and Schedule action buttons.
    role = "viewer";
    await refreshAll(false);
    assert.equal(elements.get("launch-run-panel").hidden, true);
    assert.equal(elements.get("launch-run-submit-btn").disabled, true);
    assert.equal(elements.get("schedule-form").hidden, true);
    assert.equal(elements.get("schedule-submit-btn").disabled, true);
    assert.equal(findButtonByAttr(elements.get("workers-list"), "data-worker-drain-id", "wrk-1"), null);
    assert.equal(findButtonByAttr(elements.get("schedules-list"), "data-schedule-toggle-id", "sched-nightly"), null);
    assert.equal(findButtonByAttr(elements.get("schedules-list"), "data-schedule-delete-id", "sched-nightly"), null);

    // Direct API helpers sanity check.
    const runsPageDirect = await listRunsPage({ limit: 10, status: "failed", mode: "chore", repo: "org/alpha" });
    assert.equal(runsPageDirect.runs[0].id, "run-filtered-1");
    const pubsPageDirect = await listAllPublicationsPage({ limit: 10, cursor: "cur-all-pubs-p2" });
    assert.equal(pubsPageDirect.publications[0].id, "pub-all-p2");
    assert.equal(typeof createRuns, "function");
    assert.equal(typeof upsertSchedule, "function");
    assert.equal(typeof setScheduleEnabled, "function");
    assert.equal(typeof deleteSchedule, "function");
    assert.equal(typeof setWorkerDraining, "function");
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});

function buildBinaryPairInviteBase64Url({
  scopeByte = 3,
  hostEidHex = "ab".repeat(32),
  relayUrl = "https://eu1.relay.example.com/",
  tailscaleUrl = "",
  hostLabel = "ws-oap",
  expiresAtUnix = 2_000_000_000,
} = {}) {
  const encoder = new TextEncoder();
  const relayBytes = encoder.encode(relayUrl);
  const tsBytes = tailscaleUrl ? encoder.encode(tailscaleUrl) : new Uint8Array(0);
  const labelBytes = hostLabel ? encoder.encode(hostLabel) : new Uint8Array(0);
  let flags = 0;
  if (tailscaleUrl) flags |= 0x01;
  if (hostLabel) flags |= 0x02;

  const totalLen =
    3 +
    32 +
    32 +
    8 +
    2 +
    relayBytes.length +
    (tailscaleUrl ? 2 + tsBytes.length : 0) +
    (hostLabel ? 1 + labelBytes.length : 0);
  const buf = new Uint8Array(totalLen);
  const view = new DataView(buf.buffer);
  buf[0] = 1;
  buf[1] = flags;
  buf[2] = scopeByte;
  for (let i = 0; i < 32; i++) {
    buf[3 + i] = parseInt(hostEidHex.slice(i * 2, i * 2 + 2), 16);
  }
  for (let i = 0; i < 32; i++) {
    buf[35 + i] = (i + 7) & 0xff;
  }
  view.setBigUint64(67, BigInt(expiresAtUnix), false);
  let cursor = 75;
  view.setUint16(cursor, relayBytes.length, false);
  cursor += 2;
  buf.set(relayBytes, cursor);
  cursor += relayBytes.length;
  if (tailscaleUrl) {
    view.setUint16(cursor, tsBytes.length, false);
    cursor += 2;
    buf.set(tsBytes, cursor);
    cursor += tsBytes.length;
  }
  if (hostLabel) {
    buf[cursor] = labelBytes.length;
    cursor += 1;
    buf.set(labelBytes, cursor);
  }
  let bin = "";
  for (const b of buf) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

test("Web PWA pair.ts parses #fragment invite, strips history BEFORE any network request, degrades pair-wasm cleanly, and tracks (seq, eventLogId)", async () => {
  const hostEid = "12".repeat(32);
  const fragB64 = buildBinaryPairInviteBase64Url({
    scopeByte: 2,
    hostEidHex: hostEid,
    relayUrl: "https://eu1.relay.example.com/",
    tailscaleUrl: "https://ws.tailnet.ts.net",
    hostLabel: "workstation",
  });

  // Parses both bare #<base64url> and #pair-invite/1:<base64url>, ignoring #seq=42.
  const bareParsed = parsePairInviteFragment(`#${fragB64}`);
  assert.ok(bareParsed);
  assert.equal(bareParsed.hostEid, hostEid);
  assert.equal(bareParsed.scope, "oap_viewer");
  assert.equal(bareParsed.relayUrl, "https://eu1.relay.example.com/");
  assert.equal(bareParsed.tailscaleUrl, "https://ws.tailnet.ts.net");
  assert.equal(bareParsed.hostLabel, "workstation");

  const prefixedParsed = parsePairInviteFragment(`#pair-invite/1:${fragB64}`);
  assert.ok(prefixedParsed);
  assert.equal(prefixedParsed.hostEid, hostEid);
  assert.equal(parsePairInviteFragment("#seq=42"), null);

  // Immediately strips #fragment via history.replaceState; leaves #seq=42 intact.
  const replacedUrls = [];
  const fakeLoc = { pathname: "/runs/r1", search: "?tab=1", hash: `#${fragB64}` };
  const fakeHist = {
    replaceState(_d, _u, nextUrl) {
      replacedUrls.push(String(nextUrl));
      fakeLoc.hash = "";
    },
  };
  const extracted = extractAndStripPairInviteFromLocation(fakeLoc, fakeHist);
  assert.equal(extracted.found, true);
  assert.equal(extracted.stripped, true);
  assert.equal(extracted.invite?.hostEid, hostEid);
  assert.deepEqual(replacedUrls, ["/runs/r1?tab=1"]);
  assert.equal(fakeLoc.hash, "");

  // Malformed #pair-invite/1:... is STILL stripped so secrets never linger in history.
  const badLoc = { pathname: "/", search: "", hash: "#pair-invite/1:not-valid" };
  let badStripped = false;
  const badRes = extractAndStripPairInviteFromLocation(badLoc, {
    replaceState() {
      badStripped = true;
      badLoc.hash = "";
    },
  });
  assert.equal(badRes.found, true);
  assert.equal(badRes.stripped, true);
  assert.equal(badStripped, true);
  assert.equal(badLoc.hash, "");
  assert.ok(badRes.error);

  // #seq=42 anchor is never stripped.
  const seqLoc = { pathname: "/runs/r1", search: "", hash: "#seq=42" };
  let seqTouched = false;
  const seqRes = extractAndStripPairInviteFromLocation(seqLoc, {
    replaceState() {
      seqTouched = true;
    },
  });
  assert.equal(seqRes.found, false);
  assert.equal(seqTouched, false);

  // Lazy pair-wasm loader degrades cleanly to not_supported when /assets/pair_wasm.js is absent.
  const missing = await loadPairWasm(async (spec) => {
    assert.equal(spec, PAIR_WASM_ASSET_PATH);
    throw new Error("404 Not Found");
  });
  assert.equal(missing.status, "not_supported");
  assert.equal(missing.assetPath, "/assets/pair_wasm.js");

  // Lazy pair-wasm loader initializes cleanly when optional module is present.
  let wasmInitCalled = false;
  const present = await loadPairWasm(async () => ({
    default: async () => {
      wasmInitCalled = true;
    },
    generate_identity_seed_hex: () => "00".repeat(32),
    derive_endpoint_id_hex: () => hostEid,
    parse_pair_invite: () => "{}",
    PairWasmClient: class {},
  }));
  assert.equal(present.status, "ready");
  assert.equal(wasmInitCalled, true);

  // (seq, eventLogId) replay cursor preserves monotonic progress and detects log rotation.
  const cursor = new PairReplayCursor();
  assert.deepEqual(cursor.advance(10, "log-1"), {
    advanced: true,
    rotated: false,
    cursor: { seq: 10, eventLogId: "log-1" },
  });
  assert.equal(cursor.advance(8, "log-1").advanced, false);
  assert.equal(cursor.toQueryString(), "after_seq=10&event_log_id=log-1");
  const rotated = cursor.advance(1, "log-2");
  assert.equal(rotated.rotated, true);
  assert.equal(rotated.previousEventLogId, "log-1");
  assert.deepEqual(rotated.cursor, { seq: 1, eventLogId: "log-2" });

  // Verify init() strips #fragment BEFORE the very first fetch() call!
  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origSession = globalThis.sessionStorage;
  const origFetch = globalThis.fetch;
  const callOrder = [];
  const storage = new Map();
  try {
    const winLoc = { pathname: "/", search: "", hash: `#pair-invite/1:${fragB64}` };
    globalThis.window = {
      location: winLoc,
      history: {
        replaceState(_d, _u, url) {
          callOrder.push(`replaceState:${String(url)}`);
          winLoc.hash = "";
        },
      },
      addEventListener() {},
    };
    globalThis.document = {
      getElementById() {
        return null;
      },
    };
    globalThis.sessionStorage = {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    };
    globalThis.fetch = async (url) => {
      const u = String(url);
      callOrder.push(`fetch:${u}`);
      assert.equal(winLoc.hash, "", "URL #fragment must already be stripped before any fetch()");
      if (u.startsWith("/api/v1/auth/me")) {
        return new Response(JSON.stringify({ authenticated: false, auth_method: "none", oidc_login_enabled: false }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ error: { code: "unauthorized" } }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    };
    await init();
    assert.ok(callOrder.length >= 2, `expected replaceState followed by fetch, got ${JSON.stringify(callOrder)}`);
    assert.equal(callOrder[0], "replaceState:/");
    assert.ok(callOrder[1].startsWith("fetch:"));
    assert.equal(getPendingPairInvite()?.hostEid, hostEid);
  } finally {
    resetDashboardState();
    globalThis.window = origWindow;
    globalThis.document = origDoc;
    globalThis.sessionStorage = origSession;
    globalThis.fetch = origFetch;
  }
});
