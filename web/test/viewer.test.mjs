import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { cancelRun, logoutSession, resolveGate, streamRunEvents } from "../../internal/ui/dist/assets/api.js";
import { init, refreshAll, resetDashboardState, selectBenchmark, selectRun } from "../../internal/ui/dist/assets/app.js";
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
    await new Promise((resolve) => setTimeout(resolve, 20));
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

  let releaseStaleRuns;
  const staleRunsGate = new Promise((resolve) => {
    releaseStaleRuns = resolve;
  });
  let releaseStale401;
  const stale401Gate = new Promise((resolve) => {
    releaseStale401 = resolve;
  });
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
      await staleRunsGate;
      return { ok: true, status: 200, json: async () => [{ id: "run-stale", mode: "craft", status: "succeeded", repo: "r" }] };
    }
    if (mode === "slow-401" && s.includes("/api/v1/health")) {
      await stale401Gate;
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
    await new Promise((resolve) => setTimeout(resolve, 10));
    resetDashboardState();
    pushedPaths = [];
    releaseStaleRuns();
    await pStale;
    assert.equal(elements.get("run-list").children.length, 0);
    assert.equal(elements.get("active-run-title").textContent, "Select a run");
    assert.equal(pushedPaths.length, 0);

    // 2. Stale 401 refreshAll rejecting after a newer authenticated refreshAll succeeds must NOT wipe the dashboard.
    mode = "slow-401";
    const pSlow401 = refreshAll(true);
    await new Promise((resolve) => setTimeout(resolve, 10));
    mode = "fast-authed";
    await refreshAll(true);
    assert.equal(elements.get("active-run-title").textContent, "run-fresh · craft · succeeded (fresh-repo)");
    releaseStale401();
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
    ["wasm-pill", makeNode("span")],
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
    if (s.includes("/assets/viewer.wasm")) {
      return { ok: false, status: 404 };
    }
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
    ["wasm-pill", makeNode("span")],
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
    if (s.includes("/assets/viewer.wasm") || s.includes("stream=1")) {
      return { ok: false, status: 404, text: async () => "missing", body: null };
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
    if (s.endsWith("/api/v1/runs/run-live-1/publications")) {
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
    if (s.endsWith("/api/v1/runs/run-pub-err/publications")) {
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
    runStatus = "running";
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
    runStatus = "running";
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
    await new Promise((resolve) => setTimeout(resolve, 40));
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
      if (s.endsWith("/api/v1/runs/run-blocked-1/publications")) {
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
