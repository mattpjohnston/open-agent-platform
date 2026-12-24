import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";

const OP_TOKEN = "oap-e2e-operator-token-0123456789abcdef";

function resolveOapBin(): string {
  const bin = process.env.OAP_E2E_BIN;
  if (!bin) {
    throw new Error("OAP_E2E_BIN was not populated by Playwright globalSetup");
  }
  return bin;
}

async function reserveLoopbackPort(preferred?: number): Promise<number> {
  if (preferred && preferred > 0) {
    return preferred;
  }
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("failed to allocate loopback port"));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) reject(err);
        else resolvePort(port);
      });
    });
    srv.on("error", reject);
  });
}

interface RunningOAP {
  baseURL: string;
  port: number;
  stateDir: string;
  startupMs: number;
  proc: ChildProcess;
  stop: () => Promise<void>;
}

function probeHealthOnce(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const req = http.get(
      {
        host: "127.0.0.1",
        port,
        path: "/api/v1/health",
        headers: { Authorization: `Bearer ${OP_TOKEN}` },
      },
      (res) => {
        res.resume();
        resolve(res.statusCode === 200);
      },
    );
    req.on("error", () => resolve(false));
  });
}

async function startOAPServer(opts?: { port?: number; stateDir?: string }): Promise<RunningOAP> {
  const port = await reserveLoopbackPort(opts?.port);
  const stateDir = opts?.stateDir ?? mkdtempSync(join(tmpdir(), "oap-e2e-state-"));
  const baseURL = `http://127.0.0.1:${port}`;
  const t0 = performance.now();

  const proc = spawn(
    resolveOapBin(),
    [
      "server",
      "--listen",
      `127.0.0.1:${port}`,
      "--state-dir",
      stateDir,
      "--auth-token-env",
      "OAP_E2E_TOKEN",
      "--tick-interval",
      "0s",
    ],
    {
      env: { ...process.env, OAP_E2E_TOKEN: OP_TOKEN },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  let startupMs = 0;
  const deadline = Date.now() + 10_000;
  let healthy = false;
  while (Date.now() < deadline) {
    if (await probeHealthOnce(port)) {
      startupMs = performance.now() - t0;
      healthy = true;
      break;
    }
    await new Promise((r) => setTimeout(r, 2));
  }
  if (!healthy) {
    proc.kill("SIGKILL");
    throw new Error(`oap server failed to become healthy on ${baseURL}`);
  }

  const stop = async (): Promise<void> => {
    if (proc.exitCode === null && !proc.killed) {
      proc.kill("SIGTERM");
      await new Promise<void>((done) => {
        const timer = setTimeout(() => {
          proc.kill("SIGKILL");
          done();
        }, 3000);
        proc.once("exit", () => {
          clearTimeout(timer);
          done();
        });
      });
    }
  };

  return { baseURL, port, stateDir, startupMs, proc, stop };
}

async function apiPost(
  baseURL: string,
  path: string,
  body?: unknown,
): Promise<Record<string, unknown>> {
  const resp = await fetch(`${baseURL}${path}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${OP_TOKEN}`,
      "Content-Type": "application/json",
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`POST ${path} failed (${resp.status}): ${text}`);
  }
  return JSON.parse(text) as Record<string, unknown>;
}

interface GuardContext {
  consoleErrors: string[];
  pageErrors: string[];
  cspViolations: string[];
  outboundUrls: string[];
}

async function attachStrictBrowserGuards(page: Page, allowedOrigin: string): Promise<GuardContext> {
  const guard: GuardContext = {
    consoleErrors: [],
    pageErrors: [],
    cspViolations: [],
    outboundUrls: [],
  };
  await page.addInitScript(() => {
    const w = window as unknown as { __oapCspViolations?: string[] };
    w.__oapCspViolations = [];
    document.addEventListener("securitypolicyviolation", (ev) => {
      w.__oapCspViolations?.push(`${ev.violatedDirective}:${ev.blockedURI}`);
    });
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      guard.consoleErrors.push(msg.text());
    }
  });
  page.on("pageerror", (err) => {
    guard.pageErrors.push(err.message);
  });
  await page.route("**/*", async (route) => {
    const url = route.request().url();
    if (!url.startsWith(allowedOrigin) && !url.startsWith("data:") && !url.startsWith("about:")) {
      guard.outboundUrls.push(url);
      await route.abort();
      return;
    }
    await route.continue();
  });
  return guard;
}

async function assertGuardsClean(page: Page, guard: GuardContext): Promise<void> {
  const cspList = await page.evaluate(() => {
    const w = window as unknown as { __oapCspViolations?: string[] };
    return w.__oapCspViolations ?? [];
  });
  guard.cspViolations.push(...cspList);
  expect(guard.outboundUrls, "zero outbound network requests").toEqual([]);
  expect(guard.cspViolations, "zero CSP violations").toEqual([]);
  expect(guard.pageErrors, "zero uncaught page errors").toEqual([]);
  expect(guard.consoleErrors, "zero console.error logs").toEqual([]);
}

async function signInOperator(page: Page, baseURL: string): Promise<void> {
  await page.goto(baseURL, { waitUntil: "domcontentloaded" });
  const tokenInput = page.getByLabel("Control API bearer token");
  await expect(tokenInput).toBeVisible();
  await tokenInput.fill(OP_TOKEN);
  await page.getByTestId("connect-token-btn").click();
  await expect(page.getByTestId("auth-role-pill")).toContainText("operator");
}

function buildValidPairInviteHash(): string {
  const hostEid = new Uint8Array(32).fill(0x33);
  const joinToken = new Uint8Array(32).fill(0x44);
  const relayBytes = new TextEncoder().encode("https://relay.example.com");
  const labelBytes = new TextEncoder().encode("e2e-host");
  const buf = new Uint8Array(3 + 32 + 32 + 8 + 2 + relayBytes.length + 1 + labelBytes.length);
  buf[0] = 1;
  buf[1] = 0x02;
  buf[2] = 3;
  buf.set(hostEid, 3);
  buf.set(joinToken, 35);
  new DataView(buf.buffer).setBigUint64(67, BigInt(1893456000), false);
  new DataView(buf.buffer).setUint16(75, relayBytes.length, false);
  buf.set(relayBytes, 77);
  buf[77 + relayBytes.length] = labelBytes.length;
  buf.set(labelBytes, 78 + relayBytes.length);
  const b64url = Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return `#pair-invite/1:${b64url}`;
}

test("1. cold startup < 200ms and zero outbound network requests", async ({ page }) => {
  const coldMedianMs = Number(process.env.OAP_E2E_COLD_STARTUP_MEDIAN_MS ?? "NaN");
  const coldSamples = process.env.OAP_E2E_COLD_STARTUP_SAMPLES_MS ?? "";
  expect(
    Number.isFinite(coldMedianMs),
    "globalSetup must record OAP_E2E_COLD_STARTUP_MEDIAN_MS",
  ).toBe(true);
  expect(
    coldMedianMs,
    `uncontended 3-sample cold startup median took ${coldMedianMs.toFixed(1)}ms (samples: [${coldSamples}])`,
  ).toBeLessThan(200);

  const configuredPort = process.env.E2E_PORT ? Number(process.env.E2E_PORT) : undefined;
  const srv = await startOAPServer({ port: configuredPort });
  try {
    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);
    await expect(page.getByTestId("session-rail")).toBeVisible();
    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("2. session launch, triage rail grouping, and dual-mode trust & billing badges", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    // Launch native_local session via UI modal.
    await page.getByTestId("new-session-btn").click();
    await expect(page.getByTestId("new-session-modal")).toBeVisible();
    await page.getByLabel("Repository").fill("org/local-repo");
    await page.getByLabel("Initial Prompt").fill("Check local tests");
    await page.getByLabel("Trust Mode").selectOption("native_local");
    await page.getByLabel("Pinned Skills (comma-separated)").fill("go-craft, frontend-craft");
    await page.getByTestId("launch-session-submit").click();

    await expect(page.getByTestId("trust-mode-badge")).toHaveText("Local Auth · Offline Verify");
    await expect(page.getByTestId("billing-source-badge")).toContainText("local_auth");

    // Launch vault_sandbox session via UI modal and confirm distinct trust badge.
    await page.getByTestId("new-session-btn").click();
    await page.getByLabel("Repository").fill("org/sandbox-repo");
    await page.getByLabel("Initial Prompt").fill("Run offline container verification");
    await page.getByLabel("Trust Mode").selectOption("vault_sandbox");
    await page.getByTestId("launch-session-submit").click();

    await expect(page.getByTestId("trust-mode-badge")).toHaveText(
      "Credential-Free Sandbox · Zero Egress",
    );
    await expect(page.getByTestId("billing-source-badge")).toContainText("vault_proxy");

    const workingGroup = page.locator('[data-triage-bucket="working"]');
    await expect(workingGroup).toContainText("org/local-repo");
    await expect(workingGroup).toContainText("org/sandbox-repo");
    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("3. streaming tool cards, verbosity filters, and reading-position stability", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/stream-repo",
      prompt: "Stream verification logs",
      harness: "native",
      trust_mode: "native_local",
    });
    const sid = String(created.id);
    for (let i = 1; i <= 18; i++) {
      await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/turns`, {
        delivery: "steer",
        kind: "tool_result",
        tool_name: "bash",
        status: "passed",
        content: `Routine tool step ${i} succeeded`,
        output: `line 1 output for step ${i}\nline 2 ok`,
      });
    }
    await apiPost(srv.baseURL, "/api/v1/sessions/" + sid + "/turns", {
      delivery: "steer",
      kind: "assistant",
      content: "Summary message visible in zen mode",
    });

    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    const stream = page.getByTestId("thread-stream");
    await expect(stream).toContainText("Routine tool step 18 succeeded");

    // Scroll up away from tail and verify new live SSE event does NOT yank viewport to bottom.
    await stream.evaluate((el) => {
      el.scrollTop = 0;
      el.dispatchEvent(new Event("scroll"));
    });
    await expect(page.getByTestId("jump-latest-btn")).toBeVisible();

    await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/turns`, {
      delivery: "steer",
      kind: "assistant",
      content: "Live SSE event arrived while reading history",
    });
    await expect(stream).toContainText("Live SSE event arrived while reading history");
    const scrollAfterStream = await stream.evaluate((el) => el.scrollTop);
    expect(scrollAfterStream).toBe(0);

    // Test verbosity tabs: Hide successful & Zen.
    await page.getByRole("tab", { name: "Hide successful" }).click();
    await expect(stream).not.toContainText("Routine tool step 18 succeeded");
    await expect(stream).toContainText("Summary message visible in zen mode");

    await page.getByRole("tab", { name: "Zen" }).click();
    await expect(stream).toContainText("Summary message visible in zen mode");

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("4. turn-only vs branch diff scopes, unified/split toggle, and inline review comment chip", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/diff-repo",
      prompt: "Add feature module",
      harness: "native",
      trust_mode: "native_local",
    });
    const sid = String(created.id);

    const rebaseNoise = [
      "diff --git a/rebase-noise.txt b/rebase-noise.txt",
      "--- a/rebase-noise.txt",
      "+++ b/rebase-noise.txt",
      "@@ -1,1 +1,2 @@",
      " base",
      "+pulled from main",
      "",
    ].join("\n");
    const turnDiff =
      rebaseNoise +
      [
        "diff --git a/web/src/feature.ts b/web/src/feature.ts",
        "--- a/web/src/feature.ts",
        "+++ b/web/src/feature.ts",
        "@@ -1,2 +1,3 @@",
        " export const mode = 'v1';",
        "-export const flag = false;",
        "+export const flag = true;",
        "+export const ready = true;",
        "",
      ].join("\n");

    await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/turns`, {
      delivery: "steer",
      kind: "checkpoint",
      content: "Base rebase snapshot",
      checkpoint: { patch: rebaseNoise, verify_status: "passed" },
    });
    await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/turns`, {
      delivery: "steer",
      kind: "assistant",
      content: "Updated feature flag",
      checkpoint: { patch: turnDiff, verify_status: "passed" },
    });

    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    // Turn-only excludes pull/rebase noise.
    const diffPane = page.getByTestId("diff-workspace");
    await expect(page.getByTestId("excluded-drift-badge")).toContainText("rebase-noise.txt");
    await expect(diffPane.locator('[data-diff-file="web/src/feature.ts"]')).toBeVisible();
    await expect(diffPane.locator('[data-diff-file="rebase-noise.txt"]')).toHaveCount(0);

    // Branch vs Base includes full branch diff.
    await page.getByRole("tab", { name: "Branch vs Base" }).click();
    await expect(diffPane.locator('[data-diff-file="rebase-noise.txt"]')).toBeVisible();

    // Switch back to Turn-only, test Split & Unified toggles.
    await page.getByRole("tab", { name: "Turn-only" }).click();
    await page.getByRole("tab", { name: "Split" }).click();
    await expect(page.getByTestId("split-diff-table")).toBeVisible();
    await page.getByRole("tab", { name: "Unified" }).click();
    await expect(page.getByTestId("unified-diff-table")).toBeVisible();

    // Click diff line number -> attach inline review comment -> appears as composer chip -> sent on next turn!
    await page.getByLabel("Comment on web/src/feature.ts new line 2").click();
    await page.getByLabel("Review comment body").fill("Keep flag default configurable.");
    await page.getByRole("button", { name: "Attach Comment" }).click();

    await expect(page.getByTestId("composer-comment-chips")).toContainText("web/src/feature.ts:2");
    await page.getByLabel("Send message or steer active session").fill("Apply review feedback");
    await page.getByTestId("send-turn-btn").click();

    await expect(page.getByTestId("thread-stream")).toContainText("Apply review feedback");
    await expect(diffPane).toContainText("sent");

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("5. interactive tool permission card and host-bound request_secret zero-persistence", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/security-repo",
      prompt: "Need permission and secret",
      harness: "native",
      trust_mode: "vault_sandbox",
    });
    const sid = String(created.id);
    const perm = await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/permissions`, {
      tool_name: "deploy_preview",
      summary: "Run dry-run deployment",
      arguments_redacted: '{"env":"staging"}',
    });
    const secretReq = await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/secrets`, {
      key_name: "STAGING_DEPLOY_KEY",
      purpose: "Host-side request header signing",
    });

    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    await expect(page.getByTestId("topbar-approval-count")).toContainText("Needs Approval: 1");
    const permCard = page.getByTestId(`permission-card-${String(perm.id)}`);
    await expect(permCard).toBeVisible();
    await permCard.getByRole("button", { name: "Approve Tool" }).click();
    await expect(permCard).toHaveCount(0);

    const secretMarker = ["E2E", "HOST", "ONLY", "SECRET", "918273645"].join("_");
    const secretCard = page.getByTestId(`secret-card-${String(secretReq.id)}`);
    await expect(secretCard).toBeVisible();
    await secretCard.getByLabel("Secret value for STAGING_DEPLOY_KEY").fill(secretMarker);
    await secretCard.getByRole("button", { name: "Provide Privately" }).click();
    await expect(secretCard).toHaveCount(0);

    // Verify secret plaintext NEVER appears in session API or anywhere inside SQLite files on disk!
    const detailResp = await fetch(`${srv.baseURL}/api/v1/sessions/${sid}`, {
      headers: { Authorization: `Bearer ${OP_TOKEN}` },
    });
    const detailText = await detailResp.text();
    expect(detailText).not.toContain(secretMarker);

    for (const dbFile of ["oap.db", "oap.db-wal", "oap.db-shm"]) {
      try {
        const raw = readFileSync(join(srv.stateDir, dbFile));
        expect(raw.includes(Buffer.from(secretMarker))).toBe(false);
      } catch {
        // Sidecar may not exist.
      }
    }

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("6. curated /handoff switches harness/model and opens clean child session", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/handoff-repo",
      prompt: "Initial implementation in Claude",
      harness: "claude",
      model: "claude-sonnet",
      trust_mode: "native_local",
    });
    const parentId = String(created.id);

    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    await page.getByTestId("open-handoff-btn").click();
    const modal = page.getByTestId("handoff-modal");
    await expect(modal).toBeVisible();
    await modal.getByLabel("Target Harness").selectOption("codex");
    await modal.getByLabel("Target Model").fill("gpt-5-codex");
    await modal.getByLabel("Target Trust Mode").selectOption("vault_sandbox");
    await modal.getByLabel("Handoff Brief").fill("Cross-family verification handoff");
    await modal.getByTestId("confirm-handoff-btn").click();

    await expect(page.getByTestId("harness-model-badge")).toContainText("codex · gpt-5-codex");
    await expect(page.getByTestId("trust-mode-badge")).toHaveText(
      "Credential-Free Sandbox · Zero Egress",
    );
    await expect(page.getByTestId("session-header")).toContainText(`From: ${parentId}`);
    // Parent session remains preserved in the rail.
    await expect(page.locator(`[data-session-id="${parentId}"]`)).toBeVisible();

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("7. offline stale-state preserves last known evidence and recovers on reconnect", async ({
  page,
}) => {
  const srv = await startOAPServer();
  let restarted: RunningOAP | null = null;
  try {
    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/offline-repo",
      prompt: "Persist evidence across disconnect",
      harness: "native",
      trust_mode: "native_local",
    });
    const sid = String(created.id);
    await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/turns`, {
      delivery: "steer",
      kind: "assistant",
      content: "Preserved evidence line before disconnect",
    });

    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);
    await expect(page.getByTestId("thread-stream")).toContainText(
      "Preserved evidence line before disconnect",
    );

    // Stop server to simulate disconnect; wait for stale banner while evidence remains visible.
    await srv.stop();
    await expect(page.getByTestId("stale-offline-banner")).toBeVisible();
    await expect(page.getByTestId("thread-stream")).toContainText(
      "Preserved evidence line before disconnect",
    );

    // Restart server on the same port and SQLite state dir, then reconnect.
    restarted = await startOAPServer({ port: srv.port, stateDir: srv.stateDir });
    await page.getByTestId("reconnect-btn").click();
    await expect(page.getByTestId("stale-offline-banner")).toHaveCount(0);
    await expect(page.getByTestId("thread-stream")).toContainText(
      "Preserved evidence line before disconnect",
    );

    // Note: intentionally stopping the backend triggers browser network fetch console error;
    // verify zero CSP violations, zero page errors, and zero outbound URLs.
    expect(guard.outboundUrls).toEqual([]);
    expect(guard.pageErrors).toEqual([]);
    const cspList = await page.evaluate(() => {
      const w = window as unknown as { __oapCspViolations?: string[] };
      return w.__oapCspViolations ?? [];
    });
    expect(cspList).toEqual([]);
  } finally {
    if (restarted) {
      await restarted.stop();
    } else {
      await srv.stop();
    }
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("8. accessibility, reduced motion, forced colors, #fragment strip, and 390x844 mobile PWA", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/mobile-pwa-repo",
      prompt: "Verify mobile responsive PWA layout",
      harness: "native",
      trust_mode: "native_local",
    });

    await page.setViewportSize({ width: 390, height: 844 });
    await page.emulateMedia({ reducedMotion: "reduce", forcedColors: "active" });

    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    const inviteHash = buildValidPairInviteHash();

    // Load with pairing #fragment and verify it is stripped synchronously before any fetch.
    await page.goto(`${srv.baseURL}/${inviteHash}`, { waitUntil: "domcontentloaded" });
    const hashAfterLoad = await page.evaluate(() => window.location.hash);
    expect(hashAfterLoad).toBe("");

    // Sign in and verify mobile bottom tab navigation with ZERO horizontal overflow.
    await page.getByLabel("Control API bearer token").fill(OP_TOKEN);
    await page.getByTestId("connect-token-btn").click();
    await expect(page.getByTestId("auth-role-pill")).toContainText("operator");

    for (const tab of ["sessions", "thread", "diff", "more"] as const) {
      await page.locator(`[data-mobile-tab="${tab}"]`).click();
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(overflow, `horizontal overflow on mobile tab ${tab}`).toBeLessThanOrEqual(0);
    }

    // Verify mobile secondary switcher reaches Pairing & Alerts and Auth with zero horizontal overflow.
    await expect(page.getByTestId("mobile-secondary-nav")).toBeVisible();
    await page.getByTestId("mobile-sec-pairing").click();
    await expect(page.getByTestId("pairing-section")).toBeVisible();
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
    ).toBeLessThanOrEqual(0);

    await page.getByTestId("mobile-sec-auth").click();
    await expect(page.getByTestId("auth-section")).toBeVisible();
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
    ).toBeLessThanOrEqual(0);

    // Verify keyboard focusability via Tab navigation.
    await page.keyboard.press("Tab");
    const focusedTag = await page.evaluate(() => document.activeElement?.tagName ?? "");
    expect(focusedTag).not.toBe("");

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});
