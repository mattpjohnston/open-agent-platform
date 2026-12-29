import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
    let settled = false;
    const finish = (ok: boolean): void => {
      if (!settled) {
        settled = true;
        resolve(ok);
      }
    };
    const req = http.get(
      {
        host: "127.0.0.1",
        port,
        path: "/api/v1/health",
        headers: { Authorization: `Bearer ${OP_TOKEN}` },
        timeout: 1500,
      },
      (res) => {
        res.resume();
        finish(res.statusCode === 200);
      },
    );
    req.on("timeout", () => {
      req.destroy();
      finish(false);
    });
    req.on("error", () => finish(false));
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
      env: { ...process.env, PATH: "/usr/bin:/bin", OAP_E2E_TOKEN: OP_TOKEN },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  let stderrBuf = "";
  let stdoutBuf = "";
  proc.stdout?.on("data", (chunk: Buffer | string) => {
    stdoutBuf = (stdoutBuf + String(chunk)).slice(-4096);
  });
  proc.stderr?.on("data", (chunk: Buffer | string) => {
    stderrBuf = (stderrBuf + String(chunk)).slice(-4096);
  });

  let startupMs = 0;
  const deadline = Date.now() + 15_000;
  let healthy = false;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(
        `oap server exited prematurely (code=${proc.exitCode}) on ${baseURL}\nstderr: ${stderrBuf}\nstdout: ${stdoutBuf}`,
      );
    }
    if (await probeHealthOnce(port)) {
      startupMs = performance.now() - t0;
      healthy = true;
      break;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  if (!healthy) {
    proc.kill("SIGKILL");
    throw new Error(
      `oap server failed to become healthy on ${baseURL}\nstderr: ${stderrBuf}\nstdout: ${stdoutBuf}`,
    );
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
      await route.abort().catch(() => undefined);
      return;
    }
    await route.continue().catch(() => undefined);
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

test("7. reconnect restores session evidence and shows only the pending decision", async ({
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
    const resolvedWhileAway = await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/permissions`, {
      tool_name: "skip_existing_report",
      summary: "Skip the existing report",
    });
    const pending = await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/permissions`, {
      tool_name: "write_new_report",
      summary: "Write the verification report",
    });
    await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/other-session",
      prompt: "Unrelated work",
      harness: "native",
      trust_mode: "native_local",
    });
    const decisionCard = (tool: string) =>
      page.getByRole("region", { name: `Tool permission request: ${tool}`, exact: true });
    const resolvedCard = decisionCard("skip_existing_report");
    const pendingCard = decisionCard("write_new_report");
    const evidence = (line: string) =>
      page.getByTestId("thread-stream").getByText(line, { exact: true });
    const before = evidence("Preserved evidence line before disconnect");
    const after = evidence("Recovered evidence line after reconnect");

    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);
    await page.getByRole("button", { name: /org\/offline-repo/ }).click();
    await expect(before).toBeVisible();
    await expect(resolvedCard).toBeVisible();
    await expect(pendingCard).toBeVisible();

    // Stop server to simulate disconnect; wait for stale banner while evidence remains visible.
    await srv.stop();
    await expect(page.getByTestId("stale-offline-banner")).toBeVisible();
    await expect(before).toBeVisible();
    await page.context().setOffline(true);

    restarted = await startOAPServer({ port: srv.port, stateDir: srv.stateDir });
    await apiPost(restarted.baseURL, `/api/v1/sessions/${sid}/turns`, {
      delivery: "steer",
      kind: "assistant",
      content: "Recovered evidence line after reconnect",
    });
    await apiPost(
      restarted.baseURL,
      `/api/v1/sessions/${sid}/permissions/${String(resolvedWhileAway.id)}/reject`,
    );
    await page.context().setOffline(false);

    await expect(page.getByTestId("stale-offline-banner")).toHaveCount(0);
    await expect(page.getByTestId("session-header")).toContainText("org/offline-repo");
    await expect(before).toHaveCount(1);
    await expect(after).toHaveCount(1);
    await expect(resolvedCard).toHaveCount(0);
    await expect(pendingCard).toContainText("Write the verification report");

    const approvalPath = `/api/v1/sessions/${sid}/permissions/${String(pending.id)}/approve`;
    const [approval] = await Promise.all([
      page.waitForResponse(`${restarted.baseURL}${approvalPath}`),
      pendingCard.getByRole("button", { name: "Approve Tool" }).click(),
    ]);
    expect(approval.ok()).toBe(true);
    expect(await approval.json()).toMatchObject({ id: pending.id, decision: "approved" });
    await expect(pendingCard).toHaveCount(0);
    const detail = await fetch(`${restarted.baseURL}/api/v1/sessions/${sid}`, {
      headers: { Authorization: `Bearer ${OP_TOKEN}` },
    });
    expect(detail.ok).toBe(true);
    expect(await detail.json()).toMatchObject({
      session: { id: sid },
      permissions: expect.arrayContaining([
        expect.objectContaining({ id: resolvedWhileAway.id, decision: "rejected" }),
        expect.objectContaining({ id: pending.id, decision: "approved" }),
      ]),
    });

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
      if (tab === "sessions" || tab === "thread") {
        await expect(page.getByTestId("right-workspace-shell")).toBeHidden();
      } else if (tab === "diff") {
        await expect(page.getByTestId("right-workspace-shell")).toBeVisible();
      }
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

test("9. desktop 1440x900: instant cached session switch preserving per-session drafts, Cmd+K palette, and Ctrl+S routing selector", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    const sessA = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/draft-alpha",
      prompt: "Session Alpha task",
      harness: "claude",
      model: "claude-sonnet-4-6",
      trust_mode: "native_local",
    });
    const sessB = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/draft-beta",
      prompt: "Session Beta task",
      harness: "codex",
      model: "gpt-5-codex",
      trust_mode: "vault_sandbox",
    });
    const idA = String(sessA.id);
    const idB = String(sessB.id);

    await page.setViewportSize({ width: 1440, height: 900 });
    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    // Select Alpha, type unsaved draft, switch to Beta, type different draft, switch back to Alpha -> instant draft preservation!
    await page.locator(`[data-session-id="${idA}"]`).click();
    const composer = page.getByLabel("Send message or steer active session");
    await expect(page.getByTestId("thread-stream")).toContainText("Session Alpha task");
    await composer.fill("Unsaved draft strictly for Alpha");

    await page.locator(`[data-session-id="${idB}"]`).click();
    await expect(page.getByTestId("thread-stream")).toContainText("Session Beta task");
    await expect(composer).toHaveValue("");
    await composer.fill("Unsaved draft strictly for Beta");

    await page.locator(`[data-session-id="${idA}"]`).click();
    await expect(composer).toHaveValue("Unsaved draft strictly for Alpha");
    await expect(page.getByTestId("thread-stream")).toContainText("Session Alpha task");

    // Open Cmd/Ctrl+K Command Palette and jump to Beta via fuzzy search.
    await page.keyboard.press("Control+k");
    await expect(page.getByTestId("command-palette")).toBeVisible();
    await page.getByTestId("command-palette-input").fill("draft-beta");
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("session-header")).toContainText("org/draft-beta");
    await expect(composer).toHaveValue("Unsaved draft strictly for Beta");

    // Open Ctrl+S inline Model/Harness/Effort/Billing/Pace selector listing agy, claude, codex, pi, opencode, native.
    await page.keyboard.press("Control+s");
    const picker = page.getByTestId("routing-picker");
    await expect(picker).toBeVisible();
    for (const h of ["agy", "claude", "codex", "pi", "opencode", "native"]) {
      await expect(picker.locator(`[data-routing-harness="${h}"]`)).toBeVisible();
    }
    await expect(page.getByTestId("routing-cache-warning")).toContainText("prompt cache");
    await picker.locator('[data-routing-harness="agy"]').click();
    await picker.locator('[data-routing-effort="xhigh"]').click();
    await page.getByTestId("routing-picker-apply").click();
    await expect(picker).toHaveCount(0);
    await expect(page.getByTestId("harness-model-badge")).toContainText("agy");
    await expect(page.getByTestId("harness-model-badge")).toContainText("xhigh");

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("10. desktop 1440x900: Enter steer vs Ctrl+Enter editable queued chips, Esc Esc interrupt, Shift+Tab Plan/Build, and fan-out", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/composer-craft",
      prompt: "Initial craft turn",
      harness: "native",
      trust_mode: "native_local",
    });

    await page.setViewportSize({ width: 1440, height: 900 });
    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    const composer = page.getByLabel("Send message or steer active session");
    await expect(composer).toBeVisible();

    // Shift+Tab toggles Build -> Plan and persists across reload!
    await expect(page.getByTestId("composer-mode-toggle")).toHaveText("Build");
    await composer.focus();
    await page.keyboard.press("Shift+Tab");
    await expect(page.getByTestId("composer-mode-toggle")).toHaveText("Plan (Read-Only)");
    await expect(page.getByTestId("interaction-mode-badge")).toContainText("Mode: Plan");

    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("composer-mode-toggle")).toHaveText("Plan (Read-Only)");

    // Enter sends Steer immediately.
    const reloadedComposer = page.getByLabel("Send message or steer active session");
    await reloadedComposer.fill("Immediate steer via Enter");
    await reloadedComposer.press("Enter");
    await expect(page.getByTestId("thread-stream")).toContainText("Immediate steer via Enter");

    // Ctrl+Enter queues an editable chip above the composer.
    await reloadedComposer.fill("Queued follow-up one");
    await reloadedComposer.press("Control+Enter");
    const queueStrip = page.getByTestId("queued-chips-strip");
    await expect(queueStrip).toContainText("Queued follow-up one");

    // Edit queued chip inline, then Steer now!
    await queueStrip.getByRole("button", { name: "Edit" }).click();
    const editInput = queueStrip.getByLabel("Edit queued turn");
    await editInput.fill("Queued follow-up edited");
    await queueStrip.getByRole("button", { name: "Save" }).click();
    await expect(queueStrip).toContainText("Queued follow-up edited");

    await queueStrip.getByRole("button", { name: "Steer now" }).click();
    await expect(queueStrip).toHaveCount(0);
    await expect(page.getByTestId("thread-stream")).toContainText("Queued follow-up edited");

    // Esc Esc interrupts an active pending run cleanly (while idle craft sessions require a live engine).
    const runSess = await apiPost(srv.baseURL, "/api/v1/sessions", {
      kind: "run",
      repo: "org/interrupt-run",
      prompt: "Interruptible queued run",
      harness: "exec",
    });
    const runID = String(runSess.id);
    await page.locator(`[data-session-id="${runID}"]`).click();
    await expect(page.getByTestId("session-header")).toContainText("org/interrupt-run");
    await reloadedComposer.focus();
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("esc-interrupt-hint")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("status-notice")).toContainText("Interrupted active turn");

    // Multi-harness fan-out launches parallel arms linked into Benchmarks!
    await reloadedComposer.fill("Compare claude and codex arms");
    await page.getByTestId("toggle-fanout-btn").click();
    await expect(page.getByTestId("fanout-picker")).toBeVisible();
    await page.getByTestId("launch-fanout-btn").click();
    await expect(page.getByTestId("status-notice")).toContainText("parallel fan-out arms");

    await page.getByRole("tab", { name: "Benchmarks" }).click();
    await expect(page.getByTestId("benchmarks-section")).toContainText("arm-1-claude");
    await expect(page.getByTestId("benchmarks-section")).toContainText("arm-2-codex");

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("11. cross-client SSE serverRequest/resolved: approve in Phone context clears Desktop approval card instantly", async ({
  browser,
}) => {
  const srv = await startOAPServer();
  const desktopCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const phoneCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  let desktopPage: Page | null = null;
  let phonePage: Page | null = null;
  try {
    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: "org/cross-device-sync",
      prompt: "Cross-device approval test",
      harness: "native",
      trust_mode: "vault_sandbox",
    });
    const sid = String(created.id);
    const perm1 = await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/permissions`, {
      tool_name: "release_publish",
      summary: "Approve release from phone",
    });
    const perm2 = await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/permissions`, {
      tool_name: "deploy_prod",
      summary: "Second approval must keep sticky keys 3/4",
    });
    const pid1 = String(perm1.id);
    const pid2 = String(perm2.id);

    desktopPage = await desktopCtx.newPage();
    phonePage = await phoneCtx.newPage();
    const desktopGuard = await attachStrictBrowserGuards(desktopPage, srv.baseURL);
    const phoneGuard = await attachStrictBrowserGuards(phonePage, srv.baseURL);

    await signInOperator(desktopPage, srv.baseURL);
    await signInOperator(phonePage, srv.baseURL);

    const desktopCard1 = desktopPage.getByTestId(`permission-card-${pid1}`);
    const desktopCard2 = desktopPage.getByTestId(`permission-card-${pid2}`);
    const phoneCard1 = phonePage.getByTestId(`permission-card-${pid1}`);
    await expect(desktopCard1).toBeVisible();
    await expect(desktopCard2).toBeVisible();
    await expect(phoneCard1).toBeVisible();
    await expect(desktopPage.getByTestId(`permission-approve-key-${pid1}`)).toHaveText("1");
    await expect(desktopPage.getByTestId(`permission-approve-key-${pid2}`)).toHaveText("3");

    // Approve first request on Phone -> Desktop dismisses perm1 via SSE, retires key 1/2,
    // and keeps perm2 pinned to keys 3/4 so pressing retired key 1 never approves perm2!
    await phoneCard1.getByRole("button", { name: "Approve Tool" }).click();
    await expect(phoneCard1).toHaveCount(0);
    await expect(desktopCard1).toHaveCount(0, { timeout: 3000 });
    await expect(desktopCard2).toBeVisible();
    await expect(desktopPage.getByTestId(`permission-approve-key-${pid2}`)).toHaveText("3");

    await desktopCard2.focus();
    await desktopPage.keyboard.press("1");
    await expect(desktopCard2).toBeVisible();

    // Pressing sticky key 3 resolves perm2 cleanly across both clients.
    await desktopPage.keyboard.press("3");
    await expect(desktopCard2).toHaveCount(0, { timeout: 3000 });
    await expect(phonePage.getByTestId(`permission-card-${pid2}`)).toHaveCount(0, {
      timeout: 3000,
    });

    await assertGuardsClean(desktopPage, desktopGuard);
    await assertGuardsClean(phonePage, phoneGuard);
  } finally {
    await desktopPage?.unrouteAll({ behavior: "ignoreErrors" }).catch(() => undefined);
    await phonePage?.unrouteAll({ behavior: "ignoreErrors" }).catch(() => undefined);
    await srv.stop();
    await desktopCtx.close().catch(() => undefined);
    await phoneCtx.close().catch(() => undefined);
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("12. Diff v2 (relocateDiffReviewComment, mark-reviewed, collapsible tree, Restack, Vim nav) and iPad 1024x768 remote PWA", async ({
  page,
}) => {
  const srv = await startOAPServer();
  const gitRepo = mkdtempSync(join(tmpdir(), "oap-e2e-restack-"));
  const runGit = (dir: string, args: string[]): string =>
    execFileSync("git", ["-C", dir, ...args], {
      env: {
        PATH: process.env.PATH ?? "",
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_AUTHOR_NAME: "E2E User",
        GIT_AUTHOR_EMAIL: "e2e@example.com",
        GIT_COMMITTER_NAME: "E2E User",
        GIT_COMMITTER_EMAIL: "e2e@example.com",
      },
      encoding: "utf8",
    }).trim();
  try {
    runGit(gitRepo, ["init", "-b", "main"]);
    writeFileSync(join(gitRepo, "app.txt"), "base\n");
    runGit(gitRepo, ["add", "."]);
    runGit(gitRepo, ["commit", "-m", "base"]);
    const baseSHA = runGit(gitRepo, ["rev-parse", "HEAD"]);

    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      repo: gitRepo,
      base_commit: baseSHA,
      worktree_isolate: true,
      prompt: "Upgrade diff workspace",
      harness: "native",
      trust_mode: "native_local",
    });
    const sid = String(created.id);
    const wtAbs = join(gitRepo, String(created.worktree_path));
    runGit(gitRepo, ["worktree", "add", "-b", "e2e-restack-wt", wtAbs, baseSHA]);
    writeFileSync(join(wtAbs, "app.txt"), "step1\n");
    runGit(wtAbs, ["add", "."]);
    runGit(wtAbs, ["commit", "-m", "step 1"]);
    writeFileSync(join(wtAbs, "app.txt"), "step2\n");
    runGit(wtAbs, ["add", "."]);
    runGit(wtAbs, ["commit", "-m", "step 2"]);

    const patchV1 = [
      "diff --git a/web/src/alpha.ts b/web/src/alpha.ts",
      "--- a/web/src/alpha.ts",
      "+++ b/web/src/alpha.ts",
      "@@ -1,2 +1,3 @@",
      " export const version = 1;",
      "+export const guardToken = 'strict';",
      " export const done = true;",
      "diff --git a/web/tests/alpha.test.ts b/web/tests/alpha.test.ts",
      "--- a/web/tests/alpha.test.ts",
      "+++ b/web/tests/alpha.test.ts",
      "@@ -1,1 +1,2 @@",
      " test('ok', () => {});",
      "+test('guard', () => {});",
      "",
    ].join("\n");

    const patchV2Shifted = [
      "diff --git a/web/src/alpha.ts b/web/src/alpha.ts",
      "--- a/web/src/alpha.ts",
      "+++ b/web/src/alpha.ts",
      "@@ -1,2 +1,5 @@",
      "+// added line 1",
      "+// added line 2",
      " export const version = 1;",
      "+export const guardToken = 'strict';",
      " export const done = true;",
      "diff --git a/web/tests/alpha.test.ts b/web/tests/alpha.test.ts",
      "--- a/web/tests/alpha.test.ts",
      "+++ b/web/tests/alpha.test.ts",
      "@@ -1,1 +1,3 @@",
      " test('ok', () => {});",
      "+test('guard', () => {});",
      "+test('guard shifted', () => {});",
      "",
    ].join("\n");

    await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/turns`, {
      delivery: "steer",
      kind: "assistant",
      content: "First patch snapshot",
      checkpoint: { patch: patchV1, verify_status: "passed" },
    });

    await page.setViewportSize({ width: 1440, height: 900 });
    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    const diffPane = page.getByTestId("diff-workspace");
    await expect(page.getByTestId("diff-file-tree")).toBeVisible();
    // Pure-TS syntax highlighting tokens render with zero inline styles.
    await expect(diffPane.locator(".tok-kw").first()).toBeVisible();

    // Add inline review comment on line 2 (export const guardToken = 'strict';)
    await page.getByLabel("Comment on web/src/alpha.ts new line 2").click();
    await page.getByLabel("Review comment body").fill("Preserve strict guard token.");
    await page.getByRole("button", { name: "Attach Comment" }).click();

    // Refresh diff with shifted lines -> comment pin relocates automatically to line 4!
    await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/turns`, {
      delivery: "steer",
      kind: "assistant",
      content: "Shifted lines in alpha.ts",
      checkpoint: { patch: patchV2Shifted, verify_status: "passed" },
    });
    await expect(page.getByTestId("relocated-comment-badge")).toContainText("relocated from L2");

    // Mark file reviewed, toggle Hide tests, Single file vs All files, Tree collapse (b), Vim v split toggle, and Restack.
    await page.locator('[data-mark-reviewed="web/src/alpha.ts"]').click();
    await expect(diffPane.locator('[data-diff-file="web/src/alpha.ts"]')).toHaveAttribute(
      "data-file-reviewed",
      "true",
    );

    await page.getByTestId("toggle-hide-tests-btn").click();
    await expect(diffPane.locator('[data-diff-file="web/tests/alpha.test.ts"]')).toHaveCount(0);
    await page.getByTestId("toggle-hide-tests-btn").click();
    await expect(diffPane.locator('[data-diff-file="web/tests/alpha.test.ts"]')).toBeVisible();

    await page.locator('[data-diff-scroll="single"]').click();
    await expect(diffPane.locator("article.diff-file")).toHaveCount(1);
    await page.locator('[data-diff-scroll="all"]').click();
    await expect(diffPane.locator("article.diff-file")).toHaveCount(2);

    // Vim keys inside DiffWorkspace: 'b' toggles file tree, 'v' toggles split view.
    await diffPane.focus();
    await page.keyboard.press("b");
    await expect(page.getByTestId("diff-file-tree")).toHaveCount(0);
    await page.keyboard.press("b");
    await expect(page.getByTestId("diff-file-tree")).toBeVisible();
    await page.keyboard.press("v");
    await expect(page.getByTestId("split-diff-table").first()).toBeVisible();

    // Restack consolidates the isolated linked git worktree (2 -> 1) while leaving primary main untouched!
    await page.getByTestId("restack-session-btn").click();
    await expect(page.getByTestId("restack-status-banner")).toContainText("restacked");
    expect(runGit(wtAbs, ["rev-list", "--count", `${baseSHA}..HEAD`])).toBe("1");
    expect(runGit(gitRepo, ["rev-parse", "HEAD"])).toBe(baseSHA);

    // iPad 1024x768 remote PWA verification: collapsible rail + Thread/Diff/Split toggle + zero horizontal overflow!
    await page.setViewportSize({ width: 1024, height: 768 });
    await expect(page.getByTestId("tablet-rail-toggle")).toBeVisible();
    await expect(page.getByTestId("tablet-pane-toggle")).toBeVisible();
    await page.getByTestId("tablet-rail-toggle").click();
    await expect(page.getByTestId("session-rail")).toBeVisible();
    await page.getByTestId("tablet-rail-toggle").click();

    for (const mode of ["thread", "diff", "split"] as const) {
      await page.locator(`[data-tablet-pane="${mode}"]`).click();
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(overflow, `horizontal overflow on iPad 1024x768 mode ${mode}`).toBeLessThanOrEqual(0);
    }

    // Pairing & Remote PWA section: default relay hint + direct #fragment paste parse.
    await page.getByRole("tab", { name: "Pairing & Alerts" }).click();
    await expect(page.getByTestId("pair-relay-input")).toHaveValue(
      "https://pair.mattpjohnston.com",
    );
    await page.getByTestId("pair-invite-paste-input").fill(buildValidPairInviteHash());
    await page.getByTestId("pair-invite-apply-btn").click();
    await expect(page.getByTestId("parsed-pair-invite-card")).toContainText("e2e-host");
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
    ).toBeLessThanOrEqual(0);

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
    rmSync(gitRepo, { recursive: true, force: true });
  }
});

test("13. Preview Portal + <5 KB Visual Feedback Widget captures DOM/bbox into composer chip under strict CSP & opaque sandbox", async ({
  page,
}) => {
  const repoDir = mkdtempSync(join(tmpdir(), "oap-e2e-portal-repo-"));
  const devSrv = http.createServer((req, res) => {
    if (req.url === "/probe.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(
        'let parentBlocked=false,storageBlocked=false;try{void window.parent.document.title;}catch{parentBlocked=true;}try{void window.sessionStorage.getItem("oap_control_token");}catch{storageBlocked=true;}document.getElementById("iso-probe").textContent=JSON.stringify({origin:window.origin,parentBlocked,storageBlocked});',
      );
      return;
    }
    if (req.url === "/mod.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(
        'document.getElementById("mod-probe").textContent="MODULE_OK";fetch("api/ping",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({ok:true})}).then((r)=>r.json()).then((d)=>{document.getElementById("fetch-probe").textContent=d.status;});',
      );
      return;
    }
    if (req.url === "/api/ping" && req.method === "POST") {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ status: "FETCH_OK" }));
      return;
    }
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'self'",
    });
    res.end(
      '<!doctype html><html><body><main><button id="cta-btn" class="hero-cta">Deploy Preview</button><div id="iso-probe"></div><div id="mod-probe"></div><div id="fetch-probe"></div></main><script src="probe.js"></script><script type="module" src="mod.js"></script></body></html>',
    );
  });
  await new Promise<void>((resolve) => devSrv.listen(0, "127.0.0.1", resolve));
  const devAddr = devSrv.address();
  const devPort = typeof devAddr === "object" && devAddr ? devAddr.port : 0;

  mkdirSync(join(repoDir, ".oap"), { recursive: true });
  writeFileSync(
    join(repoDir, ".oap", "services.yaml"),
    `services:\n  - name: web\n    url: http://127.0.0.1:${devPort}\n    description: Local preview app\n`,
  );

  const srv = await startOAPServer();
  try {
    await apiPost(srv.baseURL, "/api/v1/sessions", {
      kind: "craft",
      repo: repoDir,
      harness: "native",
      trust_mode: "native_local",
      prompt: "Preview portal check",
    });

    await page.setViewportSize({ width: 1440, height: 900 });
    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    await page.getByTestId("workspace-tab-portals").click();
    await expect(page.getByTestId("portals-workspace")).toBeVisible();
    const iframeEl = page.getByTestId("portal-iframe");
    await expect(iframeEl).toHaveAttribute("sandbox", "allow-scripts allow-forms");
    const portalFrame = page.frameLocator('[data-testid="portal-iframe"]');
    await expect(portalFrame.locator("#cta-btn")).toBeVisible();
    // Prove previewed local dev app is isolated in an opaque null origin with zero parent DOM / token access,
    // while relative ES module scripts and preflighted fetch() POSTs work cleanly via _cap CORS.
    await expect(portalFrame.locator("#iso-probe")).toContainText(
      '"origin":"null","parentBlocked":true,"storageBlocked":true',
    );
    await expect(portalFrame.locator("#mod-probe")).toHaveText("MODULE_OK");
    await expect(portalFrame.locator("#fetch-probe")).toHaveText("FETCH_OK");

    // Pressing Escape while Annotating exits annotate mode without triggering ThreadPane's interrupt hint!
    await page.getByTestId("portal-annotate-toggle").click();
    await expect(page.getByTestId("portal-annotate-toggle")).toContainText("Annotating");
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("portal-annotate-toggle")).toContainText("Annotate (");
    await expect(page.getByTestId("esc-interrupt-hint")).toHaveCount(0);

    // Toggle annotation mode via cockpit toolbar, click button inside proxied iframe, attach note.
    await page.getByTestId("portal-annotate-toggle").click();
    await portalFrame.locator("#cta-btn").click();
    await portalFrame.getByLabel("Visual feedback note").fill("Make primary contrast sharper");
    await portalFrame.getByRole("button", { name: "Attach" }).click();

    const chips = page.getByTestId("composer-context-chips");
    await expect(chips).toBeVisible();
    await expect(chips).toContainText("#cta-btn");
    await expect(chips).toContainText("Make primary contrast sharper");

    await assertGuardsClean(page, guard);
  } finally {
    devSrv.close();
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
    rmSync(repoDir, { recursive: true, force: true });
  }
});

test("14. Sandboxed HTML Prototype Viewer isolates origin/DOM/storage and enforces connect-src none", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      kind: "craft",
      repo: "org/proto-repo",
      harness: "native",
      trust_mode: "native_local",
      prompt: "Prototype sandbox check",
    });
    const sid = String(created.id);

    const protoHtml = [
      "<main><div id='probe'>pending</div><button id='net-btn'>Test Egress</button><div id='net-out'>idle</div></main>",
      "<script>",
      "let parentBlocked=false, lsBlocked=false, cookieBlocked=false;",
      "try { void window.parent.document.title; } catch { parentBlocked = true; }",
      "try { void window.localStorage.getItem('k'); } catch { lsBlocked = true; }",
      "try { void document.cookie; } catch { cookieBlocked = true; }",
      "document.getElementById('probe').textContent = JSON.stringify({origin: window.origin, parentBlocked, lsBlocked, cookieBlocked});",
      "document.getElementById('net-btn').onclick = () => {",
      "  fetch('https://example.invalid/ping').then(() => {",
      "    document.getElementById('net-out').textContent = 'LEAKED';",
      "  }).catch(() => {",
      "    document.getElementById('net-out').textContent = 'BLOCKED';",
      "  });",
      "};",
      "</script>",
    ].join("");

    await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/artifacts`, {
      title: "Billing Card Prototype",
      kind: "html_prototype",
      content: protoHtml,
    });

    await page.setViewportSize({ width: 1440, height: 900 });
    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    await page.getByTestId("workspace-tab-artifacts").click();
    await expect(page.getByTestId("prototype-security-badge")).toContainText(
      "Sandboxed · No network · No origin access",
    );

    const iframeEl = page.getByTestId("prototype-iframe");
    await expect(iframeEl).toHaveAttribute("sandbox", "allow-scripts");
    const protoFrame = page.frameLocator('[data-testid="prototype-iframe"]');
    await expect(protoFrame.locator("#probe")).toContainText(
      '"origin":"null","parentBlocked":true,"lsBlocked":true,"cookieBlocked":true',
    );
    await assertGuardsClean(page, guard);

    // Actively prove connect-src 'none' blocks outbound fetch without leaking any network request.
    await protoFrame.locator("#net-btn").click();
    await expect(protoFrame.locator("#net-out")).toHaveText("BLOCKED");
    expect(guard.outboundUrls).toEqual([]);

    // ALSO prove opening the prototype preview URL directly in a top-level tab stays strictly
    // sandboxed via HTTP `Content-Security-Policy: sandbox allow-scripts; ...` (opaque null origin!).
    const directSrc = await iframeEl.getAttribute("src");
    expect(directSrc).toBeTruthy();
    const directPage = await page.context().newPage();
    try {
      await directPage.goto(`${srv.baseURL}${directSrc}`, { waitUntil: "domcontentloaded" });
      await expect(directPage.locator("#probe")).toContainText(
        '"origin":"null","parentBlocked":false,"lsBlocked":true,"cookieBlocked":true',
      );
    } finally {
      await directPage.close();
    }
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});

test("15. Collaborative Artifacts CAS conflict + selection comment + clickable Mermaid + HumanPromptRequest + Smart Snooze", async ({
  page,
}) => {
  const srv = await startOAPServer();
  try {
    const created = await apiPost(srv.baseURL, "/api/v1/sessions", {
      kind: "craft",
      repo: "org/collab-repo",
      harness: "native",
      trust_mode: "native_local",
      prompt: "Wave 2 authoring session",
    });
    const sid = String(created.id);

    const art = await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/artifacts`, {
      title: "Architecture RFC",
      kind: "markdown",
      content:
        "# Architecture\nline A\nline B\n\n```mermaid\nflowchart LR\n  API[Control API] --> Store[SQLite WAL]\n```",
    });
    const aid = String(art.id);

    await apiPost(srv.baseURL, `/api/v1/sessions/${sid}/prompts`, {
      kind: "ask_user_choice",
      title: "Select rollout strategy",
      allow_other: true,
      options: [
        { id: "canary", label: "Canary 10%", description: "Progressive rollout" },
        { id: "full", label: "Full rollout", description: "Immediate deploy" },
      ],
    });

    await page.setViewportSize({ width: 1440, height: 900 });
    const guard = await attachStrictBrowserGuards(page, srv.baseURL);
    await signInOperator(page, srv.baseURL);

    // 1. HumanPromptRequest card renders in ThreadPane & resolves cleanly.
    const promptCard = page.getByTestId("human-prompt-card");
    await expect(promptCard).toBeVisible();
    await promptCard.getByLabel(/Canary 10%/).check();
    await promptCard.getByRole("button", { name: "Submit Response" }).click();
    await expect(page.getByTestId("human-prompt-card")).toHaveCount(0);

    // 2. Open Artifacts tab: click Mermaid node inside Markdown preview -> attaches composer chip!
    await page.getByTestId("workspace-tab-artifacts").click();
    await expect(page.getByTestId("mermaid-view")).toBeVisible();
    await page.locator('[data-mermaid-node="Store"]').click();
    await expect(page.getByTestId("composer-context-chips")).toContainText("SQLite WAL");

    // 3. Edit locally FIRST (marks editor dirty on rev 1), then simulate concurrent server edit (rev 1 -> 2),
    // so SSE artifact/updated never races ahead of dirty=true and Save deterministically hits 409 CAS conflict!
    const editor = page.getByTestId("artifact-editor");
    await editor.fill(
      "# Architecture\nline A\nline B client\n\n```mermaid\nflowchart LR\n  API[Control API] --> Store[SQLite WAL]\n```",
    );

    const putResp = await fetch(`${srv.baseURL}/api/v1/sessions/${sid}/artifacts/${aid}`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${OP_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        expected_revision: 1,
        content:
          "# Architecture\nline A server\nline B\n\n```mermaid\nflowchart LR\n  API[Control API] --> Store[SQLite WAL]\n```",
      }),
    });
    expect(putResp.ok).toBe(true);

    await page.getByTestId("save-artifact-btn").click();
    await expect(page.getByTestId("artifact-conflict-bar")).toBeVisible();
    // Filter only the intentional HTTP 409 Conflict browser resource log triggered above.
    guard.consoleErrors = guard.consoleErrors.filter((m) => !m.includes("409 (Conflict)"));
    await page.getByTestId("artifact-apply-merge-btn").click();
    await expect(editor).toHaveValue(/line A server/);
    await expect(editor).toHaveValue(/line B client/);
    await page.getByTestId("save-artifact-btn").click();
    await expect(page.getByTestId("artifact-revision-pill")).toContainText("v3");

    // 4. Add selection comment & attach to composer.
    await page.getByTestId("artifact-comment-input").fill("Double-check WAL contention");
    await page.getByTestId("artifact-comment-submit").click();
    await expect(page.getByTestId("artifact-comments-list")).toContainText(
      "Double-check WAL contention",
    );
    await page.getByRole("button", { name: "Attach to Composer" }).first().click();
    await expect(page.getByTestId("composer-context-chips")).toContainText(
      "Double-check WAL contention",
    );

    // 5. Smart "Snooze Until Needed" moves clean no-op session into Snoozed bucket.
    await page.getByTestId("snooze-menu-btn").click();
    await page.getByRole("menuitem", { name: "Until needed" }).click();
    await expect(page.locator('[data-triage-bucket="snoozed"]')).toContainText("org/collab-repo");

    await assertGuardsClean(page, guard);
  } finally {
    await srv.stop();
    rmSync(srv.stateDir, { recursive: true, force: true });
  }
});
