import { For, Show, createSignal } from "solid-js";
import type {
  AuthMeRecord,
  BenchReportRecord,
  PushSubscriptionsResponse,
  RunRecord,
  ScheduleRecord,
  UpsertScheduleRequest,
  WorkerRecord,
} from "../api";
import {
  DEFAULT_PAIR_RELAY_URL,
  formatSafeShellRelayArg,
  parsePairInviteFragment,
  type FragmentExtractResult,
  type PairWasmLoadResult,
  type ParsedPairInvite,
} from "../pair";
import { parseShellCommandArgs } from "../text";

export interface FleetSectionProps {
  workers: WorkerRecord[];
  schedules: ScheduleRecord[];
  runs: RunRecord[];
  runsHasMore: boolean;
  runsHasPrev: boolean;
  canMutate: boolean;
  onDrainWorker: (workerId: string, draining: boolean) => Promise<boolean>;
  onUpsertSchedule: (req: UpsertScheduleRequest) => Promise<boolean>;
  onToggleSchedule: (id: string, enabled: boolean) => Promise<boolean>;
  onDeleteSchedule: (id: string) => Promise<boolean>;
  onRunsNext: () => void;
  onRunsPrev: () => void;
  onOpenSession: (id: string) => void;
}

export function FleetSection(props: FleetSectionProps) {
  const [schedId, setSchedId] = createSignal("");
  const [cron, setCron] = createSignal("0 3 * * *");
  const [repos, setRepos] = createSignal("");
  const [command, setCommand] = createSignal('sh -c "go test ./..."');
  const [cmdError, setCmdError] = createSignal("");

  const handleSaveSchedule = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    setCmdError("");
    const id = schedId().trim();
    const repoList = repos()
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const parsedCmd = parseShellCommandArgs(command());
    if (parsedCmd.error) {
      setCmdError(parsedCmd.error);
      return;
    }
    const cmdParts = parsedCmd.args;
    if (!id || repoList.length === 0 || cmdParts.length === 0) {
      return;
    }
    const ok = await props.onUpsertSchedule({
      id,
      cron: cron().trim(),
      repos: repoList,
      mode: "chore",
      harness: "exec",
      command: cmdParts,
      enabled: true,
    });
    if (ok) {
      setSchedId("");
      setRepos("");
      setCmdError("");
    }
  };

  return (
    <div class="secondary-shell" data-testid="fleet-section">
      <section class="section-box">
        <h2 class="session-heading">Fleet Workers</h2>
        <Show
          when={props.workers.length > 0}
          fallback={<p class="empty-note">No outbound workers connected.</p>}
        >
          <div class="row-list">
            <For each={props.workers}>
              {(w) => (
                <div class="row-item">
                  <div>
                    <strong class="mono">{w.id}</strong>{" "}
                    <span class={`pill pill-mono ${w.draining ? "pill-warn" : "pill-ok"}`}>
                      {w.draining ? "draining" : w.status}
                    </span>
                    <div class="muted mono">
                      Active {w.active_runs}/{w.max_concurrent}
                    </div>
                  </div>
                  <Show when={props.canMutate}>
                    <button
                      type="button"
                      class="btn btn-compact"
                      onClick={() => void props.onDrainWorker(w.id, !w.draining)}
                    >
                      {w.draining ? "Undrain" : "Drain"}
                    </button>
                  </Show>
                </div>
              )}
            </For>
          </div>
        </Show>
      </section>

      <section class="section-box">
        <h2 class="session-heading">Recurring Schedules</h2>
        <Show when={props.canMutate}>
          <form class="form-grid" onSubmit={(ev) => void handleSaveSchedule(ev)}>
            <div class="field-group">
              <label class="field-label" for="sched-id">
                Schedule ID
              </label>
              <input
                id="sched-id"
                class="field-input"
                type="text"
                required
                value={schedId()}
                onInput={(ev) => setSchedId(ev.currentTarget.value)}
                placeholder="nightly-verify"
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="sched-cron">
                UTC Cron
              </label>
              <input
                id="sched-cron"
                class="field-input mono"
                type="text"
                required
                value={cron()}
                onInput={(ev) => setCron(ev.currentTarget.value)}
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="sched-repos">
                Repositories
              </label>
              <input
                id="sched-repos"
                class="field-input"
                type="text"
                required
                value={repos()}
                onInput={(ev) => setRepos(ev.currentTarget.value)}
                placeholder="org/repo-a"
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="sched-cmd">
                Command
              </label>
              <input
                id="sched-cmd"
                class="field-input mono"
                type="text"
                required
                value={command()}
                onInput={(ev) => {
                  setCommand(ev.currentTarget.value);
                  if (cmdError()) {
                    setCmdError("");
                  }
                }}
              />
            </div>
            <Show when={cmdError()}>
              <p class="banner banner-error" role="alert">
                {cmdError()}
              </p>
            </Show>
            <div class="topbar-group">
              <button type="submit" class="btn btn-primary btn-compact">
                Save Schedule
              </button>
            </div>
          </form>
        </Show>

        <Show
          when={props.schedules.length > 0}
          fallback={<p class="empty-note">No recurring schedules configured.</p>}
        >
          <div class="row-list">
            <For each={props.schedules}>
              {(sc) => (
                <div class="row-item">
                  <div>
                    <strong class="mono">{sc.id}</strong>{" "}
                    <span class="pill pill-mono">{sc.cron}</span>{" "}
                    <span class={`pill ${sc.enabled ? "pill-ok" : ""}`}>
                      {sc.enabled ? "enabled" : "paused"}
                    </span>
                    <div class="muted mono">{sc.repos.join(", ")}</div>
                  </div>
                  <Show when={props.canMutate}>
                    <div class="topbar-group">
                      <button
                        type="button"
                        class="btn btn-compact"
                        onClick={() => void props.onToggleSchedule(sc.id, !sc.enabled)}
                      >
                        {sc.enabled ? "Pause" : "Enable"}
                      </button>
                      <button
                        type="button"
                        class="btn btn-danger btn-compact"
                        onClick={() => void props.onDeleteSchedule(sc.id)}
                      >
                        Delete
                      </button>
                    </div>
                  </Show>
                </div>
              )}
            </For>
          </div>
        </Show>
      </section>

      <section class="section-box">
        <div class="rail-header-row">
          <h2 class="session-heading">Legacy Runs History</h2>
          <div class="topbar-group">
            <button
              type="button"
              class="btn btn-compact"
              disabled={!props.runsHasPrev}
              onClick={() => props.onRunsPrev()}
            >
              Previous
            </button>
            <button
              type="button"
              class="btn btn-compact"
              disabled={!props.runsHasMore}
              onClick={() => props.onRunsNext()}
            >
              Next
            </button>
          </div>
        </div>
        <Show
          when={props.runs.length > 0}
          fallback={<p class="empty-note">No legacy runs recorded.</p>}
        >
          <div class="row-list">
            <For each={props.runs}>
              {(run) => (
                <div class="row-item">
                  <div>
                    <strong class="mono">{run.id}</strong> · {run.repo}{" "}
                    <span class="pill pill-mono">{run.mode}</span>{" "}
                    <span class="pill pill-mono">{run.status}</span>
                  </div>
                  <button
                    type="button"
                    class="btn btn-compact"
                    onClick={() => props.onOpenSession(run.id)}
                  >
                    Inspect
                  </button>
                </div>
              )}
            </For>
          </div>
        </Show>
      </section>
    </div>
  );
}

export interface BenchmarksSectionProps {
  benchmarks: BenchReportRecord[];
  selectedVariantDiff: string;
  selectedVariantLabel: string;
  onInspectVariantDiff: (benchId: string, variant: string) => Promise<void>;
}

export function BenchmarksSection(props: BenchmarksSectionProps) {
  return (
    <div class="secondary-shell" data-testid="benchmarks-section">
      <section class="section-box">
        <h2 class="session-heading">A/B Benchmarks</h2>
        <Show
          when={props.benchmarks.length > 0}
          fallback={<p class="empty-note">No clean-room benchmark reports recorded.</p>}
        >
          <div class="row-list">
            <For each={props.benchmarks}>
              {(report) => (
                <div class="section-box">
                  <div class="rail-header-row">
                    <div>
                      <strong class="mono">{report.id}</strong> · {report.repo}
                    </div>
                    <span
                      class={`pill pill-mono ${
                        report.overall_verdict === "PASS"
                          ? "pill-ok"
                          : report.overall_verdict === "FAIL"
                            ? "pill-danger"
                            : "pill-warn"
                      }`}
                    >
                      {report.overall_verdict}
                    </span>
                  </div>
                  <div class="form-grid">
                    <For each={report.variants}>
                      {(v) => (
                        <div class="review-guide">
                          <div class="rail-header-row">
                            <strong class="mono">{v.variant}</strong>
                            <span class="pill pill-mono">{v.verdict}</span>
                          </div>
                          <span class="mono muted">
                            {v.harness} {v.model ?? ""} · {v.duration_ms}ms · {v.diff_bytes} B
                          </span>
                          <button
                            type="button"
                            class="btn btn-compact"
                            onClick={() => void props.onInspectVariantDiff(report.id, v.variant)}
                          >
                            View Diff
                          </button>
                        </div>
                      )}
                    </For>
                  </div>
                </div>
              )}
            </For>
          </div>
        </Show>
        <Show when={props.selectedVariantLabel}>
          <div class="section-box">
            <strong class="mono">Variant Diff: {props.selectedVariantLabel}</strong>
            <pre class="mono-pre">{props.selectedVariantDiff || "(empty diff)"}</pre>
          </div>
        </Show>
      </section>
    </div>
  );
}

export interface PairingSectionProps {
  fragmentResult: FragmentExtractResult;
  pairWasmState: PairWasmLoadResult | null;
  onLoadPairWasm: () => Promise<void>;
  pushSubscriptions: PushSubscriptionsResponse | null;
  canMutate: boolean;
  onRegisterPush: (payload: {
    endpoint: string;
    keys: { p256dh: string; auth: string };
  }) => Promise<boolean>;
  onDeletePush: (endpointHash: string) => Promise<boolean>;
}

export function PairingSection(props: PairingSectionProps) {
  const [subJSON, setSubJSON] = createSignal("");
  const [pushErr, setPushErr] = createSignal("");
  const [relayOverride, setRelayOverride] = createSignal(DEFAULT_PAIR_RELAY_URL);
  const [pastedInviteRaw, setPastedInviteRaw] = createSignal("");
  const [pastedInvite, setPastedInvite] = createSignal<ParsedPairInvite | null>(null);
  const [inviteErr, setInviteErr] = createSignal("");
  const [copyNotice, setCopyNotice] = createSignal("");
  const browserPushSupported =
    typeof window !== "undefined" && "serviceWorker" in navigator && "PushManager" in window;

  const activeInvite = () => pastedInvite() ?? props.fragmentResult.invite ?? null;

  const parsePastedInvite = (ev: SubmitEvent): void => {
    ev.preventDefault();
    setInviteErr("");
    const raw = pastedInviteRaw().trim();
    if (!raw) {
      setInviteErr("Paste a #pair-invite/1:... fragment or full invite URL.");
      return;
    }
    const hashPart = raw.includes("#") ? raw.slice(raw.indexOf("#")) : raw;
    const parsed = parsePairInviteFragment(hashPart);
    if (!parsed) {
      setInviteErr("Invalid pairing invite format. Expected pair-invite/1:<base64url>.");
      return;
    }
    setPastedInvite(parsed);
    setRelayOverride(parsed.relayUrl || DEFAULT_PAIR_RELAY_URL);
    setPastedInviteRaw("");
  };

  const pairingCommand = (): string | null => {
    const raw = relayOverride().trim() || DEFAULT_PAIR_RELAY_URL;
    const quoted = formatSafeShellRelayArg(raw);
    if (!quoted) {
      return null;
    }
    return `oap pair --scope oap_operator --relay ${quoted}`;
  };

  const copyPairingCommand = (): void => {
    const cmd = pairingCommand();
    if (!cmd) {
      setCopyNotice(
        "Invalid relay URL — must be https:// (or http:// on localhost) without credentials or shell characters.",
      );
      return;
    }
    void navigator.clipboard
      ?.writeText(cmd)
      .then(() => setCopyNotice("Copied host pairing command"))
      .catch(() => setCopyNotice(cmd));
  };

  const enableOneTapPush = async (): Promise<void> => {
    setPushErr("");
    if (typeof window !== "undefined" && "Notification" in window) {
      try {
        const perm = await Notification.requestPermission();
        if (perm === "denied") {
          setPushErr("Browser notification permission was denied.");
          return;
        }
      } catch {
        // Proceed to PushManager check.
      }
    }
    await registerFromBrowser();
  };

  const registerFromBrowser = async (): Promise<void> => {
    setPushErr("");
    if (!browserPushSupported) {
      setPushErr("Browser PushManager API is unavailable in this environment.");
      return;
    }
    try {
      const existingReg = await navigator.serviceWorker.getRegistration();
      if (!existingReg) {
        setPushErr(
          "No Service Worker is registered on this origin (requires HTTPS or localhost). Paste a PushSubscription JSON below instead.",
        );
        return;
      }
      const reg = await Promise.race([
        navigator.serviceWorker.ready,
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 3000)),
      ]);
      if (!reg) {
        setPushErr("Timed out waiting for Service Worker activation.");
        return;
      }
      const existing = await reg.pushManager.getSubscription();
      if (!existing) {
        setPushErr(
          "No active browser PushSubscription found. Configure a host VAPID public key or paste a PushSubscription JSON below.",
        );
        return;
      }
      const json = existing.toJSON();
      if (!json.endpoint || !json.keys?.p256dh || !json.keys?.auth) {
        setPushErr("Browser PushSubscription is missing required endpoint or encryption keys.");
        return;
      }
      await props.onRegisterPush({
        endpoint: json.endpoint,
        keys: { p256dh: json.keys.p256dh, auth: json.keys.auth },
      });
    } catch (err) {
      setPushErr(
        err instanceof Error ? err.message : "Failed to inspect browser push subscription",
      );
    }
  };

  const submitPushJSON = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    setPushErr("");
    try {
      const parsed = JSON.parse(subJSON()) as {
        endpoint?: string;
        keys?: { p256dh?: string; auth?: string };
      };
      if (!parsed.endpoint || !parsed.keys?.p256dh || !parsed.keys?.auth) {
        setPushErr("Subscription JSON must include endpoint, keys.p256dh, and keys.auth.");
        return;
      }
      const ok = await props.onRegisterPush({
        endpoint: parsed.endpoint,
        keys: { p256dh: parsed.keys.p256dh, auth: parsed.keys.auth },
      });
      if (ok) {
        setSubJSON("");
      }
    } catch (err) {
      setPushErr(err instanceof Error ? err.message : "Invalid PushSubscription JSON");
    }
  };

  return (
    <div class="secondary-shell" data-testid="pairing-section">
      <section class="section-box">
        <div class="rail-header-row">
          <h2 class="session-heading">
            Remote Server &amp; Post-Quantum Pairing (iPad / Phone PWA)
          </h2>
          <span class={`pill pill-mono ${activeInvite() ? "pill-ok" : ""}`}>
            {activeInvite() ? "Invite loaded" : "Local loopback"}
          </span>
        </div>
        <p class="empty-note">
          Pair your iPad or phone directly to a home server running{" "}
          <span class="mono">oap server</span>. Invite <span class="mono">#fragment</span> tokens
          are stripped synchronously via <span class="mono">history.replaceState</span> before any
          network request occurs.
        </p>

        <div class="form-grid">
          <div class="field-group">
            <label class="field-label" for="pair-relay-url-input">
              Relay URL (default or self-hosted)
            </label>
            <input
              id="pair-relay-url-input"
              class="field-input mono"
              type="url"
              value={relayOverride()}
              onInput={(ev) => setRelayOverride(ev.currentTarget.value)}
              placeholder={DEFAULT_PAIR_RELAY_URL}
              data-testid="pair-relay-input"
            />
          </div>
          <div class="field-group">
            <span class="field-label">Host Onboarding Command</span>
            <div class="topbar-group">
              <code class="pill pill-mono" data-testid="pair-cli-preview">
                {pairingCommand() ?? "Invalid relay URL"}
              </code>
              <button
                type="button"
                class="btn btn-compact"
                disabled={!pairingCommand()}
                onClick={copyPairingCommand}
                data-testid="copy-pair-cmd-btn"
              >
                Copy CLI
              </button>
            </div>
          </div>
        </div>
        <Show when={copyNotice()}>
          <span class="pill pill-ok">{copyNotice()}</span>
        </Show>

        <Show
          when={activeInvite()}
          fallback={
            <Show
              when={props.fragmentResult.error}
              fallback={<span class="pill">No invite fragment detected on load</span>}
            >
              <span class="pill pill-danger">{props.fragmentResult.error}</span>
            </Show>
          }
        >
          {(inv) => (
            <div class="meta-strip" data-testid="parsed-pair-invite-card">
              <span class="pill pill-ok">Invite extracted &amp; stripped</span>
              <span class="pill pill-mono">Scope: {inv().scope}</span>
              <span class="pill pill-mono">
                Host: {inv().hostLabel || inv().hostEid.slice(0, 12)}
              </span>
              <span class="pill pill-mono">Relay: {inv().relayUrl}</span>
              <Show when={inv().tailscaleUrl}>
                <span class="pill pill-mono">Tailscale: {inv().tailscaleUrl}</span>
              </Show>
            </div>
          )}
        </Show>

        <form class="field-group" onSubmit={parsePastedInvite}>
          <label class="field-label" for="pair-invite-paste-input">
            Paste QR Invite / #fragment Directly
          </label>
          <div class="topbar-group">
            <input
              id="pair-invite-paste-input"
              class="field-input mono"
              type="password"
              autocomplete="off"
              placeholder="#pair-invite/1:… or https://…/#pair-invite/1:…"
              value={pastedInviteRaw()}
              onInput={(ev) => setPastedInviteRaw(ev.currentTarget.value)}
              data-testid="pair-invite-paste-input"
            />
            <button
              type="submit"
              class="btn btn-primary btn-compact"
              disabled={!pastedInviteRaw().trim()}
              data-testid="pair-invite-apply-btn"
            >
              Parse Invite
            </button>
          </div>
          <Show when={inviteErr()}>
            <span class="pill pill-danger">{inviteErr()}</span>
          </Show>
        </form>

        <div class="topbar-group">
          <button
            type="button"
            class="btn btn-compact"
            onClick={() => void props.onLoadPairWasm()}
            data-testid="load-pair-wasm-btn"
          >
            Check / Load pair-wasm Hook
          </button>
          <Show when={props.pairWasmState}>
            {(st) => {
              const info = () => {
                const cur = st();
                return cur.status === "not_supported"
                  ? `${cur.status} (${cur.reason})`
                  : cur.status;
              };
              return (
                <span
                  class={`pill pill-mono ${st().status === "ready" ? "pill-ok" : ""}`}
                  data-testid="pair-wasm-status"
                >
                  pair-wasm: {info()}
                </span>
              );
            }}
          </Show>
        </div>
      </section>

      <section class="section-box">
        <h2 class="session-heading">Zero-Knowledge Web Push Subscriptions</h2>
        <p class="empty-note">
          Stores validated HTTPS PushSubscription endpoints (SHA-256 hashed in list responses; zero
          transcripts or secrets). Outbound push dispatch requires a host VAPID sender
          configuration.
        </p>
        <div class="meta-strip">
          <span class="pill pill-mono">
            PushManager: {browserPushSupported ? "supported" : "unavailable"}
          </span>
          <span class="pill pill-mono" data-testid="push-sub-count">
            Registered endpoints: {props.pushSubscriptions?.count ?? 0}
          </span>
        </div>

        <Show when={props.canMutate}>
          <div class="topbar-group">
            <button
              type="button"
              class="btn btn-primary btn-compact"
              onClick={() => void enableOneTapPush()}
              data-testid="enable-push-btn"
            >
              Enable Push Notifications
            </button>
            <button
              type="button"
              class="btn btn-compact"
              disabled={!browserPushSupported}
              onClick={() => void registerFromBrowser()}
            >
              Sync Browser PushSubscription
            </button>
          </div>
          <form class="field-group" onSubmit={(ev) => void submitPushJSON(ev)}>
            <label class="field-label" for="push-sub-json-input">
              Or register PushSubscription JSON (endpoint, keys.p256dh, keys.auth)
            </label>
            <textarea
              id="push-sub-json-input"
              class="field-textarea mono"
              rows={3}
              placeholder='{"endpoint":"https://...","keys":{"p256dh":"...","auth":"..."}}'
              value={subJSON()}
              onInput={(ev) => setSubJSON(ev.currentTarget.value)}
            />
            <Show when={pushErr()}>
              <span class="pill pill-danger">{pushErr()}</span>
            </Show>
            <div class="topbar-group">
              <button
                type="submit"
                class="btn btn-primary btn-compact"
                disabled={!subJSON().trim()}
              >
                Register Push Subscription
              </button>
            </div>
          </form>
        </Show>

        <Show when={(props.pushSubscriptions?.subscriptions?.length ?? 0) > 0}>
          <div class="row-list">
            <For each={props.pushSubscriptions?.subscriptions ?? []}>
              {(sub) => (
                <div class="row-item">
                  <span class="mono">{sub.endpoint_hash.slice(0, 16)}…</span>
                  <Show when={props.canMutate}>
                    <button
                      type="button"
                      class="btn btn-danger btn-compact"
                      onClick={() => void props.onDeletePush(sub.endpoint_hash)}
                    >
                      Remove
                    </button>
                  </Show>
                </div>
              )}
            </For>
          </div>
        </Show>
      </section>
    </div>
  );
}

export interface AuthSectionProps {
  auth: AuthMeRecord | null;
  tokenValue: string;
  onSaveToken: (token: string) => void;
  onClearToken: () => void;
  onLogout: () => void;
}

export function AuthSection(props: AuthSectionProps) {
  const [draftToken, setDraftToken] = createSignal(() => props.tokenValue);

  const submit = (ev: SubmitEvent): void => {
    ev.preventDefault();
    props.onSaveToken(draftToken().trim());
  };

  return (
    <div class="secondary-shell" data-testid="auth-section">
      <section class="section-box">
        <h2 class="session-heading">Control Server Authentication</h2>
        <p class="empty-note">
          Bearer tokens are stored strictly in <span class="mono">sessionStorage</span> (never
          localStorage). Browser OIDC sessions use HttpOnly cookies with CSRF protection.
        </p>
        <div class="meta-strip">
          <span class="pill pill-mono">
            Status: {props.auth?.authenticated ? "authenticated" : "signed out"}
          </span>
          <span class="pill pill-mono">Method: {props.auth?.auth_method ?? "none"}</span>
          <Show when={props.auth?.role}>
            <span class="pill pill-mono">Role: {props.auth?.role}</span>
          </Show>
        </div>

        <form class="topbar-group" autocomplete="off" onSubmit={submit}>
          <label class="sr-only" for="bearer-token-input">
            Control API bearer token
          </label>
          <input
            id="bearer-token-input"
            class="field-input"
            type="password"
            autocomplete="off"
            placeholder="Control API bearer token…"
            value={draftToken()}
            onInput={(ev) => setDraftToken(ev.currentTarget.value)}
          />
          <button type="submit" class="btn btn-primary btn-compact" data-testid="connect-token-btn">
            Connect
          </button>
          <button
            type="button"
            class="btn btn-compact"
            onClick={() => {
              setDraftToken("");
              props.onClearToken();
            }}
          >
            Clear
          </button>
        </form>

        <Show when={props.auth?.oidc_login_enabled}>
          <div class="topbar-group">
            <a class="btn btn-primary btn-compact" href="/auth/login">
              Sign in with OIDC
            </a>
            <Show when={props.auth?.auth_method === "session"}>
              <button type="button" class="btn btn-compact" onClick={() => props.onLogout()}>
                Sign out OIDC Session
              </button>
            </Show>
          </div>
        </Show>
      </section>
    </div>
  );
}
