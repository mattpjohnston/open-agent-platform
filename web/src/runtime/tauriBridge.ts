/**
 * Zero-dependency typed bridge to Tauri 2 global IPC (`window.__TAURI__`).
 * 100% no-op in plain browsers and Vitest unless a mock `__TAURI__` host is attached.
 * Shapes match `apps/desktop/src-tauri` verbatim.
 */

export type TauriRuntimeMode = "desktop_local" | "desktop_remote" | "mobile_remote";

export interface TauriRuntimeInfo {
  readonly mode: TauriRuntimeMode;
  readonly platform: string;
  readonly server_url: string | null;
  readonly server_owned: boolean;
  readonly has_auth_token: boolean;
  readonly remote_host: string | null;
  readonly attention_count: number;
  readonly active_runs: number;
  readonly quit_guard_pending: boolean;
  readonly connectivity_stage: string;
  readonly startup_note: string | null;
  readonly app_version: string;
}

export interface TauriQuitDecision {
  readonly decision: "allow_close" | "prompt_user" | "stay_open";
  readonly active_runs?: number;
}

export interface TauriQuitGuardEvent {
  readonly active_runs: number;
}

export type TauriDeepLinkEvent =
  | { readonly kind: "open_thread"; readonly thread_id: string }
  | { readonly kind: "prefill_compose"; readonly text: string };

export interface TauriLifecycleEvent {
  readonly state: "foreground" | "background";
}

interface TauriEventEnvelope<T> {
  readonly event: string;
  readonly payload: T;
}

type TauriUnlistenFn = () => void;

interface TauriGlobal {
  readonly core?: {
    invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
  readonly event?: {
    listen?: <T>(
      event: string,
      handler: (event: TauriEventEnvelope<T>) => void,
    ) => Promise<TauriUnlistenFn>;
  };
}

function getTauriGlobal(): TauriGlobal | null {
  if (typeof window === "undefined") {
    return null;
  }
  const candidate = (window as unknown as { __TAURI__?: unknown }).__TAURI__;
  if (!candidate || typeof candidate !== "object") {
    return null;
  }
  return candidate as TauriGlobal;
}

export function isTauriRuntime(): boolean {
  return typeof getTauriGlobal()?.core?.invoke === "function";
}

export function isBundledAssetOrigin(
  loc: Location | undefined = typeof window !== "undefined" ? window.location : undefined,
): boolean {
  if (!loc) {
    return false;
  }
  const protocol = loc.protocol.toLowerCase();
  const host = loc.hostname.toLowerCase();
  return protocol === "tauri:" || host === "tauri.localhost" || host === "asset.localhost";
}

async function invokeTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T | null> {
  const invoke = getTauriGlobal()?.core?.invoke;
  if (typeof invoke !== "function") {
    return null;
  }
  try {
    return await invoke<T>(cmd, args);
  } catch {
    return null;
  }
}

export function getTauriRuntimeInfo(): Promise<TauriRuntimeInfo | null> {
  return invokeTauri<TauriRuntimeInfo>("oap_runtime_info");
}

export async function setTauriRemoteHost(
  url: string,
  navigate = true,
): Promise<{ readonly ok: boolean; readonly url?: string | null; readonly error?: string }> {
  const invoke = getTauriGlobal()?.core?.invoke;
  if (typeof invoke !== "function") {
    return { ok: false, error: "Native host bridge is unavailable." };
  }
  try {
    const normalized = await invoke<string | null>("oap_set_remote_host", { url, navigate });
    return { ok: true, url: normalized };
  } catch (err: unknown) {
    return {
      ok: false,
      error: err instanceof Error && err.message ? err.message : String(err || "Invalid host URL."),
    };
  }
}

export async function setTauriActiveRuns(count: number): Promise<void> {
  await invokeTauri<number>("oap_set_active_runs", { count: Math.max(0, Math.floor(count)) });
}

export async function setTauriAttentionCount(count: number): Promise<void> {
  await invokeTauri<number>("oap_set_attention_count", { count: Math.max(0, Math.floor(count)) });
}

export function confirmTauriQuit(allow: boolean): Promise<TauriQuitDecision | null> {
  return invokeTauri<TauriQuitDecision>("oap_confirm_quit", { allow });
}

export async function listenTauriEvent<T>(
  eventName: string,
  handler: (payload: T) => void,
): Promise<TauriUnlistenFn | null> {
  const listen = getTauriGlobal()?.event?.listen;
  if (typeof listen !== "function") {
    return null;
  }
  try {
    return await listen<T>(eventName, (ev) => {
      handler(ev.payload);
    });
  } catch {
    return null;
  }
}
