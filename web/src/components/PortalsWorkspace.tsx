import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import {
  initPortalSessionCookie,
  type ComposerContextChip,
  type PortalServiceViewRecord,
} from "../api";

export interface VisualFeedbackCapture {
  type: "oap.visual_feedback.v1";
  service: string;
  selector: string;
  tag: string;
  text: string;
  bbox: { x: number; y: number; w: number; h: number };
  note: string;
  path: string;
}

export interface PortalsWorkspaceProps {
  sessionId: string;
  active?: boolean;
  services: PortalServiceViewRecord[];
  configPresent: boolean;
  error?: string;
  bearerToken?: string;
  onRefreshPortals: () => Promise<void>;
  onAttachComposerChip: (chip: ComposerContextChip) => void;
}

function scrubPortalCap(raw: string, maxLen: number): string {
  return raw
    .replace(/\/_cap\/[^\s/?#"'<>]+/gi, "/_cap/[redacted]")
    .replace(/[\r\n\t]+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function sanitizePortalPath(raw: unknown): string {
  if (typeof raw !== "string" || !raw.trim()) {
    return "/";
  }
  const stripped = raw
    .replace(/^\/api\/v1\/sessions\/[^/]+\/portals\/[^/]+(?:\/_cap\/[^/]+)?/i, "")
    .replace(/\/_cap\/[^\s/?#"'<>]+/gi, "/_cap/[redacted]")
    .replace(/[\r\n\t]+/g, "")
    .trim();
  return (stripped || "/").slice(0, 200);
}

export function PortalsWorkspace(props: PortalsWorkspaceProps) {
  const [selectedService, setSelectedService] = createSignal("");
  const [readySrc, setReadySrc] = createSignal("");
  const [annotating, setAnnotating] = createSignal(false);
  const [cookieErr, setCookieErr] = createSignal("");
  const [reloadNonce, setReloadNonce] = createSignal(0);
  const [activatedForSession, setActivatedForSession] = createSignal("");

  let containerEl: HTMLDivElement | undefined;
  let iframeEl: HTMLIFrameElement | undefined;

  const isActive = createMemo(() => props.active ?? true);

  const activeService = createMemo(() => {
    const name = selectedService();
    return props.services.find((s) => s.name === name) ?? props.services[0] ?? null;
  });

  // Primitive memo prevents Solid 2.0 effects from re-running when props.services refreshes with the same name.
  const activeServiceName = createMemo(() => activeService()?.name ?? "");

  const toggleAnnotate = (next?: boolean): void => {
    const target = typeof next === "boolean" ? next : !untrack(() => annotating());
    setAnnotating(target);
    try {
      // Portal iframe runs with sandbox="allow-scripts allow-forms" (opaque null origin),
      // so posting to it requires targetOrigin "*"; the widget strictly validates
      // e.source === window.parent && e.origin === parentOrigin before acting.
      iframeEl?.contentWindow?.postMessage(
        { type: "oap.visual_feedback.toggle", enabled: target },
        "*",
      );
    } catch {
      // Ignore postMessage before frame load.
    }
  };

  createEffect(
    () => `${props.sessionId}\0${isActive() ? "1" : "0"}`,
    () => {
      const sid = untrack(() => props.sessionId);
      const active = untrack(() => isActive());
      if (!sid) {
        setActivatedForSession("");
        setAnnotating(false);
        return;
      }
      if (active) {
        setActivatedForSession(sid);
      } else if (untrack(() => annotating())) {
        toggleAnnotate(false);
      }
    },
  );

  // Primitive memo ensures initPortalSessionCookie runs once per (session, service, reload, bearer)
  // rather than double-firing on Reload + props.services array refresh.
  const portalInitKey = createMemo(() => {
    const sid = props.sessionId;
    const svcName = activeServiceName();
    if (!sid || !svcName || activatedForSession() !== sid) {
      return "";
    }
    return `${sid}\0${svcName}\0${reloadNonce()}\0${props.bearerToken ?? ""}`;
  });

  // Mint scoped HttpOnly cookie + capability mount once the Portals tab has been opened for this session.
  createEffect(
    () => portalInitKey(),
    (key) => {
      if (!key) {
        setReadySrc("");
        setCookieErr("");
        setAnnotating(false);
        return;
      }
      const sid = untrack(() => props.sessionId);
      const svcName = untrack(() => activeServiceName());
      const rev = untrack(() => reloadNonce());
      const bearer = untrack(() => props.bearerToken ?? "");
      if (untrack(() => selectedService()) !== svcName) {
        setSelectedService(svcName);
      }
      let cancelled = false;
      setAnnotating(false);
      void initPortalSessionCookie(sid, svcName, bearer || undefined)
        .then((res) => {
          if (cancelled) return;
          setCookieErr("");
          setReadySrc(rev > 0 ? `${res.proxy_path}?_r=${rev}` : res.proxy_path);
        })
        .catch((err) => {
          if (cancelled) return;
          setReadySrc("");
          setCookieErr(err instanceof Error ? err.message : "Failed to open portal session");
        });
      return () => {
        cancelled = true;
      };
    },
  );

  // Strict-source postMessage listener + Cmd/Ctrl+Shift+. shortcut + Esc exit.
  createEffect(
    () => true,
    () => {
      const onMessage = (ev: MessageEvent): void => {
        if (!iframeEl || ev.source !== iframeEl.contentWindow) {
          return;
        }
        if (ev.origin !== "null" && ev.origin !== window.location.origin) {
          return;
        }
        const data = ev.data as Record<string, unknown> | null;
        if (!data || typeof data !== "object") {
          return;
        }
        if (data.type === "oap.visual_feedback.state") {
          // Parent cockpit state is strictly authoritative for entering Annotate mode; the iframe
          // may only signal exit (enabled: false), never self-enable annotation.
          if (data.enabled === false) {
            setAnnotating(false);
          }
          return;
        }
        if (data.type === "oap.visual_feedback.v1") {
          // Only accept visual feedback captures while Portals is active and operator enabled Annotate.
          if (!untrack(() => isActive()) || !untrack(() => annotating())) {
            return;
          }
          if (typeof data.selector !== "string") {
            return;
          }
          const selector = scrubPortalCap(data.selector, 200);
          if (!selector) {
            return;
          }
          const rawBbox =
            data.bbox && typeof data.bbox === "object"
              ? (data.bbox as Record<string, unknown>)
              : {};
          const numOrZero = (v: unknown): number =>
            typeof v === "number" && Number.isFinite(v) ? Math.round(v) : 0;
          const b = {
            x: numOrZero(rawBbox.x),
            y: numOrZero(rawBbox.y),
            w: Math.max(0, numOrZero(rawBbox.w)),
            h: Math.max(0, numOrZero(rawBbox.h)),
          };
          const svc = scrubPortalCap(untrack(() => activeServiceName()) || "portal", 64);
          const tag =
            typeof data.tag === "string"
              ? data.tag
                  .replace(/[^a-z0-9_-]/gi, "")
                  .toLowerCase()
                  .slice(0, 32) || "el"
              : "el";
          const text = typeof data.text === "string" ? scrubPortalCap(data.text, 160) : "";
          const note = typeof data.note === "string" ? scrubPortalCap(data.note, 280) : "";
          const safePath = sanitizePortalPath(data.path);

          const label = `[${svc}] ${selector}`;
          const parts = [
            `Visual Feedback (${svc} ${safePath}):`,
            `selector=${selector} tag=<${tag}> bbox=(${b.x},${b.y},${b.w}x${b.h})`,
          ];
          if (text) parts.push(`text="${text}"`);
          if (note) parts.push(`note="${note}"`);
          props.onAttachComposerChip({
            id: `vfw-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            kind: "visual_feedback",
            label: note ? `${label} — ${note.slice(0, 32)}` : label,
            detail: parts.join(" | "),
          });
          setAnnotating(false);
        }
      };
      const onKeyDown = (ev: KeyboardEvent): void => {
        if (!untrack(() => isActive())) {
          return;
        }
        // Never steal Escape/shortcuts from modal dialogs or hidden mobile/tablet panes.
        if (document.querySelector('[role="dialog"][aria-modal="true"], dialog[open]')) {
          return;
        }
        if (containerEl && containerEl.offsetParent === null) {
          return;
        }
        if (ev.key === "Escape" && untrack(() => annotating())) {
          ev.preventDefault();
          ev.stopPropagation();
          toggleAnnotate(false);
          return;
        }
        if ((ev.metaKey || ev.ctrlKey) && ev.shiftKey && (ev.key === "." || ev.code === "Period")) {
          if (untrack(() => activeServiceName())) {
            ev.preventDefault();
            toggleAnnotate();
          }
        }
      };
      window.addEventListener("message", onMessage);
      window.addEventListener("keydown", onKeyDown, true);
      return () => {
        window.removeEventListener("message", onMessage);
        window.removeEventListener("keydown", onKeyDown, true);
      };
    },
  );

  return (
    <div
      ref={(el) => {
        containerEl = el;
      }}
      class="portals-workspace"
      data-testid="portals-workspace"
    >
      <div class="diff-header">
        <div class="topbar-group">
          <select
            aria-label="Select preview portal service"
            class="field-select"
            value={activeService()?.name ?? ""}
            onChange={(ev) => setSelectedService(ev.currentTarget.value)}
            data-testid="portal-service-select"
          >
            <Show
              when={props.services.length > 0}
              fallback={<option value="">No .oap/services.yaml portals</option>}
            >
              <For each={props.services}>
                {(svc) => (
                  <option value={svc.name}>
                    {svc.name} ({svc.target_url})
                  </option>
                )}
              </For>
            </Show>
          </select>

          <button
            type="button"
            class="btn btn-compact"
            onClick={() => {
              setReloadNonce((n) => n + 1);
              void props.onRefreshPortals();
            }}
          >
            Reload
          </button>
        </div>

        <Show when={activeService()}>
          <div class="topbar-group">
            <span class="pill pill-ok pill-mono">Loopback-only · Auth-gated</span>
            <button
              type="button"
              class={`btn btn-compact ${annotating() ? "btn-primary" : ""}`}
              onClick={() => toggleAnnotate()}
              data-testid="portal-annotate-toggle"
            >
              {annotating() ? "Annotating… (Esc)" : "Annotate (⌘⇧.)"}
            </button>
          </div>
        </Show>
      </div>

      <Show when={props.error || cookieErr()}>
        <div class="pill pill-danger">{props.error || cookieErr()}</div>
      </Show>

      <Show
        when={activeService() && readySrc()}
        fallback={
          <div class="secondary-shell">
            <section class="section-box">
              <strong>Declarative Loopback Preview Portals</strong>
              <p class="empty-note">
                Define loopback-only services in <code class="mono">.oap/services.yaml</code> (for
                example <code class="mono">url: http://127.0.0.1:3000</code>) using relative asset
                paths (such as Vite <code class="mono">base: "./"</code>). OAP proxies them strictly
                behind auth/PairBridge without exposing public ports and injects the{" "}
                <code class="mono">&lt;5 KB</code> Visual Feedback Annotation Widget (
                <kbd class="kbd-hint">⌘⇧.</kbd>).
              </p>
            </section>
          </div>
        }
      >
        <iframe
          ref={(el) => {
            iframeEl = el;
          }}
          class="portal-iframe"
          sandbox="allow-scripts allow-forms"
          src={readySrc()}
          title={`Preview portal: ${activeService()!.name}`}
          data-testid="portal-iframe"
        />
      </Show>
    </div>
  );
}
