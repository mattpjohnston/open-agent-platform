import { Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import { initArtifactPreviewSession } from "../api";

export const SANDBOXED_PROTOTYPE_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

export function buildSandboxedPrototypeDoc(rawHtml: string): string {
  const metaTag = `<meta http-equiv="Content-Security-Policy" content="${SANDBOXED_PROTOTYPE_CSP}">`;
  const headMatch = /<head(?:\s[^>]*)?>/i.exec(rawHtml);
  if (headMatch) {
    const pos = headMatch.index + headMatch[0].length;
    return rawHtml.slice(0, pos) + metaTag + rawHtml.slice(pos);
  }
  const htmlMatch = /<html(?:\s[^>]*)?>/i.exec(rawHtml);
  if (htmlMatch) {
    const pos = htmlMatch.index + htmlMatch[0].length;
    return rawHtml.slice(0, pos) + `<head>${metaTag}</head>` + rawHtml.slice(pos);
  }
  return `<!doctype html><html><head><meta charset="utf-8">${metaTag}</head><body>${rawHtml}</body></html>`;
}

export interface PrototypeFrameProps {
  title: string;
  html: string;
  sessionId?: string;
  artifactId?: string;
  revision?: number;
  bearerToken?: string;
}

/**
 * Strictly sandboxed HTML UI Prototype Viewer:
 * - ALWAYS renders inside `<iframe sandbox="allow-scripts">` (NEVER `allow-same-origin`!).
 * - Enforces `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'`.
 * - When backed by a persisted session artifact, loads via an authenticated scoped preview endpoint
 *   so inline prototype scripts run in an opaque origin without relaxing the parent cockpit CSP.
 * - Falls back to `srcdoc` with injected meta CSP in standalone/unit contexts.
 */
export function PrototypeFrame(props: PrototypeFrameProps) {
  const [previewUrl, setPreviewUrl] = createSignal("");
  const [errorMsg, setErrorMsg] = createSignal("");

  // Primitive memo prevents redundant /preview-session requests on unrelated parent artifact list refreshes.
  const previewKey = createMemo(() =>
    props.sessionId && props.artifactId
      ? `${props.sessionId}\0${props.artifactId}\0${props.revision ?? 0}\0${props.bearerToken ?? ""}`
      : "",
  );

  createEffect(
    () => previewKey(),
    (key) => {
      if (!key) {
        setPreviewUrl("");
        setErrorMsg("");
        return;
      }
      const sid = untrack(() => props.sessionId ?? "");
      const aid = untrack(() => props.artifactId ?? "");
      const rev = untrack(() => props.revision ?? 0);
      const bearer = untrack(() => props.bearerToken ?? "");
      let cancelled = false;
      void initArtifactPreviewSession(sid, aid, bearer || undefined)
        .then((res) => {
          if (cancelled) return;
          setErrorMsg("");
          setPreviewUrl(`${res.preview_url}?rev=${encodeURIComponent(String(rev))}`);
        })
        .catch((err) => {
          if (cancelled) return;
          setPreviewUrl("");
          setErrorMsg(err instanceof Error ? err.message : "Failed to initialize prototype frame");
        });
      return () => {
        cancelled = true;
      };
    },
  );

  return (
    <div class="prototype-shell" data-testid="prototype-frame-shell">
      <div class="prototype-security-bar">
        <span class="pill pill-ok pill-mono" data-testid="prototype-security-badge">
          Sandboxed · No network · No origin access
        </span>
        <span class="mono muted">
          sandbox=&quot;allow-scripts&quot; · connect-src &apos;none&apos;
        </span>
      </div>

      <Show when={errorMsg()}>
        <div class="pill pill-danger">{errorMsg()}</div>
      </Show>

      <Show
        when={Boolean(props.sessionId && props.artifactId)}
        fallback={
          <iframe
            class="prototype-iframe"
            title={`Sandboxed prototype: ${props.title}`}
            sandbox="allow-scripts"
            srcdoc={buildSandboxedPrototypeDoc(props.html)}
            data-testid="prototype-iframe"
          />
        }
      >
        <Show
          when={previewUrl() !== ""}
          fallback={<p class="empty-note">Initializing sandboxed prototype frame…</p>}
        >
          <iframe
            class="prototype-iframe"
            title={`Sandboxed prototype: ${props.title}`}
            sandbox="allow-scripts"
            src={previewUrl()}
            data-testid="prototype-iframe"
          />
        </Show>
      </Show>
    </div>
  );
}
