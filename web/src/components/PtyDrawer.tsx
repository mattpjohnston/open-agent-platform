import { Show, createEffect, createSignal, untrack } from "solid-js";
import type { WorkspaceId } from "../generated/protocol";
import type { PtySessionState } from "../runtime/actions";
import { isPtyStreamLagError, type PtyBuffer } from "../runtime/store";

export interface PtyDrawerProps {
  readonly open: boolean;
  readonly session: PtySessionState | null;
  readonly buffer: PtyBuffer | undefined;
  readonly selectedWorkspaceId: WorkspaceId | null;
  readonly selectedWorkspaceName: string;
  readonly onOpenPty: (
    workspaceId: WorkspaceId,
    workspaceName: string,
    cols: number,
    rows: number,
  ) => void;
  readonly onClosePty: (workspaceId: WorkspaceId) => void;
  readonly onSendInput: (ptyId: string, data: string) => boolean | void;
  readonly onResize: (ptyId: string, cols: number, rows: number) => void;
  readonly onReattachPty?: (ptyId: string) => void;
  readonly onClearError?: (ptyId: string) => void;
  readonly onHide: () => void;
}

export function PtyDrawer(props: PtyDrawerProps) {
  const [command, setCommand] = createSignal("");
  const [cols, setCols] = createSignal(100);
  const [rows, setRows] = createSignal(24);
  let lastSent: { ptyId: string; text: string } | null = null;
  let lastHandledLagErrId = 0;
  let outputEl: HTMLPreElement | undefined;

  createEffect(
    () => props.buffer?.chunks.length ?? 0,
    () => {
      if (outputEl) {
        outputEl.scrollTop = outputEl.scrollHeight;
      }
    },
  );

  // Restore last submitted command ONLY on async `input` errors (never `resize` or `stream`),
  // and trigger automatic scrollback reattach when a `stream` lag error reports dropped chunks.
  createEffect(
    () => {
      const err = props.buffer?.error;
      return {
        errId: err?.id ?? 0,
        errOp: err?.operation ?? null,
        isLag: isPtyStreamLagError(err),
        ptyId: props.session?.ptyId ?? null,
      };
    },
    ({ errId, errOp, isLag, ptyId }) => {
      if (errId <= 0 || !ptyId) {
        return;
      }
      if (errOp === "input" && lastSent?.ptyId === ptyId && untrack(command) === "") {
        setCommand(lastSent.text);
      }
      if (isLag && errId !== lastHandledLagErrId) {
        lastHandledLagErrId = errId;
        props.onReattachPty?.(ptyId);
      }
    },
  );

  const sendLine = (): void => {
    const active = props.session;
    if (!active) {
      return;
    }
    const text = command();
    const sent = props.onSendInput(active.ptyId, `${text}\n`);
    if (sent === false) {
      return;
    }
    props.onClearError?.(active.ptyId);
    lastSent = { ptyId: active.ptyId, text };
    setCommand("");
  };

  const applyResize = (nextCols: number, nextRows: number): void => {
    const safeCols = Math.max(20, Math.min(300, nextCols));
    const safeRows = Math.max(6, Math.min(120, nextRows));
    setCols(safeCols);
    setRows(safeRows);
    const active = props.session;
    if (active) {
      props.onResize(active.ptyId, safeCols, safeRows);
    }
  };

  // Always show the open PTY's true owning workspace, never a mismatched thread workspace.
  const displayWorkspaceName = () => props.session?.workspaceName ?? props.selectedWorkspaceName;

  return (
    <Show when={props.open}>
      <section
        class="pty-drawer"
        aria-label="Interactive terminal"
        data-pty-workspace-id={props.session?.workspaceId ?? props.selectedWorkspaceId ?? ""}
      >
        <header class="pane-header">
          <div class="row-inline">
            <h2 class="pane-title">Terminal</h2>
            <span class="text-xs text-muted mono" data-testid="pty-workspace-label">
              {displayWorkspaceName()}
            </span>
            <Show when={props.session}>{(s) => <span class="badge mono">{s().ptyId}</span>}</Show>
            <Show when={props.buffer?.closed}>
              <span class="badge badge-warn">Exited ({props.buffer?.exitCode ?? 0})</span>
            </Show>
          </div>
          <div class="row-inline">
            <Show
              when={props.session}
              fallback={
                <button
                  type="button"
                  class="btn btn-primary btn-sm"
                  disabled={!props.selectedWorkspaceId}
                  onClick={() => {
                    if (props.selectedWorkspaceId) {
                      props.onOpenPty(
                        props.selectedWorkspaceId,
                        props.selectedWorkspaceName,
                        cols(),
                        rows(),
                      );
                    }
                  }}
                >
                  Open shell
                </button>
              }
            >
              {(active) => (
                <>
                  <button
                    type="button"
                    class="btn btn-sm mono"
                    onClick={() => applyResize(cols() + 20, rows())}
                  >
                    {cols()}×{rows()}
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => props.onSendInput(active().ptyId, "\x03")}
                  >
                    Ctrl+C
                  </button>
                  <button
                    type="button"
                    class="btn btn-danger btn-sm"
                    onClick={() => props.onClosePty(active().workspaceId)}
                  >
                    Close shell
                  </button>
                </>
              )}
            </Show>
            <button type="button" class="btn btn-ghost btn-sm" onClick={() => props.onHide()}>
              Hide
            </button>
          </div>
        </header>

        <Show when={props.buffer?.error}>
          {(err) => (
            <div class="redirect-notice" role="alert" data-testid="pty-error-banner">
              <span class="row-inline">
                <span class="badge badge-danger mono">
                  {err().operation}:{err().code}
                </span>
                <span>{err().message}</span>
              </span>
              <div class="row-inline">
                <Show when={isPtyStreamLagError(err()) && props.session && props.onReattachPty}>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => props.session && props.onReattachPty?.(props.session.ptyId)}
                  >
                    Reattach
                  </button>
                </Show>
                <Show when={props.session && props.onClearError}>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => props.session && props.onClearError?.(props.session.ptyId)}
                  >
                    Dismiss
                  </button>
                </Show>
              </div>
            </div>
          )}
        </Show>

        <pre
          ref={(el) => {
            outputEl = el;
          }}
          class="pty-output"
        >
          {props.buffer?.chunks.join("") ||
            "Shell not started. Click Open shell to attach a workspace PTY."}
        </pre>

        <div class="pty-input-bar">
          <input
            type="text"
            class="pty-input"
            placeholder={
              props.session ? "Type command and press Enter..." : "Open a shell first..."
            }
            aria-label="Terminal input"
            disabled={!props.session || Boolean(props.buffer?.closed)}
            value={command()}
            onInput={(ev) => setCommand(ev.currentTarget.value)}
            onKeyDown={(ev) => {
              if (ev.key === "Enter") {
                ev.preventDefault();
                sendLine();
              }
            }}
          />
          <button
            type="button"
            class="btn btn-sm"
            disabled={!props.session || Boolean(props.buffer?.closed)}
            onClick={sendLine}
          >
            Send
          </button>
        </div>
      </section>
    </Show>
  );
}
