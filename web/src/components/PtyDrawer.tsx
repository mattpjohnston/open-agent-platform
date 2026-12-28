import "../styles/diff-pty.css";
import { Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type { WorkspaceId } from "../generated/protocol";
import type { PtySessionState } from "../runtime/actions";
import {
  readPersistedPtySize,
  writePersistedPtySize,
  type PtyDrawerSize,
} from "../runtime/ptyStorage";
import { isPtyStreamLagError, type PtyBuffer } from "../runtime/store";
import {
  createXtermTerminalSurface,
  type TerminalSurface,
  type TerminalSurfaceFactory,
  type TerminalThemeName,
} from "../runtime/terminalSurface";

export interface PtyDrawerProps {
  readonly open: boolean;
  readonly session: PtySessionState | null;
  readonly buffer: PtyBuffer | undefined;
  readonly selectedWorkspaceId: WorkspaceId | null;
  readonly selectedWorkspaceName: string;
  readonly theme?: TerminalThemeName;
  readonly online?: boolean;
  readonly surfaceFactory?: TerminalSurfaceFactory;
  readonly onOpenPty: (
    workspaceId: WorkspaceId,
    workspaceName: string,
    cols: number,
    rows: number,
  ) => void;
  readonly onClosePty: (workspaceId: WorkspaceId) => void;
  readonly onCloseSession?: (session: PtySessionState) => void;
  readonly onSendInput: (ptyId: string, data: string) => boolean | void;
  readonly onResize: (ptyId: string, cols: number, rows: number) => void;
  readonly onReattachPty?: (ptyId: string) => void;
  readonly onClearError?: (ptyId: string) => void;
  readonly onHide: () => void;
}

const SIZE_ORDER: readonly PtyDrawerSize[] = ["compact", "default", "tall"];

function nextDrawerSize(current: PtyDrawerSize): PtyDrawerSize {
  const idx = SIZE_ORDER.indexOf(current);
  return SIZE_ORDER[(idx + 1) % SIZE_ORDER.length] ?? "default";
}

function sizeButtonLabel(size: PtyDrawerSize): string {
  switch (size) {
    case "compact":
      return "Size: Compact";
    case "default":
      return "Size: Standard";
    case "tall":
      return "Size: Tall";
  }
}

function detectDocumentTheme(): TerminalThemeName {
  if (typeof document !== "undefined") {
    const attr = document.documentElement.dataset.theme;
    if (attr === "light" || attr === "dark") {
      return attr;
    }
  }
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    if (window.matchMedia("(prefers-color-scheme: light)").matches) {
      return "light";
    }
  }
  return "dark";
}

function copyTextToClipboard(text: string): void {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => undefined);
  }
}

interface PtyTerminalViewportProps {
  readonly boundPtyId: string;
  readonly buffer: PtyBuffer | undefined;
  readonly theme: TerminalThemeName;
  readonly online?: boolean;
  readonly drawerSize: PtyDrawerSize;
  readonly initialCols: number;
  readonly initialRows: number;
  readonly initialTheme: TerminalThemeName;
  readonly isRemount: boolean;
  readonly surfaceFactory?: TerminalSurfaceFactory;
  readonly onEscapeFocus: () => void;
  readonly onSendInput: (ptyId: string, data: string) => boolean | void;
  readonly onResize: (ptyId: string, cols: number, rows: number) => void;
  readonly onClearError?: (ptyId: string) => void;
  readonly onSurfaceChange: (surface: TerminalSurface | null) => void;
}

function PtyTerminalViewport(props: PtyTerminalViewportProps) {
  // Capture mount-time immutable bindings in component setup scope (never inside effects).
  const boundPtyId = props.boundPtyId;
  const initCols = props.initialCols;
  const initRows = props.initialRows;
  const initTheme = props.initialTheme;
  const factory = props.surfaceFactory ?? createXtermTerminalSurface;
  const onEscapeFocus = props.onEscapeFocus;
  const onSendInput = props.onSendInput;
  const onResize = props.onResize;
  const onClearError = props.onClearError;
  const onSurfaceChange = props.onSurfaceChange;

  const [hostEl, setHostEl] = createSignal<HTMLDivElement | null>(null);
  const [surface, setSurface] = createSignal<TerminalSurface | null>(null);

  let disposed = false;
  let inputBlocked = false;
  let pendingReplayWrites = 0;
  let nextLogicalChunkIndex = 0;
  let lastDispatchedSize: { cols: number; rows: number } | null = null;

  createEffect(
    () => props.online === false || Boolean(props.buffer?.closed),
    (blocked) => {
      inputBlocked = blocked;
    },
  );

  // Lifecycle strictly keyed by this mounted (ptyId, hydrationGeneration) instance.
  createEffect(
    () => hostEl(),
    (container) => {
      if (!container) {
        return;
      }
      disposed = false;
      pendingReplayWrites = 0;
      nextLogicalChunkIndex = 0;
      lastDispatchedSize = null;

      const created = factory(container, {
        cols: initCols,
        rows: initRows,
        theme: initTheme,
        onEscapeFocus,
      });

      const unsubData = created.onData((data) => {
        if (disposed || inputBlocked || pendingReplayWrites > 0) {
          return;
        }
        const sent = onSendInput(boundPtyId, data);
        if (sent !== false) {
          onClearError?.(boundPtyId);
        }
      });

      const unsubResize = created.onResize(({ cols, rows }) => {
        if (disposed) {
          return;
        }
        if (
          lastDispatchedSize &&
          lastDispatchedSize.cols === cols &&
          lastDispatchedSize.rows === rows
        ) {
          return;
        }
        lastDispatchedSize = { cols, rows };
        onResize(boundPtyId, cols, rows);
      });

      const fitState: { scheduled: boolean; rafId: number | null } = {
        scheduled: false,
        rafId: null,
      };
      const scheduleFit = (): void => {
        if (disposed || fitState.scheduled) {
          return;
        }
        fitState.scheduled = true;
        if (typeof requestAnimationFrame === "function") {
          const id = requestAnimationFrame(() => {
            fitState.scheduled = false;
            fitState.rafId = null;
            if (!disposed) {
              created.fit();
            }
          });
          if (fitState.scheduled) {
            fitState.rafId = id;
          }
        } else {
          fitState.scheduled = false;
          if (!disposed) {
            created.fit();
          }
        }
      };

      let observer: ResizeObserver | null = null;
      if (typeof ResizeObserver !== "undefined") {
        observer = new ResizeObserver(() => {
          scheduleFit();
        });
        observer.observe(container);
      }

      setSurface(created);
      onSurfaceChange(created);
      created.fit();

      return () => {
        disposed = true;
        fitState.scheduled = false;
        if (fitState.rafId !== null && typeof cancelAnimationFrame === "function") {
          cancelAnimationFrame(fitState.rafId);
          fitState.rafId = null;
        }
        observer?.disconnect();
        observer = null;
        unsubData();
        unsubResize();
        setSurface(null);
        onSurfaceChange(null);
        pendingReplayWrites = 0;
        nextLogicalChunkIndex = 0;
        lastDispatchedSize = null;
        created.dispose();
      };
    },
  );

  // Track how many logical chunks already existed when this viewport mounted:
  // - On first mount of a hydration generation, respect explicit `replayChunkCount` so reattached
  //   scrollback stays muted while newly arrived live chunks still answer terminal queries.
  // - On remount of the same generation (hide/reopen), mute ALL already-mounted chunks so
  //   previously displayed live chunks never re-answer historical queries (`ESC[6n`, DA1, etc.).
  const initialMountedChunkCount = untrack(() => {
    const initialBuf = props.buffer;
    if (!initialBuf || initialBuf.ptyId !== boundPtyId) {
      return 0;
    }
    return props.isRemount
      ? initialBuf.droppedChunks + initialBuf.chunks.length
      : (initialBuf.replayChunkCount ?? 0);
  });

  // Stream chunks strictly by monotonic `(droppedChunks + i)` index. Replayed scrollback can hold
  // old terminal queries, and answering those again would type into the shell, so `onData` is
  // suppressed until the replay is written. Live queries still need their answers.
  createEffect(
    () => {
      const currentSurface = surface();
      const buf = props.buffer;
      if (!currentSurface || !buf || buf.ptyId !== boundPtyId) {
        return null;
      }
      return {
        currentSurface,
        chunks: [...buf.chunks],
        droppedChunks: buf.droppedChunks,
        replayChunkCount: Math.max(buf.replayChunkCount ?? 0, initialMountedChunkCount),
      };
    },
    (payload) => {
      if (!payload || disposed) {
        return;
      }
      const { currentSurface, chunks, droppedChunks, replayChunkCount } = payload;
      const totalLogicalCount = droppedChunks + chunks.length;
      if (totalLogicalCount <= nextLogicalChunkIndex) {
        return;
      }
      const startOffset = Math.max(0, nextLogicalChunkIndex - droppedChunks);
      const replayEndOffset = Math.max(startOffset, replayChunkCount - droppedChunks);
      const replay = chunks.slice(startOffset, replayEndOffset).join("");
      const live = chunks.slice(replayEndOffset).join("");
      nextLogicalChunkIndex = totalLogicalCount;
      if (replay.length > 0) {
        if (currentSurface.write.length >= 2) {
          pendingReplayWrites += 1;
          currentSurface.write(replay, () => {
            pendingReplayWrites = Math.max(0, pendingReplayWrites - 1);
          });
        } else {
          currentSurface.write(replay);
        }
      }
      if (live.length > 0) {
        currentSurface.write(live);
      }
    },
  );

  // Sync terminal theme live when dark/light preference changes.
  createEffect(
    () => ({ currentSurface: surface(), theme: props.theme }),
    ({ currentSurface, theme }) => {
      currentSurface?.setTheme(theme);
    },
  );

  // Refit terminal dimensions when drawer height preset changes.
  createEffect(
    () => ({ currentSurface: surface(), size: props.drawerSize }),
    ({ currentSurface }) => {
      currentSurface?.fit();
    },
  );

  return (
    <div
      ref={(el) => {
        setHostEl(el);
      }}
      class="pty-terminal-host"
      data-testid="pty-terminal-host"
      title="Press Shift+Escape to leave terminal focus"
      onClick={() => surface()?.focus()}
    />
  );
}

export function PtyDrawer(props: PtyDrawerProps) {
  const [cols, setCols] = createSignal(100);
  const [rows, setRows] = createSignal(24);
  const [drawerSize, setDrawerSize] = createSignal<PtyDrawerSize>(readPersistedPtySize());
  const [systemTheme, setSystemTheme] = createSignal<TerminalThemeName>(detectDocumentTheme());
  let activeSurface: TerminalSurface | null = null;
  let hideButtonEl: HTMLButtonElement | undefined;
  let lastHandledLagErrId = 0;
  const seenHydrationByPty = new Map<string, number>();

  const isOffline = createMemo(() => props.online === false);
  const resolvedTheme = createMemo<TerminalThemeName>(() => props.theme ?? systemTheme());

  const activePtyId = createMemo(() => props.session?.ptyId ?? null);
  const activeHydrationGen = createMemo(() => {
    const ptyId = activePtyId();
    const buf = props.buffer;
    if (!ptyId || !buf || buf.ptyId !== ptyId) {
      return 0;
    }
    return buf.hydrationGeneration;
  });
  const viewportKey = createMemo(() => {
    const ptyId = activePtyId();
    if (!ptyId) {
      return null;
    }
    return `${ptyId}#${activeHydrationGen()}`;
  });

  // Track live OS prefers-color-scheme changes when `props.theme` is not explicitly provided.
  createEffect(
    () => props.theme,
    (explicitTheme) => {
      if (explicitTheme !== undefined) {
        return;
      }
      setSystemTheme(detectDocumentTheme());
      if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
        return;
      }
      const mql = window.matchMedia("(prefers-color-scheme: light)");
      const onChange = (): void => {
        setSystemTheme(detectDocumentTheme());
      };
      if (typeof mql.addEventListener === "function") {
        mql.addEventListener("change", onChange);
        return () => mql.removeEventListener("change", onChange);
      }
      return undefined;
    },
  );

  // Clear transient stream-lag deduplication state whenever workspace or active PTY changes.
  createEffect(
    () => ({
      workspaceId: props.selectedWorkspaceId,
      ptyId: props.session?.ptyId ?? null,
    }),
    () => {
      lastHandledLagErrId = 0;
    },
  );

  // Trigger automatic scrollback reattach when a `stream` lag error reports dropped chunks.
  createEffect(
    () => {
      const err = props.buffer?.error;
      return {
        errId: err?.id ?? 0,
        isLag: isPtyStreamLagError(err),
        ptyId: props.session?.ptyId ?? null,
      };
    },
    ({ errId, isLag, ptyId }) => {
      if (errId <= 0 || !ptyId || !isLag || errId === lastHandledLagErrId) {
        return;
      }
      lastHandledLagErrId = errId;
      props.onReattachPty?.(ptyId);
    },
  );

  const cycleDrawerSize = (): void => {
    const next = nextDrawerSize(drawerSize());
    setDrawerSize(next);
    writePersistedPtySize(next);
  };

  // Always show the open PTY's true owning workspace, never a mismatched thread workspace.
  const displayWorkspaceName = () => props.session?.workspaceName ?? props.selectedWorkspaceName;

  return (
    <Show when={props.open}>
      <section
        class="pty-drawer"
        aria-label="Interactive terminal"
        data-pty-size={drawerSize()}
        data-pty-workspace-id={props.session?.workspaceId ?? props.selectedWorkspaceId ?? ""}
      >
        <header class="pane-header">
          <div class="row-inline pty-header-identity">
            <h2 class="pane-title">Terminal</h2>
            <Show when={props.session?.purpose === "agent"}>
              <span class="badge badge-accent" data-testid="pty-purpose-badge">
                Agent
              </span>
            </Show>
            <span
              class="text-xs text-muted mono pty-workspace-label"
              data-testid="pty-workspace-label"
            >
              {displayWorkspaceName()}
            </span>
            <Show when={props.session}>
              {(s) => (
                <details class="pty-details">
                  <summary class="btn btn-ghost btn-sm">Details</summary>
                  <div class="pty-details-body">
                    <span class="pty-dims-meta mono" data-testid="pty-dims-label">
                      {cols()}×{rows()}
                    </span>
                    <button
                      type="button"
                      class="pty-id-meta mono"
                      data-testid="pty-id-label"
                      title={`Copy terminal session ID (${s().ptyId})`}
                      aria-label={`Copy terminal session ID ${s().ptyId}`}
                      onClick={() => copyTextToClipboard(s().ptyId)}
                    >
                      {s().ptyId}
                    </button>
                  </div>
                </details>
              )}
            </Show>
            <Show when={props.buffer?.closed}>
              <span class="badge badge-warn" data-testid="pty-exited-badge">
                {props.buffer?.exitCode !== undefined
                  ? `Exited (${props.buffer.exitCode})`
                  : "Exited"}
              </span>
            </Show>
          </div>
          <div class="row-inline">
            <Show
              when={props.session}
              fallback={
                <button
                  type="button"
                  class="btn btn-primary btn-sm"
                  disabled={!props.selectedWorkspaceId || isOffline()}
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
                  <Show when={props.buffer?.closed}>
                    <button
                      type="button"
                      class="btn btn-primary btn-sm"
                      disabled={isOffline()}
                      onClick={() =>
                        props.onOpenPty(
                          active().workspaceId,
                          displayWorkspaceName(),
                          cols(),
                          rows(),
                        )
                      }
                    >
                      Restart shell
                    </button>
                  </Show>
                  <button
                    type="button"
                    class="btn btn-sm"
                    disabled={Boolean(props.buffer?.closed) || isOffline()}
                    onClick={() => props.onSendInput(active().ptyId, "\x03")}
                  >
                    Ctrl+C
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => activeSurface?.clear()}
                  >
                    Clear
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm"
                    disabled={isOffline()}
                    onClick={() => {
                      if (props.onCloseSession) {
                        props.onCloseSession(active());
                      } else {
                        props.onClosePty(active().workspaceId);
                      }
                    }}
                  >
                    {active().purpose === "agent" ? "Close terminal" : "Close shell"}
                  </button>
                </>
              )}
            </Show>
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Cycle terminal height"
              onClick={cycleDrawerSize}
            >
              {sizeButtonLabel(drawerSize())}
            </button>
            <button
              ref={(el) => {
                hideButtonEl = el;
              }}
              type="button"
              class="btn btn-ghost btn-sm"
              onClick={() => props.onHide()}
            >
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

        <Show
          when={viewportKey()}
          keyed
          fallback={
            <div class="pty-empty-state" data-testid="pty-empty-state">
              Shell not started. Click Open shell to attach a workspace PTY.
            </div>
          }
        >
          {(key) => {
            const sepIdx = key.lastIndexOf("#");
            const boundPtyId = sepIdx >= 0 ? key.slice(0, sepIdx) : key;
            const hydrationGen = sepIdx >= 0 ? Number(key.slice(sepIdx + 1)) || 0 : 0;
            const isRemount = seenHydrationByPty.get(boundPtyId) === hydrationGen;
            seenHydrationByPty.set(boundPtyId, hydrationGen);
            const initialCols = untrack(cols);
            const initialRows = untrack(rows);
            const initialTheme = untrack(resolvedTheme);
            return (
              <PtyTerminalViewport
                boundPtyId={boundPtyId}
                buffer={props.buffer}
                theme={resolvedTheme()}
                online={props.online}
                drawerSize={drawerSize()}
                initialCols={initialCols}
                initialRows={initialRows}
                initialTheme={initialTheme}
                isRemount={isRemount}
                surfaceFactory={props.surfaceFactory}
                onEscapeFocus={() => hideButtonEl?.focus()}
                onSendInput={props.onSendInput}
                onResize={(ptyId, nextCols, nextRows) => {
                  setCols(nextCols);
                  setRows(nextRows);
                  props.onResize(ptyId, nextCols, nextRows);
                }}
                onClearError={props.onClearError}
                onSurfaceChange={(nextSurface) => {
                  activeSurface = nextSurface;
                }}
              />
            );
          }}
        </Show>
      </section>
    </Show>
  );
}
