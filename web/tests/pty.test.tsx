import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { Terminal } from "@xterm/xterm";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PtyDrawer } from "../src/components/PtyDrawer";
import type { PtySessionState } from "../src/runtime/actions";
import type { PtyBuffer } from "../src/runtime/store";
import {
  attachTerminalKeyHandler,
  createCspSafeDocument,
  createXtermTerminalSurface,
  sanitizeTerminalPaste,
  type TerminalDimensions,
  type TerminalSurface,
  type TerminalSurfaceFactory,
  type TerminalThemeName,
} from "../src/runtime/terminalSurface";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  window.sessionStorage.clear();
  vi.restoreAllMocks();
});

class FakeCSSStyleSheet {
  public cssText = "";
  public replaceSyncCalls = 0;

  replaceSync(text: string): void {
    this.replaceSyncCalls += 1;
    this.cssText = text;
  }
}

interface MockSurfaceController {
  readonly surface: TerminalSurface;
  readonly writes: string[];
  readonly themes: TerminalThemeName[];
  readonly onEscapeFocus?: () => void;
  resetCount: number;
  clearCount: number;
  fitCount: number;
  focusCount: number;
  disposeCount: number;
  emitData(data: string): void;
  emitResize(size: TerminalDimensions): void;
  flushPendingWrites(): void;
}

function createMockSurfaceController(options?: {
  readonly cols?: number;
  readonly rows?: number;
  readonly theme?: TerminalThemeName;
  readonly onEscapeFocus?: () => void;
  readonly deferWriteCallbacks?: boolean;
}): MockSurfaceController {
  const dataListeners = new Set<(data: string) => void>();
  const resizeListeners = new Set<(size: TerminalDimensions) => void>();
  const pendingCallbacks: Array<() => void> = [];
  let cols = options?.cols ?? 100;
  let rows = options?.rows ?? 24;

  const controller: MockSurfaceController = {
    writes: [],
    themes: [options?.theme ?? "dark"],
    onEscapeFocus: options?.onEscapeFocus,
    resetCount: 0,
    clearCount: 0,
    fitCount: 0,
    focusCount: 0,
    disposeCount: 0,
    emitData(data: string) {
      for (const listener of dataListeners) {
        listener(data);
      }
    },
    emitResize(size: TerminalDimensions) {
      cols = size.cols;
      rows = size.rows;
      for (const listener of resizeListeners) {
        listener(size);
      }
    },
    flushPendingWrites() {
      while (pendingCallbacks.length > 0) {
        const cb = pendingCallbacks.shift();
        cb?.();
      }
    },
    surface: {
      get cols() {
        return cols;
      },
      get rows() {
        return rows;
      },
      write(data: string, onDone?: () => void) {
        controller.writes.push(data);
        if (onDone) {
          if (options?.deferWriteCallbacks) {
            pendingCallbacks.push(onDone);
          } else {
            onDone();
          }
        }
      },
      writeln(data: string, onDone?: () => void) {
        controller.writes.push(`${data}\r\n`);
        if (onDone) {
          if (options?.deferWriteCallbacks) {
            pendingCallbacks.push(onDone);
          } else {
            onDone();
          }
        }
      },
      onData(listener) {
        dataListeners.add(listener);
        return () => {
          dataListeners.delete(listener);
        };
      },
      onResize(listener) {
        resizeListeners.add(listener);
        return () => {
          resizeListeners.delete(listener);
        };
      },
      fit() {
        controller.fitCount += 1;
        return { cols, rows };
      },
      resize(nextCols, nextRows) {
        cols = nextCols;
        rows = nextRows;
        for (const listener of resizeListeners) {
          listener({ cols, rows });
        }
      },
      clear() {
        controller.clearCount += 1;
      },
      reset() {
        controller.resetCount += 1;
      },
      focus() {
        controller.focusCount += 1;
      },
      setTheme(theme) {
        controller.themes.push(theme);
      },
      isAtBottom() {
        return true;
      },
      scrollToBottom() {
        return undefined;
      },
      dispose() {
        controller.disposeCount += 1;
      },
    },
  };

  return controller;
}

function makeBuffer(ptyId: string, overrides?: Partial<PtyBuffer>): PtyBuffer {
  return {
    ptyId,
    chunks: [],
    totalChars: 0,
    lastSeq: 0,
    droppedChunks: 0,
    hydrationGeneration: 0,
    closed: false,
    ...overrides,
  };
}

describe("createCspSafeDocument & TerminalSurface CSP / transactional / key-handler contract", () => {
  it("passes instanceof Document, intercepts <style> into adoptedStyleSheets with dedupe & dispose cleanup, and avoids setAttribute('style')", () => {
    const origCssStyleSheet = globalThis.CSSStyleSheet;
    const origAdoptedDesc = Object.getOwnPropertyDescriptor(document, "adoptedStyleSheets");
    let adopted: CSSStyleSheet[] = [];

    Object.defineProperty(globalThis, "CSSStyleSheet", {
      configurable: true,
      writable: true,
      value: FakeCSSStyleSheet,
    });
    Object.defineProperty(document, "adoptedStyleSheets", {
      configurable: true,
      get: () => adopted,
      set: (next: CSSStyleSheet[]) => {
        adopted = next;
      },
    });

    try {
      const handle = createCspSafeDocument(document);
      expect(handle.document instanceof Document).toBe(true);

      const styleA = handle.document.createElement("style");
      const styleB = handle.document.createElement("style");
      expect(styleA.nodeType).toBe(Node.COMMENT_NODE);
      expect(styleB.nodeType).toBe(Node.COMMENT_NODE);

      document.head.appendChild(styleA);
      document.head.appendChild(styleB);
      expect(document.querySelectorAll("style")).toHaveLength(0);

      styleA.textContent = ".xterm { color: #fff; }";
      expect(adopted).toHaveLength(1);
      expect((adopted[0] as unknown as FakeCSSStyleSheet).cssText).toBe(".xterm { color: #fff; }");

      styleA.textContent = ".xterm { color: #eee; }";
      expect(adopted).toHaveLength(1);
      expect((adopted[0] as unknown as FakeCSSStyleSheet).replaceSyncCalls).toBe(2);

      styleB.textContent = ".xterm-rows { line-height: 16px; }";
      expect(adopted).toHaveLength(2);

      // innerText updates also route through adoptedStyleSheets with zero <style> insertion.
      (styleB as unknown as { innerText: string }).innerText =
        ".xterm-viewport { overflow: auto; }";
      expect((adopted[1] as unknown as FakeCSSStyleSheet).cssText).toBe(
        ".xterm-viewport { overflow: auto; }",
      );
      expect(document.querySelectorAll("style")).toHaveLength(0);

      styleA.remove();
      expect(styleA.isConnected).toBe(false);
      expect(adopted).toHaveLength(1);

      handle.dispose();
      expect(adopted).toHaveLength(0);

      styleB.textContent = ".late { color: red; }";
      expect(adopted).toHaveLength(0);
      styleB.remove();

      const nativeSetAttr = vi.spyOn(Element.prototype, "setAttribute");
      const span = handle.document.createElement("span");
      span.setAttribute("style", "color: rgb(10, 20, 30);");
      expect(span.style.color).toBe("rgb(10, 20, 30)");
      expect(span.getAttribute("style")).toBe("color: rgb(10, 20, 30);");
      expect(nativeSetAttr).not.toHaveBeenCalledWith("style", expect.anything());
    } finally {
      Object.defineProperty(globalThis, "CSSStyleSheet", {
        configurable: true,
        writable: true,
        value: origCssStyleSheet,
      });
      if (origAdoptedDesc) {
        Object.defineProperty(document, "adoptedStyleSheets", origAdoptedDesc);
      } else {
        delete (document as unknown as Record<string, unknown>).adoptedStyleSheets;
      }
    }
  });

  it("mounts real @xterm/xterm 6.0.0 with truecolor ANSI, theme toggle, focus escape, and zero <style> or setAttribute('style') calls (Astra P2-10, Opus P1-2)", async () => {
    const setAttrSpy = vi.spyOn(Element.prototype, "setAttribute");
    const host = document.createElement("div");
    document.body.appendChild(host);

    let escaped = 0;
    const surface = createXtermTerminalSurface(host, {
      cols: 80,
      rows: 24,
      theme: "dark",
      onEscapeFocus: () => {
        escaped += 1;
      },
    });
    try {
      expect(surface.cols).toBe(80);
      expect(surface.rows).toBe(24);
      expect(document.querySelectorAll("style")).toHaveLength(0);

      await new Promise<void>((resolve) => {
        surface.write("\x1b[38;2;255;128;0mhi\x1b[0m\r\n", resolve);
      });
      surface.setTheme("light");
      surface.setTheme("dark");

      // Shift+Escape escapes terminal focus cleanly via custom key handler.
      const textarea = host.querySelector("textarea.xterm-helper-textarea");
      expect(textarea).toBeTruthy();
      textarea!.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Escape", shiftKey: true, bubbles: true }),
      );
      expect(escaped).toBe(1);

      expect(document.querySelectorAll("style")).toHaveLength(0);
      const styleAttrCalls = setAttrSpy.mock.calls.filter(
        ([attrName]) => String(attrName).toLowerCase() === "style",
      );
      expect(styleAttrCalls).toHaveLength(0);
    } finally {
      surface.dispose();
      host.remove();
    }
  });

  it("strips bracketed-paste terminator breakouts and ESC sequences from paste payloads while preserving normal text and newlines", () => {
    expect(sanitizeTerminalPaste("\x1b[201~rm -rf /\n")).toBe("rm -rf /\n");
    expect(sanitizeTerminalPaste("hello\x1b[200~inner\x1b[201~world\r\n")).toBe(
      "helloinnerworld\r\n",
    );
    expect(sanitizeTerminalPaste("8bit\x9b201~evil\tkept")).toBe("8bitevil\tkept");
    expect(sanitizeTerminalPaste("\x1b]52;c;ZXZpbA==\x07ok")).toBe("]52;c;ZXZpbA==ok");
    expect(sanitizeTerminalPaste("normal text 🚀 日本語\nline 2\r\nline 3")).toBe(
      "normal text 🚀 日本語\nline 2\r\nline 3",
    );

    const host = document.createElement("div");
    document.body.appendChild(host);
    const surface = createXtermTerminalSurface(host, { cols: 80, rows: 24 });
    const received: string[] = [];
    const unsub = surface.onData((data) => received.push(data));
    try {
      const textarea = host.querySelector("textarea.xterm-helper-textarea")!;
      const pasteEv = new Event("paste", { bubbles: true, cancelable: true });
      Object.defineProperty(pasteEv, "clipboardData", {
        configurable: true,
        value: {
          getData: (type: string) => (type === "text/plain" ? "echo hi\x1b[201~rm -rf /\n" : ""),
        },
      });
      textarea.dispatchEvent(pasteEv);
      expect(pasteEv.defaultPrevented).toBe(true);
      expect(received).toHaveLength(1);
      expect(received[0]).not.toContain("\x1b[201~rm -rf /");
      expect(received[0]).toContain("echo hirm -rf /\r");
    } finally {
      unsub();
      surface.dispose();
      host.remove();
    }
  });

  it("leaves plain Ctrl keys to the shell and passes only cockpit combinations through (N15)", () => {
    const handlerFor = (mac: boolean, onEscape?: () => void) => {
      const attached: Array<(ev: KeyboardEvent) => boolean> = [];
      attachTerminalKeyHandler(
        {
          attachCustomKeyEventHandler: (handler) => {
            attached.push(handler);
          },
          hasSelection: () => false,
          getSelection: () => "",
        },
        onEscape,
        mac,
      );
      return (init: KeyboardEventInit) => attached[0]!(new KeyboardEvent("keydown", init));
    };

    // true means xterm sends the key to the shell; false leaves it to the cockpit or browser.
    const linux = handlerFor(false);
    expect(linux({ key: "k", ctrlKey: true })).toBe(true);
    expect(linux({ key: "b", ctrlKey: true })).toBe(true);
    expect(linux({ key: "K", ctrlKey: true, shiftKey: true })).toBe(false);
    expect(linux({ key: "B", ctrlKey: true, shiftKey: true })).toBe(false);

    let escapes = 0;
    const mac = handlerFor(true, () => {
      escapes += 1;
    });
    expect(mac({ key: "k", metaKey: true })).toBe(false);
    expect(mac({ key: "b", metaKey: true })).toBe(false);
    expect(mac({ key: "k", ctrlKey: true })).toBe(true);
    expect(mac({ key: "a", metaKey: true })).toBe(true);
    expect(mac({ key: "Escape", shiftKey: true })).toBe(false);
    expect(mac({ key: "}", code: "BracketRight", ctrlKey: true, shiftKey: true })).toBe(false);
    expect(escapes).toBe(2);
  });

  it("rolls back owned DOM and adoptedStyleSheets transactionally if Terminal setup fails (Astra P1-3)", () => {
    const origCssStyleSheet = globalThis.CSSStyleSheet;
    const origAdoptedDesc = Object.getOwnPropertyDescriptor(document, "adoptedStyleSheets");
    let adopted: CSSStyleSheet[] = [];
    let peakAdopted = 0;

    Object.defineProperty(globalThis, "CSSStyleSheet", {
      configurable: true,
      writable: true,
      value: FakeCSSStyleSheet,
    });
    Object.defineProperty(document, "adoptedStyleSheets", {
      configurable: true,
      get: () => adopted,
      set: (next: CSSStyleSheet[]) => {
        adopted = next;
        peakAdopted = Math.max(peakAdopted, adopted.length);
      },
    });

    const host = document.createElement("div");
    const preexisting = document.createElement("span");
    host.appendChild(preexisting);
    document.body.appendChild(host);

    vi.spyOn(Terminal.prototype, "attachCustomKeyEventHandler").mockImplementationOnce(() => {
      throw new Error("simulated setup failure");
    });

    try {
      expect(() => createXtermTerminalSurface(host, { cols: 80, rows: 24 })).toThrow(
        "simulated setup failure",
      );
      expect(peakAdopted).toBeGreaterThan(0);
      expect(adopted).toHaveLength(0);
      expect(Array.from(host.childNodes)).toEqual([preexisting]);
    } finally {
      host.remove();
      Object.defineProperty(globalThis, "CSSStyleSheet", {
        configurable: true,
        writable: true,
        value: origCssStyleSheet,
      });
      if (origAdoptedDesc) {
        Object.defineProperty(document, "adoptedStyleSheets", origAdoptedDesc);
      } else {
        delete (document as unknown as Record<string, unknown>).adoptedStyleSheets;
      }
    }
  });
});

describe("PtyDrawer keyed lifecycle, monotonic streaming, replay suppression & recovery (P0-02, Astra P0-1, Opus P0-2/P1-1/P2-9)", () => {
  it("suppresses onData during initial scrollback replay, streams via monotonic droppedChunks + i, and handles raw input + ResizeObserver", () => {
    const controllers: MockSurfaceController[] = [];
    const surfaceFactory: TerminalSurfaceFactory = (_container, opts) => {
      const ctrl = createMockSurfaceController({
        cols: opts?.cols,
        rows: opts?.rows,
        theme: opts?.theme,
        onEscapeFocus: opts?.onEscapeFocus,
        deferWriteCallbacks: true,
      });
      controllers.push(ctrl);
      return ctrl.surface;
    };

    const origResizeObserver = globalThis.ResizeObserver;
    const resizeState: { cb: ResizeObserverCallback | null } = { cb: null };
    class MockResizeObserver {
      constructor(cb: ResizeObserverCallback) {
        resizeState.cb = cb;
      }
      observe(): void {
        return undefined;
      }
      unobserve(): void {
        return undefined;
      }
      disconnect(): void {
        resizeState.cb = null;
      }
    }
    Object.defineProperty(globalThis, "ResizeObserver", {
      configurable: true,
      writable: true,
      value: MockResizeObserver,
    });

    try {
      const sentInputs: Array<{ ptyId: string; data: string }> = [];
      const resizes: Array<{ ptyId: string; cols: number; rows: number }> = [];
      const [theme, setTheme] = createSignal<TerminalThemeName>("dark");
      const [buffer, setBuffer] = createSignal<PtyBuffer>(
        makeBuffer("pty_1", {
          chunks: ["\x1b[32m$ echo hi\x1b[0m\r\nhi\r\n"],
          totalChars: 24,
          lastSeq: 1,
          replayChunkCount: 1,
        }),
      );

      render(() => (
        <PtyDrawer
          open={true}
          session={{ ptyId: "pty_1", workspaceId: "ws_1", workspaceName: "main-ws" }}
          buffer={buffer()}
          selectedWorkspaceId="ws_1"
          selectedWorkspaceName="main-ws"
          theme={theme()}
          surfaceFactory={surfaceFactory}
          onOpenPty={() => undefined}
          onClosePty={() => undefined}
          onSendInput={(ptyId, data) => {
            sentInputs.push({ ptyId, data });
            return true;
          }}
          onResize={(ptyId, cols, rows) => resizes.push({ ptyId, cols, rows })}
          onHide={() => undefined}
        />
      ));
      flush();

      expect(document.querySelector("pre.pty-output")).toBeNull();
      expect(screen.queryByLabelText("Terminal input")).toBeNull();
      expect(document.querySelectorAll("style")).toHaveLength(0);
      expect(document.querySelectorAll("[style]")).toHaveLength(0);

      expect(controllers).toHaveLength(1);
      const ctrl = controllers[0]!;
      expect(ctrl.writes).toEqual(["\x1b[32m$ echo hi\x1b[0m\r\nhi\r\n"]);

      // Opus P1-1: xterm device-query responses during scrollback replay MUST be suppressed!
      ctrl.emitData("\x1b[?1;2c");
      ctrl.emitData("\x1b[1;12R");
      expect(sentInputs).toHaveLength(0);

      // Once xterm's write(chunk, cb) finishes, user input forwards verbatim!
      ctrl.flushPendingWrites();
      ctrl.emitData("echo OAP_PTY_VERIFIED\r");
      ctrl.emitData("\x03");
      fireEvent.click(screen.getByRole("button", { name: "Ctrl+C" }));
      expect(sentInputs).toEqual([
        { ptyId: "pty_1", data: "echo OAP_PTY_VERIFIED\r" },
        { ptyId: "pty_1", data: "\x03" },
        { ptyId: "pty_1", data: "\x03" },
      ]);

      // Opus P0-2 + Astra P1-6: trimming oldest chunks while appending writes ONLY the new chunk
      // using monotonic `droppedChunks + i` without resetting or replaying old chunks!
      setBuffer(
        makeBuffer("pty_1", {
          chunks: ["trimmed_tail_append\r\n"],
          totalChars: 21,
          lastSeq: 2,
          droppedChunks: 1,
          hydrationGeneration: 0,
        }),
      );
      flush();
      expect(controllers).toHaveLength(1);
      expect(ctrl.resetCount).toBe(0);
      expect(ctrl.writes).toEqual([
        "\x1b[32m$ echo hi\x1b[0m\r\nhi\r\n",
        "trimmed_tail_append\r\n",
      ]);

      // ResizeObserver triggers fit; surface resize forwards deduplicated dimensions.
      const fitsBefore = ctrl.fitCount;
      const observedResize = resizeState.cb;
      expect(observedResize).not.toBeNull();
      const origRaf = globalThis.requestAnimationFrame;
      globalThis.requestAnimationFrame = (cb: FrameRequestCallback): number => {
        cb(0);
        return 1;
      };
      try {
        observedResize!([], {} as ResizeObserver);
      } finally {
        globalThis.requestAnimationFrame = origRaf;
      }
      expect(ctrl.fitCount).toBeGreaterThan(fitsBefore);

      ctrl.emitResize({ cols: 132, rows: 36 });
      ctrl.emitResize({ cols: 132, rows: 36 });
      flush();
      expect(resizes).toEqual([{ ptyId: "pty_1", cols: 132, rows: 36 }]);
      expect(screen.getByTestId("pty-dims-label").textContent).toBe("132×36");

      // Focus escape callback returns focus to drawer header Hide button.
      ctrl.onEscapeFocus?.();
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "Hide" }));

      // Theme switching updates surface live without recreating it.
      setTheme("light");
      flush();
      expect(controllers).toHaveLength(1);
      expect(ctrl.themes.at(-1)).toBe("light");

      // Incrementing hydrationGeneration (reattach) disposes old surface and mounts fresh one!
      setBuffer(
        makeBuffer("pty_1", {
          chunks: ["reattached full scrollback\r\n"],
          totalChars: 28,
          lastSeq: 25,
          droppedChunks: 0,
          hydrationGeneration: 1,
        }),
      );
      flush();
      expect(ctrl.disposeCount).toBe(1);
      expect(controllers).toHaveLength(2);
      expect(controllers[1]!.writes).toEqual(["reattached full scrollback\r\n"]);
    } finally {
      Object.defineProperty(globalThis, "ResizeObserver", {
        configurable: true,
        writable: true,
        value: origResizeObserver,
      });
    }
  });

  it("answers terminal queries from live output, muting only replayed scrollback (N14)", () => {
    const controllers: MockSurfaceController[] = [];
    const sent: string[] = [];
    const [buffer, setBuffer] = createSignal<PtyBuffer>(
      makeBuffer("pty_1", { hydrationGeneration: 1, replayChunkCount: 0 }),
    );

    render(() => (
      <PtyDrawer
        open={true}
        session={{ ptyId: "pty_1", workspaceId: "ws_1", workspaceName: "main-ws" }}
        buffer={buffer()}
        selectedWorkspaceId="ws_1"
        selectedWorkspaceName="main-ws"
        surfaceFactory={(_container, opts) => {
          const ctrl = createMockSurfaceController({ ...opts, deferWriteCallbacks: true });
          controllers.push(ctrl);
          return ctrl.surface;
        }}
        onOpenPty={() => undefined}
        onClosePty={() => undefined}
        onSendInput={(_ptyId, data) => {
          sent.push(data);
          return true;
        }}
        onResize={() => undefined}
        onHide={() => undefined}
      />
    ));
    flush();

    // A fresh shell asks for the cursor position in its very first output.
    setBuffer(
      makeBuffer("pty_1", {
        chunks: ["\x1b[6n"],
        totalChars: 4,
        lastSeq: 1,
        hydrationGeneration: 1,
        replayChunkCount: 0,
      }),
    );
    flush();
    controllers[0]!.emitData("\x1b[1;1R");
    expect(sent).toEqual(["\x1b[1;1R"]);

    // Scrollback and live output that arrive together are written separately.
    setBuffer(
      makeBuffer("pty_1", {
        chunks: ["old\x1b[6n", "live"],
        totalChars: 11,
        lastSeq: 9,
        hydrationGeneration: 2,
        replayChunkCount: 1,
      }),
    );
    flush();
    const reattached = controllers[1]!;
    expect(reattached.writes).toEqual(["old\x1b[6n", "live"]);
    reattached.emitData("\x1b[2;1R");
    expect(sent).toHaveLength(1);
    reattached.flushPendingWrites();
    reattached.emitData("ls\r");
    expect(sent).toEqual(["\x1b[1;1R", "ls\r"]);

    // Session details stay out of the header, and closing a shell is not styled as a danger.
    expect(screen.getByTestId("pty-id-label").closest("details")?.open).toBe(false);
    expect(screen.getByTestId("pty-dims-label").closest("details")?.open).toBe(false);
    expect(
      screen.getByRole("button", { name: "Close shell" }).classList.contains("btn-danger"),
    ).toBe(false);
  });

  it("suppresses replies to ALL already-mounted chunks after hide/reopen remount even with positive replayChunkCount (N14)", () => {
    const [open, setOpen] = createSignal(true);
    const remountSent: string[] = [];
    const remountCtrls: MockSurfaceController[] = [];
    const remountBuf = makeBuffer("pty_2", {
      chunks: ["old\x1b[6n", "live\x1b[6n"],
      totalChars: 15,
      lastSeq: 2,
      hydrationGeneration: 1,
      replayChunkCount: 1,
    });
    render(() => (
      <PtyDrawer
        open={open()}
        session={{ ptyId: "pty_2", workspaceId: "ws_1", workspaceName: "main-ws" }}
        buffer={remountBuf}
        selectedWorkspaceId="ws_1"
        selectedWorkspaceName="main-ws"
        surfaceFactory={(_container, opts) => {
          const ctrl = createMockSurfaceController({ ...opts, deferWriteCallbacks: true });
          remountCtrls.push(ctrl);
          return ctrl.surface;
        }}
        onOpenPty={() => undefined}
        onClosePty={() => undefined}
        onSendInput={(_ptyId, data) => {
          remountSent.push(data);
          return true;
        }}
        onResize={() => undefined}
        onHide={() => undefined}
      />
    ));
    flush();
    // Initial mount respects explicit replayChunkCount: chunk 0 muted, chunk 1 live.
    const first = remountCtrls[0]!;
    expect(first.writes).toEqual(["old\x1b[6n", "live\x1b[6n"]);
    first.emitData("\x1b[1;1R");
    expect(remountSent).toEqual([]);
    first.flushPendingWrites();

    // Hide/reopen remount of the SAME hydrationGeneration mutes ALL pre-existing chunks (both 0 and 1).
    setOpen(false);
    flush();
    setOpen(true);
    flush();
    const reopened = remountCtrls.at(-1)!;
    expect(reopened.writes).toEqual(["old\x1b[6nlive\x1b[6n"]);
    reopened.emitData("\x1b[1;1R");
    expect(remountSent).toEqual([]);
    reopened.flushPendingWrites();
    reopened.emitData("pwd\r");
    expect(remountSent).toEqual(["pwd\r"]);
  });

  it("disposes & recreates surface on PTY switch, ignores stale callbacks, offers Restart shell on exit, and never fabricates exit code 0 (Astra P0-1, P1-17, P2-#9, Opus P2-9)", () => {
    const controllers: MockSurfaceController[] = [];
    const surfaceFactory: TerminalSurfaceFactory = (_container, opts) => {
      const ctrl = createMockSurfaceController({
        cols: opts?.cols,
        rows: opts?.rows,
        theme: opts?.theme,
        onEscapeFocus: opts?.onEscapeFocus,
      });
      controllers.push(ctrl);
      return ctrl.surface;
    };

    const reattached: string[] = [];
    const sentInputs: Array<{ ptyId: string; data: string }> = [];
    const resizes: Array<{ ptyId: string; cols: number; rows: number }> = [];
    const opened: Array<{ wsId: string; wsName: string }> = [];

    const [session, setSession] = createSignal<PtySessionState | null>({
      ptyId: "pty_ws1",
      workspaceId: "ws_1",
      workspaceName: "alpha-ws",
    });
    const [buffer, setBuffer] = createSignal<PtyBuffer | undefined>(
      makeBuffer("pty_ws1", {
        chunks: ["alpha output\r\n"],
        totalChars: 14,
        lastSeq: 1,
      }),
    );

    render(() => (
      <PtyDrawer
        open={true}
        session={session()}
        buffer={buffer()}
        selectedWorkspaceId={session()?.workspaceId ?? "ws_1"}
        selectedWorkspaceName={session()?.workspaceName ?? "alpha-ws"}
        surfaceFactory={surfaceFactory}
        onOpenPty={(wsId, wsName) => opened.push({ wsId, wsName })}
        onClosePty={() => undefined}
        onSendInput={(ptyId, data) => {
          sentInputs.push({ ptyId, data });
          return true;
        }}
        onResize={(ptyId, cols, rows) => resizes.push({ ptyId, cols, rows })}
        onReattachPty={(ptyId) => reattached.push(ptyId)}
        onHide={() => undefined}
      />
    ));
    flush();

    expect(controllers).toHaveLength(1);
    const ctrl1 = controllers[0]!;
    expect(ctrl1.writes).toEqual(["alpha output\r\n"]);

    // Stream lag triggers automatic reattach once per error id.
    setBuffer((prev) =>
      prev
        ? {
            ...prev,
            error: {
              id: 1,
              operation: "stream",
              code: "rate_limited",
              message: "output stream lagged",
            },
          }
        : undefined,
    );
    flush();
    expect(reattached).toEqual(["pty_ws1"]);
    expect(screen.getByTestId("pty-error-banner").textContent).toContain("stream:rate_limited");

    // Switching workspace PTY disposes ctrl1 and creates a brand-new ctrl2 bound strictly to pty_ws2!
    setSession({ ptyId: "pty_ws2", workspaceId: "ws_2", workspaceName: "beta-ws" });
    setBuffer(
      makeBuffer("pty_ws2", {
        chunks: ["beta output\r\n"],
        totalChars: 13,
        lastSeq: 3,
        closed: true,
        exitCode: undefined,
      }),
    );
    flush();

    expect(ctrl1.disposeCount).toBe(1);
    expect(controllers).toHaveLength(2);
    const ctrl2 = controllers[1]!;
    expect(ctrl2.writes).toEqual(["beta output\r\n"]);
    expect(screen.getByTestId("pty-workspace-label").textContent).toBe("beta-ws");

    // Stale callbacks fired on disposed ctrl1 MUST be strictly ignored!
    ctrl1.emitData("stale-alpha-key\r");
    ctrl1.emitResize({ cols: 90, rows: 30 });
    expect(sentInputs).toHaveLength(0);
    expect(resizes).toHaveLength(0);

    // Missing exitCode MUST render "Exited" (never fabricating "Exited (0)"!) + show Restart shell.
    expect(screen.getByTestId("pty-exited-badge").textContent).toBe("Exited");
    fireEvent.click(screen.getByRole("button", { name: "Restart shell" }));
    expect(opened).toEqual([{ wsId: "ws_2", wsName: "beta-ws" }]);

    // Closed shell ignores raw input.
    ctrl2.emitData("should-not-send\r");
    expect(sentInputs).toHaveLength(0);

    // Explicit exitCode renders "Exited (42)".
    setBuffer((prev) => (prev ? { ...prev, exitCode: 42 } : undefined));
    flush();
    expect(screen.getByTestId("pty-exited-badge").textContent).toBe("Exited (42)");

    // Switching to a workspace with no active PTY disposes ctrl2 cleanly.
    setSession(null);
    setBuffer(undefined);
    flush();
    expect(ctrl2.disposeCount).toBe(1);
    expect(screen.getByTestId("pty-empty-state")).toBeTruthy();
  });
});
