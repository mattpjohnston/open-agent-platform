import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { formatModShortcut, isMacPlatform } from "../src/components/CockpitChrome";
import type {
  ApprovalRequest,
  ClientFrame,
  Project,
  ServerFrame,
  Thread,
  Workspace,
} from "../src/generated/protocol";
import { OapConnection, type WebSocketLike } from "../src/runtime/connection";
import { createCockpitStore } from "../src/runtime/store";

const PROJECT: Project = {
  id: "proj_1",
  name: "open-agent-platform",
  root_path: "/repos/oap",
  default_branch: "main",
  default_trust_mode: "native_local",
  default_harness: "claude",
  created_at_ms: 1000,
  updated_at_ms: 1000,
};

const WORKSPACE: Workspace = {
  id: "ws_1",
  project_id: "proj_1",
  name: "v2",
  kind: "local_dir",
  trust_mode: "native_local",
  path: "/repos/oap",
  branch: "main",
  archived: false,
  created_at_ms: 1000,
  updated_at_ms: 1000,
};

function makeThread(id: string, title: string, overrides?: Partial<Thread>): Thread {
  return {
    id,
    project_id: "proj_1",
    workspace_id: "ws_1",
    title,
    harness: "claude",
    trust_mode: "native_local",
    status: "ready",
    section: "active",
    interaction_mode: "build",
    activity_verbosity: "hide_successful",
    pinned: false,
    settled: false,
    archived: false,
    snoozed: false,
    woke: false,
    has_pending_approval: false,
    has_unseen_completion: false,
    has_unseen_failure: false,
    latest_turn_quiet: false,
    turn_count: 1,
    queue: [],
    created_at_ms: 1000,
    updated_at_ms: 2000,
    ...overrides,
  };
}

function createHarness() {
  const sent: ClientFrame[] = [];
  let activeWs: {
    emitOpen: () => void;
    emitServerFrame: (frame: ServerFrame) => void;
  } | null = null;

  const store = createCockpitStore();
  const connection = new OapConnection({
    url: "ws://127.0.0.1:47319/ws",
    socketFactory: () => {
      const ws: WebSocketLike & {
        emitOpen: () => void;
        emitServerFrame: (frame: ServerFrame) => void;
      } = {
        readyState: 0,
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        send(data: string) {
          sent.push(JSON.parse(data) as ClientFrame);
        },
        close() {
          (ws as { readyState: number }).readyState = 3;
        },
        emitOpen() {
          (ws as { readyState: number }).readyState = 1;
          ws.onopen?.(new Event("open"));
        },
        emitServerFrame(frame: ServerFrame) {
          ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
        },
      };
      activeWs = ws;
      return ws;
    },
    onStateChange: (next) => store.setConnectionState(next),
    onSnapshot: (frame) => store.applySnapshot(frame),
    onEventBatch: (events) => store.applyEventBatch(events),
    onPtyOutput: (frame) => store.appendPtyOutput(frame),
    onPtyError: (frame) => store.recordPtyError(frame),
    onCommandOutput: (frame) => store.appendCommandOutput(frame),
  });

  const emitConnectedSnapshot = (
    projects: Project[],
    workspaces: Workspace[],
    threads: Thread[],
    approvals: ApprovalRequest[] = [],
  ) => {
    activeWs!.emitOpen();
    activeWs!.emitServerFrame({
      type: "connected",
      version: "2.0.0",
      event_log_id: "log_shell",
      latest_seq: 1,
      server_time_ms: 1000,
    });
    activeWs!.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_shell",
      latest_seq: 1,
      projects,
      workspaces,
      threads,
      approvals,
    });
    flush();
  };

  return { store, connection, sent, getWs: () => activeWs!, emitConnectedSnapshot };
}

function mockMatchMedia(predicate: (query: string) => boolean) {
  const listeners = new Map<string, Set<(ev: MediaQueryListEvent) => void>>();
  const original = window.matchMedia;
  Object.defineProperty(window, "matchMedia", {
    configurable: true,
    value: (query: string): MediaQueryList => {
      let set = listeners.get(query);
      if (!set) {
        set = new Set();
        listeners.set(query, set);
      }
      return {
        get matches() {
          return predicate(query);
        },
        media: query,
        onchange: null,
        addListener: (cb: (ev: MediaQueryListEvent) => void) => {
          set!.add(cb);
        },
        removeListener: (cb: (ev: MediaQueryListEvent) => void) => {
          set!.delete(cb);
        },
        addEventListener: (_type: string, cb: EventListenerOrEventListenerObject) => {
          if (typeof cb === "function") {
            set!.add(cb as (ev: MediaQueryListEvent) => void);
          }
        },
        removeEventListener: (_type: string, cb: EventListenerOrEventListenerObject) => {
          if (typeof cb === "function") {
            set!.delete(cb as (ev: MediaQueryListEvent) => void);
          }
        },
        dispatchEvent: () => false,
      } as MediaQueryList;
    },
  });

  return {
    notify(query: string, matches: boolean) {
      const set = listeners.get(query);
      if (!set) {
        return;
      }
      for (const cb of set) {
        cb({ matches, media: query } as MediaQueryListEvent);
      }
    },
    restore() {
      Object.defineProperty(window, "matchMedia", {
        configurable: true,
        value: original,
      });
    },
  };
}

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  window.sessionStorage.clear();
  delete document.documentElement.dataset.theme;
  vi.restoreAllMocks();
});

describe("App shell responsive layout, onboarding, a11y & CSP hygiene", () => {
  it("formats OS-aware modifier shortcut labels cleanly (P2-#5)", () => {
    expect(isMacPlatform({ platform: "MacIntel", userAgent: "" })).toBe(true);
    expect(isMacPlatform({ platform: "Linux x86_64", userAgent: "" })).toBe(false);
    expect(isMacPlatform({ platform: "", userAgent: "Mozilla/5.0 (X11; Linux x86_64)" })).toBe(
      false,
    );
    expect(formatModShortcut("k", true)).toBe("⌘K");
    expect(formatModShortcut("k", false)).toBe("Ctrl+K");
    expect(formatModShortcut("b", true)).toBe("⌘B");
    expect(formatModShortcut("b", false)).toBe("Ctrl+B");
  });

  it("renders empty-state onboarding with <h1> and wires project.register CTA (P1-11)", async () => {
    const h = createHarness();
    h.connection.connect();
    render(() => <App store={h.store} connection={h.connection} />);
    h.emitConnectedSnapshot([], [], []);

    const heading = screen.getByRole("heading", { level: 1, name: "Open Agent Platform" });
    expect(heading).toBeTruthy();
    // Disabled diff pane commit bar is hidden when no project exists.
    expect(screen.queryByRole("button", { name: "Commit" })).toBeNull();
    // Controls for panes that do not exist yet stay hidden (N19).
    for (const name of ["Rail", "Show Diff", "Hide Diff", "Terminal"]) {
      expect(screen.queryByRole("button", { name }), name).toBeNull();
    }
    expect(document.body.textContent).not.toContain("host-owned");
    // Zero inline style attrs or <style> tags (strict CSP style-src 'self').
    expect(document.querySelectorAll("style")).toHaveLength(0);
    expect(document.querySelectorAll("[style]")).toHaveLength(0);

    const pathInput = screen.getByLabelText("Repository or directory path") as HTMLInputElement;
    const nameInput = screen.getByLabelText("Display name (optional)") as HTMLInputElement;
    const submitBtn = screen.getByRole("button", { name: "Register project" }) as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(true);

    fireEvent.input(pathInput, { target: { value: "/repos/new-app" } });
    fireEvent.input(nameInput, { target: { value: "New App" } });
    flush();
    expect(submitBtn.disabled).toBe(false);

    // First attempt returns RPC error -> surfaces alert and preserves user inputs.
    fireEvent.click(submitBtn);
    flush();
    const firstRpc = [...h.sent]
      .reverse()
      .find(
        (f): f is Extract<ClientFrame, { type: "rpc" }> =>
          f.type === "rpc" && f.method === "project.register",
      )!;
    expect(firstRpc).toBeTruthy();
    expect(firstRpc.params).toMatchObject({ root_path: "/repos/new-app", name: "New App" });

    h.getWs().emitServerFrame({
      type: "rpc_error",
      id: firstRpc.id,
      code: "not_found",
      message: "directory does not exist",
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.getByTestId("onboarding-error").textContent).toContain(
      "directory does not exist",
    );
    expect(pathInput.value).toBe("/repos/new-app");

    // Second attempt succeeds -> transitions into populated cockpit with TopBar <h1>!
    fireEvent.click(submitBtn);
    flush();
    const secondRpc = [...h.sent]
      .reverse()
      .find(
        (f): f is Extract<ClientFrame, { type: "rpc" }> =>
          f.type === "rpc" && f.method === "project.register",
      )!;
    h.getWs().emitServerFrame({
      type: "rpc_result",
      id: secondRpc.id,
      result: {
        project: { ...PROJECT, id: "proj_new", name: "New App", root_path: "/repos/new-app" },
        default_workspace: {
          ...WORKSPACE,
          id: "ws_new",
          project_id: "proj_new",
          name: "new-app",
          path: "/repos/new-app",
        },
        already_registered: false,
      },
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.queryByTestId("onboarding-error")).toBeNull();
    expect(screen.getByText("New App")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Rail" }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole("button", { name: "Terminal" }).length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { level: 1, name: "Open Agent Platform" })).toBeTruthy();

    h.connection.dispose();
  });

  it("routes notices to the diff pane by source, not by wording (N17)", () => {
    const h = createHarness();
    h.connection.connect();
    render(() => <App store={h.store} connection={h.connection} />);
    h.emitConnectedSnapshot([PROJECT], [WORKSPACE], [makeThread("thr_1", "Notices")]);

    h.store.setThreadNotice("thr_1", { kind: "info", source: "git", text: "All saved." });
    flush();
    expect(screen.getByTestId("diff-notice-banner").textContent).toContain("All saved.");

    h.store.setThreadNotice("thr_1", { kind: "info", text: "Committed to the new plan." });
    flush();
    expect(screen.queryByTestId("diff-notice-banner")).toBeNull();
    expect(screen.getByText("Committed to the new plan.")).toBeTruthy();

    h.connection.dispose();
  });

  it("leaves Ctrl+K and Ctrl+B to a focused terminal and accepts Ctrl+Shift instead (N15)", () => {
    const h = createHarness();
    h.connection.connect();
    render(() => <App store={h.store} connection={h.connection} />);
    h.emitConnectedSnapshot([PROJECT], [WORKSPACE], [makeThread("thr_1", "Shell keys")]);

    const terminal = document.createElement("div");
    terminal.className = "pty-terminal-host";
    document.body.appendChild(terminal);
    const press = (key: string, shiftKey: boolean): KeyboardEvent => {
      const ev = new KeyboardEvent("keydown", {
        key,
        shiftKey,
        ctrlKey: true,
        bubbles: true,
        cancelable: true,
      });
      terminal.dispatchEvent(ev);
      flush();
      return ev;
    };
    try {
      for (const key of ["k", "b", "1"]) {
        expect(press(key, false).defaultPrevented, key).toBe(false);
      }
      expect(screen.queryByRole("dialog", { name: "Command palette" })).toBeNull();
      expect(press("B", true).defaultPrevented).toBe(true);
      expect(press("K", true).defaultPrevented).toBe(true);
      expect(screen.getByRole("dialog", { name: "Command palette" })).toBeTruthy();
    } finally {
      terminal.remove();
      h.connection.dispose();
    }
  });

  it("atomically switches phone mobileTab from diff to thread when hiding Diff (P0-04)", () => {
    const h = createHarness();
    h.connection.connect();
    render(() => <App store={h.store} connection={h.connection} />);
    h.emitConnectedSnapshot([PROJECT], [WORKSPACE], [makeThread("thr_1", "Phone thread")]);

    const main = document.querySelector("main.cockpit-main")!;
    expect(main.getAttribute("data-mobile-tab")).toBe("thread");

    // Switch mobile view to Diff.
    fireEvent.click(screen.getByRole("button", { name: "Diff" }));
    flush();
    expect(main.getAttribute("data-mobile-tab")).toBe("diff");
    expect(document.querySelector("section.diff-pane")).toBeTruthy();

    // Hide Diff via TopBar -> mobileTab atomically falls back to thread (never blank screen).
    fireEvent.click(screen.getByRole("button", { name: "Hide Diff" }));
    flush();
    expect(document.querySelector("section.diff-pane")).toBeNull();
    expect(main.getAttribute("data-mobile-tab")).toBe("thread");

    // Re-open Diff via MobileTabBar, then hide Diff via CommandPalette -> also falls back to thread.
    fireEvent.click(screen.getByRole("button", { name: "Diff" }));
    flush();
    expect(main.getAttribute("data-mobile-tab")).toBe("diff");
    expect(document.querySelector("section.diff-pane")).toBeTruthy();

    window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true }));
    flush();
    const search = screen.getByRole("combobox", { name: "Filter commands and threads" });
    fireEvent.input(search, { target: { value: "Hide diff pane" } });
    flush();
    fireEvent.keyDown(search, { key: "Enter" });
    flush();

    expect(document.querySelector("section.diff-pane")).toBeNull();
    expect(main.getAttribute("data-mobile-tab")).toBe("thread");

    h.connection.dispose();
  });

  it("collapses desktop rail via Mod+B and Rail button, and closes tablet drawer via Esc & scrim (P1-06)", () => {
    // jsdom 31 defaults innerWidth to 1024px (which matches tablet breakpoint 768..1120px),
    // so drive desktop vs tablet media queries explicitly to verify both breakpoints.
    let viewport: "desktop" | "tablet" = "desktop";
    const mm = mockMatchMedia((query) => {
      if (viewport === "tablet") {
        return query.includes("min-width: 720px") && query.includes("max-width: 1199px");
      }
      return false;
    });

    try {
      const h = createHarness();
      h.connection.connect();
      render(() => <App store={h.store} connection={h.connection} />);
      h.emitConnectedSnapshot([PROJECT], [WORKSPACE], [makeThread("thr_1", "Desktop thread")]);

      const main = document.querySelector("main.cockpit-main")!;
      const railBtn = screen.getAllByRole("button", { name: "Rail" })[0]!;
      expect(main.classList.contains("rail-collapsed")).toBe(false);
      expect(railBtn.getAttribute("aria-expanded")).toBe("true");

      // Desktop Rail button collapses rail.
      fireEvent.click(railBtn);
      flush();
      expect(main.classList.contains("rail-collapsed")).toBe(true);
      expect(railBtn.getAttribute("aria-expanded")).toBe("false");

      // Mod+B expands rail again.
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "b", ctrlKey: true }));
      flush();
      expect(main.classList.contains("rail-collapsed")).toBe(false);
      expect(railBtn.getAttribute("aria-expanded")).toBe("true");

      // Switch to tablet viewport -> Rail opens slide-over drawer with scrim + Esc close.
      viewport = "tablet";
      mm.notify("(min-width: 720px) and (max-width: 1199px)", true);
      flush();
      expect(railBtn.getAttribute("aria-expanded")).toBe("false");

      railBtn.focus();
      fireEvent.click(railBtn);
      flush();
      const rail = document.querySelector("aside.rail-pane")!;
      expect(rail.classList.contains("drawer-open")).toBe(true);
      expect(railBtn.getAttribute("aria-expanded")).toBe("true");
      expect(screen.getByTestId("rail-scrim")).toBeTruthy();
      expect(rail.contains(document.activeElement)).toBe(true);

      // Escape closes drawer and restores focus to Rail button.
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
      flush();
      expect(rail.classList.contains("drawer-open")).toBe(false);
      expect(screen.queryByTestId("rail-scrim")).toBeNull();
      expect(document.activeElement).toBe(railBtn);

      // Reopen and close via backdrop scrim click.
      fireEvent.click(railBtn);
      flush();
      fireEvent.click(screen.getByTestId("rail-scrim"));
      flush();
      expect(rail.classList.contains("drawer-open")).toBe(false);

      h.connection.dispose();
    } finally {
      mm.restore();
    }
  });

  it("surfaces offline/reconnecting status, excludes archived threads, propagates live OS theme, and supports Alt+A + Esc Esc", () => {
    let prefersLight = false;
    const mm = mockMatchMedia((query) =>
      query === "(prefers-color-scheme: light)" ? prefersLight : false,
    );

    try {
      const h = createHarness();
      h.connection.connect();
      render(() => <App store={h.store} connection={h.connection} />);
      h.emitConnectedSnapshot(
        [PROJECT],
        [WORKSPACE],
        [
          makeThread("thr_live", "Active thread", {
            status: "working",
            has_pending_approval: true,
            updated_at_ms: 5000,
          }),
          makeThread("thr_arch", "Archived thread", { archived: true, updated_at_ms: 6000 }),
        ],
        [
          {
            id: "apr_focus",
            thread_id: "thr_live",
            kind: "command",
            status: "pending",
            title: "Run tests",
            summary: "Run test suite",
            created_at_ms: 5000,
          },
        ],
      );

      // Archived thread is excluded from rail and palette.
      expect(document.querySelector('[data-thread-id="thr_live"]')).toBeTruthy();
      expect(document.querySelector('[data-thread-id="thr_arch"]')).toBeNull();
      expect(screen.getByTestId("rail-archived-count").textContent).toContain("1 archived");

      // Alt+A moves focus to the first pending approval card (Opus P1-3).
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "a", altKey: true }));
      flush();
      const card = document.querySelector<HTMLElement>('[data-approval-card="true"]')!;
      expect(document.activeElement).toBe(card);

      // Global Esc Esc outside inputs interrupts the active turn (Opus P2-11).
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
      flush();
      expect(h.sent.some((f) => f.type === "rpc" && f.method === "thread.interrupt")).toBe(true);

      // Live OS prefers-color-scheme change propagates without manual toggle (Opus P2-13).
      expect(screen.getByRole("button", { name: "Switch to light theme" })).toBeTruthy();
      prefersLight = true;
      mm.notify("(prefers-color-scheme: light)", true);
      flush();
      expect(screen.getByRole("button", { name: "Switch to dark theme" })).toBeTruthy();

      // Offline and reconnecting propagate clearly to TopBar and WorkspaceRail (P1-01).
      h.store.setConnectionState("offline");
      flush();
      expect(document.querySelector('[data-connection-state="offline"]')?.textContent).toBe(
        "Offline",
      );
      expect(screen.getByTestId("rail-connection-banner").textContent).toContain("Offline");

      h.store.setConnectionState("reconnecting");
      flush();
      expect(document.querySelector('[data-connection-state="reconnecting"]')?.textContent).toBe(
        "Reconnecting…",
      );

      // Theme toggle overrides theme explicitly.
      const themeBtn = screen.getByRole("button", { name: /Switch to (light|dark) theme/ });
      fireEvent.click(themeBtn);
      flush();
      expect(["light", "dark"]).toContain(document.documentElement.dataset.theme);

      // Hotkeys modal opens via ? button, traps focus, and closes on Esc.
      const hotkeysBtn = screen.getByRole("button", { name: "Keyboard shortcuts" });
      hotkeysBtn.focus();
      fireEvent.click(hotkeysBtn);
      flush();
      const dialog = screen.getByRole("dialog", { name: "Keyboard shortcuts" });
      expect(dialog).toBeTruthy();
      fireEvent.keyDown(dialog, { key: "Escape" });
      flush();
      expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).toBeNull();
      expect(document.activeElement).toBe(hotkeysBtn);

      h.connection.dispose();
    } finally {
      mm.restore();
    }
  });
});
