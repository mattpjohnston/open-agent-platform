import { afterEach, describe, expect, it, vi } from "vitest";
import type { ClientFrame, SequencedEvent, ServerFrame } from "../src/generated/protocol";
import {
  checkAuthStatus,
  exchangeAuthToken,
  extractAndStripBootstrapToken,
  logoutAuth,
} from "../src/runtime/auth";
import {
  OapConnection,
  RpcTransportError,
  isLoopbackUrl,
  type ConnectionState,
  type SnapshotFrame,
  type TurnDeltaFrame,
  type WebSocketLike,
} from "../src/runtime/connection";

class FakeWebSocket implements WebSocketLike {
  readyState = 0;
  readonly url: string;
  readonly sent: ClientFrame[] = [];
  closed = false;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;

  constructor(url: string) {
    this.url = url;
  }

  send(data: string): void {
    this.sent.push(JSON.parse(data) as ClientFrame);
  }

  close(): void {
    this.closed = true;
    this.readyState = 3;
  }

  emitOpen(): void {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
  }

  emitServerFrame(frame: ServerFrame): void {
    this.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
  }

  emitClose(code = 1006): void {
    this.readyState = 3;
    this.onclose?.(new CloseEvent("close", { code }));
  }
}

afterEach(() => {
  vi.useRealTimers();
});

function makeConnected(eventLogId = "log_1", latestSeq = 0): ServerFrame {
  return {
    type: "connected",
    version: "2.0.0",
    event_log_id: eventLogId,
    latest_seq: latestSeq,
    server_time_ms: 1_000,
  };
}

function makeSnapshot(eventLogId = "log_1", latestSeq = 0): SnapshotFrame {
  return {
    type: "snapshot",
    event_log_id: eventLogId,
    latest_seq: latestSeq,
    projects: [],
    workspaces: [],
    threads: [],
    approvals: [],
  };
}

describe("OapConnection runtime supervisor", () => {
  it("gates liveness on ServerFrame::connected and coalesces events in 10ms micro-batches", async () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const states: ConnectionState[] = [];
    const batches: Array<readonly SequencedEvent[]> = [];

    const conn = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onStateChange: (st) => states.push(st),
      onEventBatch: (ev) => batches.push(ev),
    });

    conn.connect();
    const ws = sockets[0]!;
    ws.emitOpen();

    // Open alone does NOT transition to connected; RPCs are rejected before handshake.
    expect(conn.getState()).toBe("connecting");
    await expect(conn.rpc("system.health", {})).rejects.toBeInstanceOf(RpcTransportError);

    // Receiving `connected` marks live and emits `subscribe`.
    ws.emitServerFrame(makeConnected("log_1", 0));
    expect(conn.getState()).toBe("connected");
    expect(ws.sent[0]).toEqual({ type: "subscribe" });

    // Burst 3 events within < 10ms -> coalesced into a single batch!
    for (const seq of [1, 2, 3]) {
      ws.emitServerFrame({
        type: "event",
        seq,
        event_log_id: "log_1",
        event: {
          kind: "turn.delta",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "msg_1",
          channel: "text",
          delta: `chunk-${seq}`,
        },
      });
    }
    expect(batches).toHaveLength(0);

    vi.advanceTimersByTime(10);
    expect(batches).toHaveLength(1);
    expect(batches[0]).toHaveLength(3);
    expect(conn.getCursor()).toEqual({ lastSeq: 3, eventLogId: "log_1" });
    expect(states).toEqual(["connecting", "connected"]);

    conn.dispose();
  });

  it("resets the 45s stall watchdog on any frame and reconnects after 45s silence", () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const conn = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });

    conn.connect();
    const ws1 = sockets[0]!;
    ws1.emitOpen();
    ws1.emitServerFrame(makeConnected("log_1", 0));

    // Advance 30s, receive a pong frame -> resets the 45s watchdog.
    vi.advanceTimersByTime(30_000);
    ws1.emitServerFrame({ type: "pong", ts_ms: 30_000 });
    vi.advanceTimersByTime(30_000);
    expect(ws1.closed).toBe(false);
    expect(conn.getState()).toBe("connected");

    // 15s more (total 45s since last frame) triggers watchdog teardown & reconnect.
    vi.advanceTimersByTime(15_000);
    expect(ws1.closed).toBe(true);
    expect(conn.getState()).toBe("reconnecting");

    vi.advanceTimersByTime(500);
    expect(sockets).toHaveLength(2);

    conn.dispose();
  });

  it("triggers immediate foreground resync after >= 20s silence on visibilitychange/online", () => {
    vi.useFakeTimers();
    let nowMs = 1_000;
    const sockets: FakeWebSocket[] = [];
    const conn = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      now: () => nowMs,
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });

    conn.connect();
    const ws1 = sockets[0]!;
    ws1.emitOpen();
    ws1.emitServerFrame(makeConnected("log_1", 0));

    // Under 20s silence: visibilitychange keeps healthy socket intact.
    nowMs = 15_000;
    Object.defineProperty(document, "visibilityState", { value: "visible", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
    expect(sockets).toHaveLength(1);

    // At 20s+ silence: visibilitychange immediately replaces socket without waiting for backoff.
    nowMs = 22_000;
    document.dispatchEvent(new Event("visibilitychange"));
    expect(ws1.closed).toBe(true);
    expect(sockets).toHaveLength(2);

    // Online event forces immediate resync.
    window.dispatchEvent(new Event("online"));
    expect(sockets).toHaveLength(3);

    conn.dispose();
  });

  it("recovers via snapshot on (seq, event_log_id) mismatch or sequence gap", () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const snapshots: SnapshotFrame[] = [];
    const batches: Array<readonly SequencedEvent[]> = [];

    const conn = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onSnapshot: (snap) => snapshots.push(snap),
      onEventBatch: (ev) => batches.push(ev),
    });

    conn.connect();
    const ws1 = sockets[0]!;
    ws1.emitOpen();
    ws1.emitServerFrame(makeConnected("log_old", 10));
    ws1.emitServerFrame(makeSnapshot("log_old", 10));
    expect(conn.getCursor()).toEqual({ lastSeq: 10, eventLogId: "log_old" });

    // Sequence gap (10 -> 13) triggers clean snapshot fallback subscribe without cursor.
    ws1.emitServerFrame({
      type: "event",
      seq: 13,
      event_log_id: "log_old",
      event: {
        kind: "turn.delta",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "m1",
        channel: "text",
        delta: "skipped",
      },
    });
    expect(ws1.sent[ws1.sent.length - 1]).toEqual({ type: "subscribe" });
    ws1.emitServerFrame(makeSnapshot("log_old", 13));
    expect(conn.getCursor()).toEqual({ lastSeq: 13, eventLogId: "log_old" });

    // Drop socket & reconnect to a restored DB with a different event_log_id!
    ws1.emitClose(4008);
    vi.advanceTimersByTime(500);
    const ws2 = sockets[1]!;
    ws2.emitOpen();
    ws2.emitServerFrame(makeConnected("log_restored", 4));

    // Reconnect sends dual cursor so server detects epoch mismatch and emits fresh snapshot.
    expect(ws2.sent[0]).toEqual({
      type: "subscribe",
      last_seq: 13,
      event_log_id: "log_old",
    });

    ws2.emitServerFrame(makeSnapshot("log_restored", 4));
    expect(conn.getCursor()).toEqual({ lastSeq: 4, eventLogId: "log_restored" });
    expect(snapshots).toHaveLength(3);
    expect(batches).toHaveLength(0);

    conn.dispose();
  });

  it("never auto-replays in-flight mutations across reconnect", async () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const conn = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });

    conn.connect();
    const ws1 = sockets[0]!;
    ws1.emitOpen();
    ws1.emitServerFrame(makeConnected("log_1", 0));

    const sendPromise = conn.rpc("thread.send", {
      command_id: "cmd_once_1",
      thread_id: "thr_1",
      prompt: "Run deploy check",
    });
    expect(ws1.sent.some((f) => f.type === "rpc" && f.method === "thread.send")).toBe(true);

    // Socket drops before response arrives -> rejects cleanly!
    ws1.emitClose(1006);
    await expect(sendPromise).rejects.toBeInstanceOf(RpcTransportError);

    // Reconnect succeeds -> NEVER re-sends thread.send on the new socket!
    vi.advanceTimersByTime(500);
    const ws2 = sockets[1]!;
    ws2.emitOpen();
    ws2.emitServerFrame(makeConnected("log_1", 0));

    expect(ws2.sent.filter((f) => f.type === "rpc")).toHaveLength(0);
    expect(conn.getPendingRpcCount()).toBe(0);

    conn.dispose();
  });

  it("retains post-snapshot buffered events in ascending seq order and drops stale/mismatched frames (H4)", () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const callOrder: string[] = [];
    const deliveredSeqs: number[] = [];

    const conn = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onSnapshot: (snap) => {
        callOrder.push(`snapshot:${snap.event_log_id}:${snap.latest_seq}`);
      },
      onEventBatch: (evs) => {
        callOrder.push(`batch:${evs.map((e) => e.seq).join(",")}`);
        deliveredSeqs.push(...evs.map((e) => e.seq));
      },
    });

    conn.connect();
    const ws = sockets[0]!;
    ws.emitOpen();
    ws.emitServerFrame(makeConnected("log_1", 8));
    ws.emitServerFrame(makeSnapshot("log_1", 8));

    // Buffer seq 9 and 10 (still inside the 10ms micro-batch window), then trigger a gap at seq 12
    // followed by out-of-order seq 11 and a mismatched epoch event seq 15 before snapshot arrives!
    const emitDelta = (seq: number, eventLogId: string) => {
      ws.emitServerFrame({
        type: "event",
        seq,
        event_log_id: eventLogId,
        event: {
          kind: "turn.delta",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "m1",
          channel: "text",
          delta: `d-${seq}`,
        },
      });
    };

    emitDelta(9, "log_1");
    emitDelta(10, "log_1");
    emitDelta(12, "log_1"); // triggers snapshot recovery & buffers 12 in recoveryBuffer
    emitDelta(11, "log_1"); // arrives before snapshot while awaitingSnapshotRecovery
    emitDelta(15, "log_stale"); // mismatched epoch — must be dropped!

    // Snapshot arrives at latest_seq: 10 for log_1.
    // Expected: snapshot applied first, then seq 11 and 12 applied immediately in ascending order
    // (dropping seq 9, 10, and mismatched log_stale:15).
    ws.emitServerFrame(makeSnapshot("log_1", 10));

    expect(callOrder).toEqual(["snapshot:log_1:8", "snapshot:log_1:10", "batch:11,12"]);
    expect(deliveredSeqs).toEqual([11, 12]);
    expect(conn.getCursor()).toEqual({ lastSeq: 12, eventLogId: "log_1" });

    conn.dispose();
  });

  it("routes ServerFrame::pty_error frames cleanly to onPtyError", () => {
    const sockets: FakeWebSocket[] = [];
    const errors: Array<{ pty_id: string; operation: string; code: string; message: string }> = [];

    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onPtyError: (frame) => {
        errors.push({
          pty_id: frame.pty_id,
          operation: frame.operation,
          code: frame.code,
          message: frame.message,
        });
      },
    });

    conn.connect();
    const ws = sockets[0]!;
    ws.emitOpen();
    ws.emitServerFrame(makeConnected("log_1", 0));
    ws.emitServerFrame({
      type: "pty_error",
      pty_id: "pty_7",
      operation: "input",
      code: "rate_limited",
      message: "PTY input buffer full",
    });

    expect(errors).toEqual([
      {
        pty_id: "pty_7",
        operation: "input",
        code: "rate_limited",
        message: "PTY input buffer full",
      },
    ]);

    conn.dispose();
  });

  it("recognizes loopback URLs accurately (P0-05)", () => {
    expect(isLoopbackUrl("ws://127.0.0.1:47319/ws")).toBe(true);
    expect(isLoopbackUrl("ws://127.0.1.1:47319/ws")).toBe(true);
    expect(isLoopbackUrl("ws://localhost:47319/ws")).toBe(true);
    expect(isLoopbackUrl("ws://cockpit.localhost:47319/ws")).toBe(true);
    expect(isLoopbackUrl("ws://[::1]:47319/ws")).toBe(true);
    expect(isLoopbackUrl("wss://[::1]/ws")).toBe(true);
    expect(isLoopbackUrl("wss://oap.example.com/ws")).toBe(false);
    expect(isLoopbackUrl("ws://192.168.1.20:47319/ws")).toBe(false);
    expect(isLoopbackUrl("not a url")).toBe(false);
  });

  it("fails closed on non-loopback offline events and rejects in-flight RPCs as uncertain (P0-05)", async () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const states: ConnectionState[] = [];

    const conn = new OapConnection({
      url: "wss://oap.example.com/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onStateChange: (st) => states.push(st),
    });

    conn.connect();
    const ws1 = sockets[0]!;
    ws1.emitOpen();
    ws1.emitServerFrame(makeConnected("log_remote", 1));
    expect(conn.getState()).toBe("connected");

    const inFlight = conn.rpc("thread.send", {
      command_id: "cmd_remote_1",
      thread_id: "thr_1",
      prompt: "Send before offline",
    });

    // Browser goes offline -> tears down remote socket, transitions to offline, rejects in-flight as uncertain.
    window.dispatchEvent(new Event("offline"));
    expect(ws1.closed).toBe(true);
    expect(conn.getState()).toBe("offline");

    let inFlightErr: unknown;
    try {
      await inFlight;
    } catch (err) {
      inFlightErr = err;
    }
    expect(inFlightErr).toBeInstanceOf(RpcTransportError);
    expect((inFlightErr as RpcTransportError).phase).toBe("uncertain");

    // Subsequent RPC while offline fails closed with phase: "not_sent" and writes ZERO frames.
    const sentBefore = ws1.sent.length;
    let offlineErr: unknown;
    try {
      await conn.rpc("thread.send", {
        command_id: "cmd_remote_2",
        thread_id: "thr_1",
        prompt: "Prompt attempted while offline",
      });
    } catch (err) {
      offlineErr = err;
    }
    expect(offlineErr).toBeInstanceOf(RpcTransportError);
    expect((offlineErr as RpcTransportError).phase).toBe("not_sent");
    expect(ws1.sent).toHaveLength(sentBefore);
    expect(states).toEqual(["connecting", "connected", "offline"]);

    conn.dispose();
  });

  it("probes loopback on window.offline and still reconnects when navigator.onLine is false (P0-05)", () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const onLineDescriptor = Object.getOwnPropertyDescriptor(navigator, "onLine");
    Object.defineProperty(navigator, "onLine", {
      configurable: true,
      get: () => false,
    });

    try {
      const conn = new OapConnection({
        url: "ws://127.0.0.1:47319/ws",
        socketFactory: (url) => {
          const ws = new FakeWebSocket(url);
          sockets.push(ws);
          return ws;
        },
      });

      conn.connect();
      const ws1 = sockets[0]!;
      ws1.emitOpen();
      ws1.emitServerFrame(makeConnected("log_local", 0));
      expect(conn.getState()).toBe("connected");

      // window.offline on loopback probes via ping instead of falsely switching to offline.
      window.dispatchEvent(new Event("offline"));
      expect(conn.getState()).toBe("connected");
      expect(ws1.closed).toBe(false);
      expect(ws1.sent.some((f) => f.type === "ping")).toBe(true);

      // Even if the loopback socket drops while navigator.onLine === false, reconnect still schedules!
      ws1.emitClose(1006);
      expect(conn.getState()).toBe("reconnecting");
      vi.advanceTimersByTime(500);
      expect(sockets).toHaveLength(2);

      conn.dispose();
    } finally {
      if (onLineDescriptor) {
        Object.defineProperty(navigator, "onLine", onLineDescriptor);
      } else {
        Object.defineProperty(navigator, "onLine", {
          configurable: true,
          get: () => true,
        });
      }
    }
  });

  it("unsubscribes the previously selected thread before subscribing to the next thread (P1-22)", () => {
    const sockets: FakeWebSocket[] = [];
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });

    conn.connect();
    const ws = sockets[0]!;
    ws.emitOpen();
    ws.emitServerFrame(makeConnected("log_sub", 2));
    ws.sent.length = 0;

    conn.subscribe("thr_1");
    expect(ws.sent).toEqual([{ type: "subscribe", thread_id: "thr_1" }]);
    expect(conn.getSubscribedThreadId()).toBe("thr_1");

    ws.sent.length = 0;
    conn.subscribe("thr_2");
    expect(ws.sent).toEqual([
      { type: "unsubscribe", thread_id: "thr_1" },
      { type: "subscribe", thread_id: "thr_2" },
    ]);
    expect(conn.getSubscribedThreadId()).toBe("thr_2");

    conn.dispose();
  });

  it("routes ephemeral turn_delta frames without touching durable lastSeq/eventLogId and never appends ?token=", () => {
    const sockets: FakeWebSocket[] = [];
    const deltas: TurnDeltaFrame[] = [];
    const batches: Array<readonly SequencedEvent[]> = [];

    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onTurnDelta: (frame) => deltas.push(frame),
      onEventBatch: (evs) => batches.push(evs),
    });

    conn.connect();
    const ws = sockets[0]!;
    expect(ws.url).toBe("ws://127.0.0.1:47319/ws");
    expect(ws.url).not.toContain("token=");

    ws.emitOpen();
    ws.emitServerFrame(makeConnected("log_ephemeral", 5));
    ws.emitServerFrame(makeSnapshot("log_ephemeral", 5));
    expect(conn.getCursor()).toEqual({ lastSeq: 5, eventLogId: "log_ephemeral" });

    // Deliver ephemeral frame without seq or event_log_id -> must NOT mutate cursor or trigger recovery.
    ws.emitServerFrame({
      type: "turn_delta",
      thread_id: "thr_1",
      turn_id: "trn_1",
      item_id: "msg_stream_1",
      channel: "text",
      delta: "Hello ",
      created_at_ms: 1234,
    });

    expect(deltas).toHaveLength(1);
    expect(deltas[0]).toEqual({
      type: "turn_delta",
      thread_id: "thr_1",
      turn_id: "trn_1",
      item_id: "msg_stream_1",
      channel: "text",
      delta: "Hello ",
      created_at_ms: 1234,
    });
    expect(conn.getCursor()).toEqual({ lastSeq: 5, eventLogId: "log_ephemeral" });
    expect(batches).toHaveLength(0);
    // Only initial subscribe was sent — zero snapshot recovery requests triggered!
    expect(ws.sent.filter((f) => f.type === "subscribe")).toHaveLength(1);

    conn.dispose();
  });

  it("exchanges tokens via same-origin cookies and strips #token= from URL fragment", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fakeFetch: typeof fetch = async (input, init) => {
      calls.push({ url: String(input), init });
      if (String(input).endsWith("/status")) {
        return new Response(JSON.stringify({ auth_required: true, authenticated: false }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (String(input).endsWith("/exchange")) {
        const body = JSON.parse(String(init?.body)) as { token: string };
        return new Response(null, { status: body.token === "secret-tok" ? 204 : 401 });
      }
      return new Response(null, { status: 204 });
    };

    expect(await checkAuthStatus(fakeFetch)).toEqual({
      auth_required: true,
      authenticated: false,
    });
    expect((await exchangeAuthToken("bad", fakeFetch)).ok).toBe(false);
    expect((await exchangeAuthToken("secret-tok", fakeFetch)).ok).toBe(true);
    expect(await logoutAuth(fakeFetch)).toBe(true);
    for (const call of calls) {
      expect(call.init?.credentials).toBe("same-origin");
    }

    const replaceState = vi.fn();
    const extracted = extractAndStripBootstrapToken({
      location: {
        hash: "#token=boot_123&view=main",
        pathname: "/",
        search: "",
      } as Location,
      history: { replaceState } as unknown as History,
    });
    expect(extracted).toBe("boot_123");
    expect(replaceState).toHaveBeenCalledWith(null, "", "/#view=main");
  });

  it("fires onHandshakeFailure on pre-connected close and halts retries via pauseReconnect() (R1)", () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    let handshakeFailures = 0;

    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onHandshakeFailure: () => {
        handshakeFailures += 1;
        conn.pauseReconnect();
      },
    });

    conn.connect();
    const ws1 = sockets[0]!;
    ws1.emitClose(1006);
    expect(handshakeFailures).toBe(1);
    expect(conn.getState()).toBe("disconnected");

    vi.advanceTimersByTime(30_000);
    expect(sockets).toHaveLength(1);

    // Post-handshake disconnect does NOT trigger onHandshakeFailure.
    conn.connect();
    const ws2 = sockets[1]!;
    ws2.emitOpen();
    ws2.emitServerFrame(makeConnected("log_ok", 1));
    ws2.emitClose(1006);
    expect(handshakeFailures).toBe(1);
    expect(conn.getState()).toBe("reconnecting");

    conn.dispose();
  });

  it("sends subscribe before firing connected state callbacks on cold start (R2)", () => {
    const sockets: FakeWebSocket[] = [];
    const order: string[] = [];

    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
      onStateChange: (state) => {
        if (state === "connected") {
          const sentTypes = sockets[0]?.sent.map((frame) => frame.type) ?? [];
          order.push(`state:connected:${sentTypes.join(",")}`);
        }
      },
      onConnected: () => {
        const sentTypes = sockets[0]?.sent.map((frame) => frame.type) ?? [];
        order.push(`onConnected:${sentTypes.join(",")}`);
      },
    });

    conn.connect();
    const ws = sockets[0]!;
    ws.emitOpen();
    ws.emitServerFrame(makeConnected("log_cold", 3));

    expect(order).toEqual(["state:connected:subscribe", "onConnected:subscribe"]);
    conn.dispose();
  });

  it("keeps backing off across flapping <10s connects and resets only after 10s healthy", () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });

    conn.connect();
    const expectedDelays = [500, 1000, 2000, 4000, 8000, 10_000];
    expectedDelays.forEach((delay, idx) => {
      const ws = sockets[idx]!;
      ws.emitOpen();
      ws.emitServerFrame(makeConnected("log_flap", idx + 1));
      // Stay live strictly shorter than 10s (test 9,999ms on the final flap too).
      vi.advanceTimersByTime(idx === expectedDelays.length - 1 ? 9_999 : 2_000);
      ws.emitClose(1006);
      expect(conn.getState()).toBe("reconnecting");

      vi.advanceTimersByTime(delay - 1);
      expect(sockets).toHaveLength(idx + 1);
      vi.advanceTimersByTime(1);
      expect(sockets).toHaveLength(idx + 2);
    });

    // Staying healthy for the full 10s resets reconnectAttempt back to the base 500ms delay.
    const healthyWs = sockets[sockets.length - 1]!;
    healthyWs.emitOpen();
    healthyWs.emitServerFrame(makeConnected("log_flap", 99));
    vi.advanceTimersByTime(10_000);
    healthyWs.emitClose(1006);
    expect(conn.getState()).toBe("reconnecting");

    const countBeforeReset = sockets.length;
    vi.advanceTimersByTime(499);
    expect(sockets).toHaveLength(countBeforeReset);
    vi.advanceTimersByTime(1);
    expect(sockets).toHaveLength(countBeforeReset + 1);

    conn.dispose();
  });

  it("clears healthy reset timer on explicit disconnect and resets backoff for manual connect", () => {
    vi.useFakeTimers();
    const sockets: FakeWebSocket[] = [];
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: (url) => {
        const ws = new FakeWebSocket(url);
        sockets.push(ws);
        return ws;
      },
    });

    conn.connect();
    const ws1 = sockets[0]!;
    ws1.emitOpen();
    ws1.emitServerFrame(makeConnected("log_disc", 1));
    vi.advanceTimersByTime(1_000);
    ws1.emitClose(1006);
    vi.advanceTimersByTime(500);

    const ws2 = sockets[1]!;
    ws2.emitOpen();
    ws2.emitServerFrame(makeConnected("log_disc", 2));
    conn.disconnect();
    vi.advanceTimersByTime(15_000);
    expect(sockets).toHaveLength(2);

    conn.connect();
    const ws3 = sockets[2]!;
    ws3.emitOpen();
    ws3.emitServerFrame(makeConnected("log_disc", 3));
    ws3.emitClose(1006);
    vi.advanceTimersByTime(499);
    expect(sockets).toHaveLength(3);
    vi.advanceTimersByTime(1);
    expect(sockets).toHaveLength(4);

    conn.dispose();
  });
});
