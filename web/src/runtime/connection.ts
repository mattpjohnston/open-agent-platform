import { flush } from "solid-js";
import type {
  ClientFrame,
  CommandId,
  PtyId,
  RpcErrorCode,
  RpcMethod,
  RpcMethodMap,
  SequencedEvent,
  ServerFrame,
  ThreadId,
} from "../generated/protocol";

export type ConnectionState =
  | "disconnected"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "offline";

export type SnapshotFrame = Extract<ServerFrame, { type: "snapshot" }>;
export type EventFrame = Extract<ServerFrame, { type: "event" }>;
export type PtyOutputFrame = Extract<ServerFrame, { type: "pty_output" }>;
export type PtyErrorFrame = Extract<ServerFrame, { type: "pty_error" }>;
export type CommandOutputFrame = Extract<ServerFrame, { type: "command_output" }>;
export type TurnDeltaFrame = Extract<ServerFrame, { type: "turn_delta" }>;
export type ConnectedFrame = Extract<ServerFrame, { type: "connected" }>;

export interface ReplayCursor {
  readonly lastSeq: number | null;
  readonly eventLogId: string | null;
}

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: Event) => void) | null;
  onmessage: ((ev: MessageEvent) => void) | null;
  onclose: ((ev: CloseEvent) => void) | null;
  onerror: ((ev: Event) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

export class RpcError extends Error {
  readonly code: RpcErrorCode;

  constructor(code: RpcErrorCode, message: string) {
    super(message);
    this.name = "RpcError";
    this.code = code;
  }
}

export type RpcTransportErrorPhase = "not_sent" | "uncertain";

export class RpcTransportError extends Error {
  readonly method: RpcMethod;
  readonly phase: RpcTransportErrorPhase;

  constructor(method: RpcMethod, message: string, phase: RpcTransportErrorPhase = "not_sent") {
    super(message);
    this.name = "RpcTransportError";
    this.method = method;
    this.phase = phase;
  }
}

export function isLoopbackUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    if (host === "localhost" || host.endsWith(".localhost") || host === "::1" || host === "[::1]") {
      return true;
    }
    const ipv4 = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (ipv4) {
      return Number(ipv4[1]) <= 255 && Number(ipv4[2]) <= 255 && Number(ipv4[3]) <= 255;
    }
    return false;
  } catch {
    return false;
  }
}

export interface OapConnectionOptions {
  readonly url: string;
  readonly flushIntervalMs?: number;
  readonly stallTimeoutMs?: number;
  readonly heartbeatIntervalMs?: number;
  readonly foregroundResyncThresholdMs?: number;
  readonly reconnectBaseDelayMs?: number;
  readonly reconnectMaxDelayMs?: number;
  readonly healthyResetDelayMs?: number;
  readonly socketFactory?: WebSocketFactory;
  readonly now?: () => number;
  readonly onStateChange?: (state: ConnectionState) => void;
  readonly onConnected?: (frame: ConnectedFrame) => void;
  readonly onHandshakeFailure?: () => void;
  readonly onSnapshot?: (frame: SnapshotFrame) => void;
  readonly onEventBatch?: (events: readonly SequencedEvent[]) => void;
  readonly onTurnDelta?: (frame: TurnDeltaFrame) => void;
  readonly onPtyOutput?: (frame: PtyOutputFrame) => void;
  readonly onPtyError?: (frame: PtyErrorFrame) => void;
  readonly onCommandOutput?: (frame: CommandOutputFrame) => void;
}

interface PendingRpc {
  readonly method: RpcMethod;
  readonly resolve: (value: unknown) => void;
  readonly reject: (err: Error) => void;
}

const WS_OPEN = 1;
const DEFAULT_FLUSH_INTERVAL_MS = 10;
const DEFAULT_STALL_TIMEOUT_MS = 45_000;
const DEFAULT_HEARTBEAT_INTERVAL_MS = 15_000;
const DEFAULT_FOREGROUND_RESYNC_MS = 20_000;
const DEFAULT_RECONNECT_BASE_MS = 500;
const DEFAULT_RECONNECT_MAX_MS = 10_000;
const DEFAULT_HEALTHY_RESET_MS = 10_000;

let commandCounter = 0;

export function generateCommandId(): CommandId {
  commandCounter += 1;
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `cmd_${crypto.randomUUID().replace(/-/g, "")}`;
  }
  return `cmd_${Date.now().toString(36)}_${commandCounter.toString(36)}`;
}

/**
 * Typed OAP v2 WebSocket runtime supervisor.
 *
 * Guarantees:
 * - Authenticates via same-origin session cookie only (never appends `?token=` to `/ws`).
 * - Never marks live until `ServerFrame::connected` handshake arrives.
 * - Micro-batches incoming `event` frames over a 10ms window with a single Solid `flush()`.
 * - Delivers ephemeral `turn_delta` frames without touching durable `(seq, event_log_id)` state.
 * - Resets a 45s stall watchdog on any incoming frame.
 * - Immediately resyncs (skipping backoff) on `visibilitychange` / `online` after >= 20s silence.
 * - Replays using dual cursor `(seq, event_log_id)`, falling back cleanly to `snapshot` on
 *   `event_log_id` mismatch or sequence gap.
 * - Never auto-replays in-flight mutations on reconnect.
 */
export class OapConnection {
  private readonly url: string;
  private readonly isLoopback: boolean;
  private readonly flushIntervalMs: number;
  private readonly stallTimeoutMs: number;
  private readonly heartbeatIntervalMs: number;
  private readonly foregroundResyncThresholdMs: number;
  private readonly reconnectBaseDelayMs: number;
  private readonly reconnectMaxDelayMs: number;
  private readonly healthyResetDelayMs: number;
  private readonly socketFactory: WebSocketFactory;
  private readonly now: () => number;
  private readonly onStateChange?: (state: ConnectionState) => void;
  private readonly onConnected?: (frame: ConnectedFrame) => void;
  private readonly onHandshakeFailure?: () => void;
  private readonly onSnapshot?: (frame: SnapshotFrame) => void;
  private readonly onEventBatch?: (events: readonly SequencedEvent[]) => void;
  private readonly onTurnDelta?: (frame: TurnDeltaFrame) => void;
  private readonly onPtyOutput?: (frame: PtyOutputFrame) => void;
  private readonly onPtyError?: (frame: PtyErrorFrame) => void;
  private readonly onCommandOutput?: (frame: CommandOutputFrame) => void;

  private socket: WebSocketLike | null = null;
  private state: ConnectionState = "disconnected";
  private handshakeComplete = false;
  private hasEverConnected = false;
  private manuallyClosed = false;
  private disposed = false;

  private lastSeq: number | null = null;
  private eventLogId: string | null = null;
  private subscribedThreadId: ThreadId | undefined;
  private awaitingSnapshotRecovery = false;

  private pendingEvents: SequencedEvent[] = [];
  private recoveryBuffer: SequencedEvent[] = [];
  private flushTimer: ReturnType<typeof setTimeout> | undefined;
  private stallTimer: ReturnType<typeof setTimeout> | undefined;
  private heartbeatTimer: ReturnType<typeof setInterval> | undefined;
  private healthyResetTimer: ReturnType<typeof setTimeout> | undefined;
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  private reconnectAttempt = 0;
  private lastActivityMs = 0;

  private rpcSeq = 0;
  private readonly pendingRpcs = new Map<string, PendingRpc>();

  private visibilityHandler: (() => void) | null = null;
  private onlineHandler: (() => void) | null = null;
  private offlineHandler: (() => void) | null = null;

  constructor(options: OapConnectionOptions) {
    this.url = options.url;
    this.isLoopback = isLoopbackUrl(options.url);
    this.flushIntervalMs = options.flushIntervalMs ?? DEFAULT_FLUSH_INTERVAL_MS;
    this.stallTimeoutMs = options.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? DEFAULT_HEARTBEAT_INTERVAL_MS;
    this.foregroundResyncThresholdMs =
      options.foregroundResyncThresholdMs ?? DEFAULT_FOREGROUND_RESYNC_MS;
    this.reconnectBaseDelayMs = options.reconnectBaseDelayMs ?? DEFAULT_RECONNECT_BASE_MS;
    this.reconnectMaxDelayMs = options.reconnectMaxDelayMs ?? DEFAULT_RECONNECT_MAX_MS;
    this.healthyResetDelayMs = options.healthyResetDelayMs ?? DEFAULT_HEALTHY_RESET_MS;
    this.socketFactory = options.socketFactory ?? ((target) => new WebSocket(target));
    this.now = options.now ?? (() => Date.now());
    this.onStateChange = options.onStateChange;
    this.onConnected = options.onConnected;
    this.onHandshakeFailure = options.onHandshakeFailure;
    this.onSnapshot = options.onSnapshot;
    this.onEventBatch = options.onEventBatch;
    this.onTurnDelta = options.onTurnDelta;
    this.onPtyOutput = options.onPtyOutput;
    this.onPtyError = options.onPtyError;
    this.onCommandOutput = options.onCommandOutput;

    this.attachEnvironmentListeners();
  }

  getState(): ConnectionState {
    return this.state;
  }

  getCursor(): ReplayCursor {
    return { lastSeq: this.lastSeq, eventLogId: this.eventLogId };
  }

  getPendingRpcCount(): number {
    return this.pendingRpcs.size;
  }

  getSubscribedThreadId(): ThreadId | undefined {
    return this.subscribedThreadId;
  }

  private isTransportLive(): boolean {
    return (
      this.state === "connected" &&
      this.handshakeComplete &&
      this.socket !== null &&
      this.socket.readyState === WS_OPEN
    );
  }

  connect(): void {
    if (this.disposed) {
      return;
    }
    this.manuallyClosed = false;
    this.clearReconnectTimer();
    this.openSocket();
  }

  disconnect(): void {
    this.manuallyClosed = true;
    this.reconnectAttempt = 0;
    this.clearReconnectTimer();
    this.teardownSocket("Client disconnected");
    this.setState("disconnected");
  }

  /** Halts automatic reconnect attempts (e.g. after auth expires on server restart). */
  pauseReconnect(): void {
    this.disconnect();
  }

  resync(force = false): void {
    if (this.disposed || this.manuallyClosed) {
      return;
    }
    const silentMs = this.now() - this.lastActivityMs;
    if (
      !force &&
      this.state === "connected" &&
      this.lastActivityMs > 0 &&
      silentMs < this.foregroundResyncThresholdMs
    ) {
      return;
    }
    this.clearReconnectTimer();
    this.reconnectAttempt = 0;
    this.teardownSocket("Foreground resync replaced transport");
    this.openSocket();
  }

  subscribe(threadId?: ThreadId): void {
    const prev = this.subscribedThreadId;
    if (prev !== undefined && prev !== threadId) {
      this.unsubscribe(prev);
    }
    this.subscribedThreadId = threadId;
    if (!this.isTransportLive()) {
      return;
    }
    this.sendSubscribeFrame(false);
  }

  unsubscribe(threadId?: ThreadId): void {
    if (threadId === undefined || this.subscribedThreadId === threadId) {
      this.subscribedThreadId = undefined;
    }
    if (!this.isTransportLive()) {
      return;
    }
    this.sendFrame({
      type: "unsubscribe",
      ...(threadId !== undefined ? { thread_id: threadId } : {}),
    });
  }

  rpc<M extends RpcMethod>(
    method: M,
    params: RpcMethodMap[M]["params"],
  ): Promise<RpcMethodMap[M]["result"]> {
    if (!this.isTransportLive()) {
      const reason =
        this.state === "offline"
          ? "Connection is offline; call was not sent"
          : "Connection is not live; call was not sent";
      return Promise.reject(new RpcTransportError(method, reason, "not_sent"));
    }
    this.rpcSeq += 1;
    const id = `req-${this.rpcSeq}`;
    return new Promise<RpcMethodMap[M]["result"]>((resolve, reject) => {
      this.pendingRpcs.set(id, {
        method,
        resolve: resolve as (value: unknown) => void,
        reject,
      });
      try {
        this.sendFrame({ type: "rpc", id, method, params });
      } catch {
        this.pendingRpcs.delete(id);
        reject(
          new RpcTransportError(method, "WebSocket send failed; call was not sent", "not_sent"),
        );
      }
    });
  }

  sendPtyInput(ptyId: PtyId, data: string): boolean {
    if (!this.isTransportLive()) {
      return false;
    }
    try {
      this.sendFrame({ type: "pty_input", pty_id: ptyId, data });
      return true;
    } catch {
      return false;
    }
  }

  sendPtyResize(ptyId: PtyId, cols: number, rows: number): boolean {
    if (!this.isTransportLive()) {
      return false;
    }
    const clampedCols = Math.max(1, Math.min(1000, Math.floor(cols)));
    const clampedRows = Math.max(1, Math.min(1000, Math.floor(rows)));
    try {
      this.sendFrame({ type: "pty_resize", pty_id: ptyId, cols: clampedCols, rows: clampedRows });
      return true;
    } catch {
      return false;
    }
  }

  flushPendingEvents(): void {
    if (this.flushTimer !== undefined) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    if (this.pendingEvents.length === 0) {
      return;
    }
    const batchItems = this.pendingEvents;
    this.pendingEvents = [];
    this.onEventBatch?.(batchItems);
    const tail = batchItems[batchItems.length - 1];
    if (tail) {
      this.eventLogId = tail.event_log_id;
      this.lastSeq = tail.seq;
    }
    flush();
  }

  dispose(): void {
    this.disposed = true;
    this.manuallyClosed = true;
    this.clearReconnectTimer();
    this.teardownSocket("Connection disposed");
    this.detachEnvironmentListeners();
  }

  private openSocket(): void {
    this.teardownSocket("Replacing existing socket");
    this.handshakeComplete = false;
    this.awaitingSnapshotRecovery = false;
    this.setState(this.hasEverConnected ? "reconnecting" : "connecting");

    const ws = this.socketFactory(this.url);
    this.socket = ws;

    ws.onopen = () => {
      if (this.socket !== ws) {
        return;
      }
      // Stay in connecting/reconnecting until ServerFrame::connected arrives.
      this.touchActivity();
      this.resetStallWatchdog();
    };

    ws.onmessage = (ev: MessageEvent) => {
      if (this.socket !== ws) {
        return;
      }
      this.handleRawMessage(ev.data);
    };

    ws.onerror = () => {
      if (this.socket !== ws) {
        return;
      }
      // Close event handles teardown & retry; reject in-flight RPCs without replaying them.
      this.rejectAllPendingRpcs("WebSocket transport error; mutation not replayed");
    };

    ws.onclose = () => {
      if (this.socket !== ws) {
        return;
      }
      this.handleSocketClosed("WebSocket closed before RPC completed; mutation not replayed");
    };
  }

  private handleRawMessage(raw: unknown): void {
    if (typeof raw !== "string") {
      return;
    }
    let frame: ServerFrame;
    try {
      frame = JSON.parse(raw) as ServerFrame;
    } catch {
      return;
    }
    if (!frame || typeof frame !== "object" || typeof frame.type !== "string") {
      return;
    }

    this.touchActivity();
    this.resetStallWatchdog();

    switch (frame.type) {
      case "connected":
        this.handleConnectedFrame(frame);
        break;
      case "snapshot":
        this.handleSnapshotFrame(frame);
        break;
      case "event":
        this.handleEventFrame(frame);
        break;
      case "rpc_result": {
        const pending = this.pendingRpcs.get(frame.id);
        if (pending) {
          this.pendingRpcs.delete(frame.id);
          pending.resolve(frame.result);
        }
        break;
      }
      case "rpc_error": {
        const pending = this.pendingRpcs.get(frame.id);
        if (pending) {
          this.pendingRpcs.delete(frame.id);
          pending.reject(new RpcError(frame.code, frame.message));
        }
        break;
      }
      case "pty_output":
        this.onPtyOutput?.(frame);
        flush();
        break;
      case "pty_error":
        this.onPtyError?.(frame);
        flush();
        break;
      case "command_output":
        this.onCommandOutput?.(frame);
        flush();
        break;
      case "turn_delta":
        this.onTurnDelta?.(frame);
        flush();
        break;
      case "pong":
        break;
    }
  }

  private handleConnectedFrame(frame: ConnectedFrame): void {
    this.handshakeComplete = true;
    this.hasEverConnected = true;

    const logMismatch = this.eventLogId !== null && this.eventLogId !== frame.event_log_id;
    const seqAhead = this.lastSeq !== null && this.lastSeq > frame.latest_seq;
    if (logMismatch || seqAhead) {
      this.discardPendingEvents();
      this.awaitingSnapshotRecovery = true;
    }

    // Send `subscribe` BEFORE transitioning state to `"connected"` so cold-start effects
    // (`pty.list`, `harness.list`) never overtake snapshot subscription on the wire.
    this.startHeartbeat();
    this.startHealthyResetTimer();
    this.sendSubscribeFrame(false);
    this.setState("connected");
    this.onConnected?.(frame);
    flush();
  }

  private handleSnapshotFrame(frame: SnapshotFrame): void {
    // Retain buffered events matching this snapshot's epoch with seq > snapshot.latest_seq.
    const candidates = [...this.pendingEvents, ...this.recoveryBuffer];
    this.discardPendingEvents();
    this.awaitingSnapshotRecovery = false;
    this.onSnapshot?.(frame);
    this.eventLogId = frame.event_log_id;
    this.lastSeq = frame.latest_seq;

    const bySeq = new Map<number, SequencedEvent>();
    for (const ev of candidates) {
      if (ev.event_log_id === frame.event_log_id && ev.seq > frame.latest_seq) {
        bySeq.set(ev.seq, ev);
      }
    }

    if (bySeq.size > 0) {
      const sorted = [...bySeq.values()].sort((a, b) => a.seq - b.seq);
      const contiguous: SequencedEvent[] = [];
      let expectedSeq = frame.latest_seq + 1;
      let hasGap = false;
      for (const ev of sorted) {
        if (ev.seq === expectedSeq) {
          contiguous.push(ev);
          expectedSeq += 1;
        } else {
          hasGap = true;
          break;
        }
      }
      if (contiguous.length > 0) {
        this.onEventBatch?.(contiguous);
        this.lastSeq = contiguous[contiguous.length - 1]!.seq;
      }
      if (hasGap) {
        this.requestSnapshotRecovery();
      }
    }

    flush();
  }

  private bufferRecoveryEvent(frame: EventFrame): void {
    const MAX_RECOVERY_BUFFER = 2048;
    this.recoveryBuffer.push({
      seq: frame.seq,
      event_log_id: frame.event_log_id,
      event: frame.event,
    });
    if (this.recoveryBuffer.length > MAX_RECOVERY_BUFFER) {
      this.recoveryBuffer.splice(0, this.recoveryBuffer.length - MAX_RECOVERY_BUFFER);
    }
  }

  private handleEventFrame(frame: EventFrame): void {
    if (this.awaitingSnapshotRecovery) {
      this.bufferRecoveryEvent(frame);
      return;
    }
    const lastBuffered = this.pendingEvents[this.pendingEvents.length - 1];
    const expectedLogId = lastBuffered?.event_log_id ?? this.eventLogId;
    const expectedPrevSeq = lastBuffered?.seq ?? this.lastSeq;

    if (expectedLogId !== null && frame.event_log_id !== expectedLogId) {
      this.requestSnapshotRecovery();
      this.bufferRecoveryEvent(frame);
      return;
    }
    if (expectedPrevSeq !== null) {
      if (frame.seq <= expectedPrevSeq) {
        // Duplicate/already-applied sequence number.
        return;
      }
      if (frame.seq > expectedPrevSeq + 1) {
        // Contiguity gap detected — fall back cleanly to snapshot while retaining future events.
        this.requestSnapshotRecovery();
        this.bufferRecoveryEvent(frame);
        return;
      }
    }

    this.pendingEvents.push({
      seq: frame.seq,
      event_log_id: frame.event_log_id,
      event: frame.event,
    });

    if (this.flushTimer === undefined) {
      this.flushTimer = setTimeout(() => {
        this.flushTimer = undefined;
        this.flushPendingEvents();
      }, this.flushIntervalMs);
    }
  }

  private requestSnapshotRecovery(): void {
    this.discardPendingEvents();
    this.lastSeq = null;
    this.eventLogId = null;
    this.awaitingSnapshotRecovery = true;
    this.sendSubscribeFrame(true);
  }

  private sendSubscribeFrame(forceSnapshot: boolean): void {
    const frame: ClientFrame = {
      type: "subscribe",
      ...(!forceSnapshot && this.lastSeq !== null ? { last_seq: this.lastSeq } : {}),
      ...(!forceSnapshot && this.eventLogId !== null ? { event_log_id: this.eventLogId } : {}),
      ...(this.subscribedThreadId !== undefined ? { thread_id: this.subscribedThreadId } : {}),
    };
    this.sendFrame(frame);
  }

  private sendFrame(frame: ClientFrame): void {
    if (!this.socket || this.socket.readyState !== WS_OPEN) {
      return;
    }
    this.socket.send(JSON.stringify(frame));
  }

  private handleSocketClosed(reason: string): void {
    const handshakeFailed = !this.handshakeComplete;
    this.flushPendingEvents();
    this.clearTimers();
    this.socket = null;
    this.handshakeComplete = false;
    this.rejectAllPendingRpcs(reason);

    if (this.manuallyClosed || this.disposed) {
      this.setState("disconnected");
      return;
    }
    if (!this.isLoopback && typeof navigator !== "undefined" && navigator.onLine === false) {
      this.setState("offline");
      return;
    }
    this.setState("reconnecting");
    this.scheduleReconnect();
    if (handshakeFailed) {
      this.onHandshakeFailure?.();
    }
  }

  private scheduleReconnect(): void {
    this.clearReconnectTimer();
    const exp = Math.min(this.reconnectAttempt, 6);
    const delay = Math.min(this.reconnectBaseDelayMs * 2 ** exp, this.reconnectMaxDelayMs);
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = undefined;
      if (!this.manuallyClosed && !this.disposed) {
        this.openSocket();
      }
    }, delay);
  }

  private teardownSocket(reason: string): void {
    this.flushPendingEvents();
    this.clearTimers();
    this.handshakeComplete = false;
    const prev = this.socket;
    this.socket = null;
    if (prev) {
      prev.onopen = null;
      prev.onmessage = null;
      prev.onclose = null;
      prev.onerror = null;
      try {
        prev.close(1000, "client_reset");
      } catch {
        // Ignore already-closed sockets.
      }
    }
    this.rejectAllPendingRpcs(reason);
  }

  private rejectAllPendingRpcs(reason: string): void {
    if (this.pendingRpcs.size === 0) {
      return;
    }
    const entries = [...this.pendingRpcs.values()];
    this.pendingRpcs.clear();
    for (const pending of entries) {
      pending.reject(new RpcTransportError(pending.method, reason, "uncertain"));
    }
  }

  private discardPendingEvents(): void {
    if (this.flushTimer !== undefined) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    this.pendingEvents = [];
    this.recoveryBuffer = [];
  }

  private touchActivity(): void {
    this.lastActivityMs = this.now();
  }

  private resetStallWatchdog(): void {
    if (this.stallTimer !== undefined) {
      clearTimeout(this.stallTimer);
    }
    this.stallTimer = setTimeout(() => {
      this.stallTimer = undefined;
      if (this.disposed || this.manuallyClosed) {
        return;
      }
      this.teardownSocket("Stall watchdog expired (45s without frame); mutation not replayed");
      this.setState("reconnecting");
      this.scheduleReconnect();
    }, this.stallTimeoutMs);
  }

  private startHeartbeat(): void {
    if (this.heartbeatTimer !== undefined) {
      clearInterval(this.heartbeatTimer);
    }
    this.heartbeatTimer = setInterval(() => {
      if (this.isTransportLive()) {
        this.sendFrame({ type: "ping", ts_ms: this.now() });
      }
    }, this.heartbeatIntervalMs);
  }

  private startHealthyResetTimer(): void {
    if (this.healthyResetTimer !== undefined) {
      clearTimeout(this.healthyResetTimer);
    }
    // Reset backoff only after sustained live health so flapping proxies keep backing off.
    this.healthyResetTimer = setTimeout(() => {
      this.healthyResetTimer = undefined;
      if (this.isTransportLive()) {
        this.reconnectAttempt = 0;
      }
    }, this.healthyResetDelayMs);
  }

  private clearTimers(): void {
    if (this.flushTimer !== undefined) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    if (this.stallTimer !== undefined) {
      clearTimeout(this.stallTimer);
      this.stallTimer = undefined;
    }
    if (this.heartbeatTimer !== undefined) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = undefined;
    }
    if (this.healthyResetTimer !== undefined) {
      clearTimeout(this.healthyResetTimer);
      this.healthyResetTimer = undefined;
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== undefined) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = undefined;
    }
  }

  private setState(next: ConnectionState): void {
    if (this.state === next) {
      return;
    }
    this.state = next;
    this.onStateChange?.(next);
    flush();
  }

  private attachEnvironmentListeners(): void {
    if (typeof document !== "undefined") {
      this.visibilityHandler = () => {
        if (document.visibilityState === "visible") {
          this.resync(false);
        }
      };
      document.addEventListener("visibilitychange", this.visibilityHandler);
    }
    if (typeof window !== "undefined") {
      this.onlineHandler = () => {
        this.resync(true);
      };
      this.offlineHandler = () => {
        if (this.manuallyClosed || this.disposed) {
          return;
        }
        if (this.isLoopback) {
          // Local loopback daemons remain reachable without external network; probe liveness
          // instead of falsely displaying offline over a live local socket (P0-05).
          if (this.isTransportLive()) {
            try {
              this.sendFrame({ type: "ping", ts_ms: this.now() });
            } catch {
              this.handleSocketClosed("Loopback probe failed while offline; mutation not replayed");
            }
          }
          return;
        }
        this.clearReconnectTimer();
        this.teardownSocket("Browser went offline; mutation not replayed");
        this.setState("offline");
      };
      window.addEventListener("online", this.onlineHandler);
      window.addEventListener("offline", this.offlineHandler);
    }
  }

  private detachEnvironmentListeners(): void {
    if (typeof document !== "undefined" && this.visibilityHandler) {
      document.removeEventListener("visibilitychange", this.visibilityHandler);
      this.visibilityHandler = null;
    }
    if (typeof window !== "undefined") {
      if (this.onlineHandler) {
        window.removeEventListener("online", this.onlineHandler);
        this.onlineHandler = null;
      }
      if (this.offlineHandler) {
        window.removeEventListener("offline", this.offlineHandler);
        this.offlineHandler = null;
      }
    }
  }
}
