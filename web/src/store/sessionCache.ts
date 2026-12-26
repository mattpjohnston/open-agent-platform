import type { DiffScope, RunEventRecord, SessionDetailResponse, SessionDiffResponse } from "../api";

export interface CachedSessionEntry {
  sessionId: string;
  detail: SessionDetailResponse | null;
  events: RunEventRecord[];
  eventIndex: Map<string, number>;
  lastSeq: number;
  diffByScope: Partial<Record<DiffScope, SessionDiffResponse>>;
  diffBlocked: boolean;
  fetchedAt: number;
}

const DEFAULT_LRU_CAPACITY = 16;

function eventKey(ev: RunEventRecord): string {
  return `${ev.id}:${ev.seq}`;
}

/**
 * Bounded LRU cache of the 16 most recently viewed sessions so switching threads
 * in the SessionRail renders in 0ms with zero blank wipe while incremental after_seq
 * syncs run in the background.
 */
export class SessionLRUCache {
  private readonly capacity: number;
  private readonly entries = new Map<string, CachedSessionEntry>();

  constructor(capacity = DEFAULT_LRU_CAPACITY) {
    this.capacity = Math.max(1, capacity);
  }

  get(sessionId: string): CachedSessionEntry | undefined {
    const hit = this.entries.get(sessionId);
    if (!hit) {
      return undefined;
    }
    // Promote to most-recently-used position.
    this.entries.delete(sessionId);
    this.entries.set(sessionId, hit);
    return hit;
  }

  private ensure(sessionId: string): CachedSessionEntry {
    const existing = this.get(sessionId);
    if (existing) {
      return existing;
    }
    const created: CachedSessionEntry = {
      sessionId,
      detail: null,
      events: [],
      eventIndex: new Map(),
      lastSeq: 0,
      diffByScope: {},
      diffBlocked: false,
      fetchedAt: 0,
    };
    this.entries.set(sessionId, created);
    this.evictOverflow();
    return created;
  }

  private evictOverflow(): void {
    while (this.entries.size > this.capacity) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.entries.delete(oldestKey);
    }
  }

  setDetail(sessionId: string, detail: SessionDetailResponse): CachedSessionEntry {
    const entry = this.ensure(sessionId);
    entry.detail = detail;
    entry.fetchedAt = Date.now();
    return entry;
  }

  mergeEvents(sessionId: string, incoming: RunEventRecord[]): CachedSessionEntry {
    const entry = this.ensure(sessionId);
    if (incoming.length === 0) {
      return entry;
    }
    let needsSort = false;
    const nextEvents = [...entry.events];
    for (const ev of incoming) {
      if (ev.run_id && ev.run_id !== sessionId) {
        continue;
      }
      const key = eventKey(ev);
      const existingIdx = entry.eventIndex.get(key);
      if (existingIdx !== undefined) {
        nextEvents[existingIdx] = ev;
      } else {
        if (nextEvents.length > 0 && ev.seq < nextEvents[nextEvents.length - 1].seq) {
          needsSort = true;
        }
        entry.eventIndex.set(key, nextEvents.length);
        nextEvents.push(ev);
      }
      if (ev.seq > entry.lastSeq) {
        entry.lastSeq = ev.seq;
      }
    }
    if (needsSort) {
      nextEvents.sort((a, b) => a.seq - b.seq);
      entry.eventIndex.clear();
      for (let i = 0; i < nextEvents.length; i++) {
        entry.eventIndex.set(eventKey(nextEvents[i]), i);
      }
    }
    entry.events = nextEvents;
    entry.fetchedAt = Date.now();
    return entry;
  }

  setDiff(
    sessionId: string,
    scope: DiffScope,
    diff: SessionDiffResponse | null,
    blocked: boolean,
  ): CachedSessionEntry {
    const entry = this.ensure(sessionId);
    entry.diffBlocked = blocked;
    if (diff) {
      entry.diffByScope[scope] = diff;
    } else if (blocked) {
      delete entry.diffByScope[scope];
    }
    entry.fetchedAt = Date.now();
    return entry;
  }

  /**
   * Immediately updates cached approval/secret/gate cards when a cross-client
   * `serverRequest/resolved` event arrives over SSE.
   */
  applyServerRequestResolved(
    sessionId: string,
    requestKind: string,
    requestID: string,
    decision: string,
  ): SessionDetailResponse | null {
    const hit = this.entries.get(sessionId);
    if (!hit?.detail) {
      return null;
    }
    const d = hit.detail;
    let nextDetail: SessionDetailResponse = d;
    if (requestKind === "permission") {
      const nextPerms = d.permissions.map((p) =>
        p.id === requestID
          ? {
              ...p,
              decision: (decision === "rejected" ? "rejected" : "approved") as
                | "approved"
                | "rejected",
            }
          : p,
      );
      const pendingApprovals =
        nextPerms.filter((p) => p.decision === "pending").length +
        (d.human_prompts ?? []).filter((hp) => hp.status === "pending").length;
      nextDetail = {
        ...d,
        permissions: nextPerms,
        session: { ...d.session, pending_approvals: pendingApprovals },
      };
    } else if (requestKind === "secret") {
      const nextSecrets = d.secret_prompts.map((s) =>
        s.id === requestID
          ? {
              ...s,
              status: (decision === "cancelled" ? "cancelled" : "provided") as
                | "provided"
                | "cancelled",
            }
          : s,
      );
      const pendingSecrets = nextSecrets.filter((s) => s.status === "pending").length;
      nextDetail = {
        ...d,
        secret_prompts: nextSecrets,
        session: { ...d.session, pending_secrets: pendingSecrets },
      };
    } else if (requestKind === "gate") {
      const nextGates = d.gates.map((g) =>
        g.id === requestID
          ? {
              ...g,
              decision: (decision === "rejected" ? "rejected" : "approved") as
                | "approved"
                | "rejected",
            }
          : g,
      );
      const pendingGates = nextGates.filter((g) => g.decision === "pending").length;
      nextDetail = {
        ...d,
        gates: nextGates,
        session: { ...d.session, pending_gates: pendingGates },
      };
    } else if (requestKind === "human_prompt") {
      const nextPrompts = (d.human_prompts ?? []).map((p) =>
        p.id === requestID
          ? {
              ...p,
              status: (decision === "cancelled" ? "cancelled" : "resolved") as
                | "resolved"
                | "cancelled",
            }
          : p,
      );
      const pendingApprovals =
        d.permissions.filter((p) => p.decision === "pending").length +
        nextPrompts.filter((p) => p.status === "pending").length;
      nextDetail = {
        ...d,
        human_prompts: nextPrompts,
        session: { ...d.session, pending_approvals: pendingApprovals },
      };
    }
    hit.detail = nextDetail;
    return nextDetail;
  }

  size(): number {
    return this.entries.size;
  }

  clear(): void {
    this.entries.clear();
  }
}
