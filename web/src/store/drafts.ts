export interface SessionDraftState {
  text: string;
  delivery: "steer" | "queue";
  attachedCommentIds: string[];
  detachedCommentIds: string[];
  updatedAt: number;
}

const DRAFT_STORAGE_KEY = "oap:cockpit:drafts:v1";
const HISTORY_STORAGE_KEY = "oap:cockpit:prompt-history:v1";
const MAX_STORED_SESSIONS = 64;
const MAX_HISTORY_PER_SESSION = 30;
const DEBOUNCE_MS = 120;

export const EMPTY_DRAFT: SessionDraftState = {
  text: "",
  delivery: "steer",
  attachedCommentIds: [],
  detachedCommentIds: [],
  updatedAt: 0,
};

function safeReadMap<T>(key: string): Record<string, T> {
  if (typeof window === "undefined") {
    return {};
  }
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) {
      return {};
    }
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, T>;
    }
  } catch {
    // Ignore storage quota / parse failures.
  }
  return {};
}

function safeWriteMap<T>(key: string, data: Record<string, T>): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(key, JSON.stringify(data));
  } catch {
    // Ignore storage quota failures.
  }
}

function isEmptyDraft(d: SessionDraftState): boolean {
  return (
    d.text === "" &&
    d.delivery === "steer" &&
    d.attachedCommentIds.length === 0 &&
    d.detachedCommentIds.length === 0
  );
}

/**
 * 3-way merge of localStorage draft maps so concurrent browser tabs never clobber
 * each other's unsaved drafts for different sessions.
 */
export function mergeDraftMaps(
  stored: Record<string, SessionDraftState>,
  baseline: Record<string, SessionDraftState>,
  local: Record<string, SessionDraftState>,
  cleared: ReadonlyMap<string, number> | ReadonlySet<string>,
): Record<string, SessionDraftState> {
  const merged: Record<string, SessionDraftState> = { ...stored };
  const clearedMap = new Map<string, number>();
  if (cleared instanceof Map) {
    for (const [k, v] of cleared as ReadonlyMap<string, number>) {
      clearedMap.set(k, v);
    }
  } else {
    for (const k of cleared as ReadonlySet<string>) {
      clearedMap.set(k, Number.POSITIVE_INFINITY);
    }
  }
  const allKeys = new Set([
    ...Object.keys(stored),
    ...Object.keys(baseline),
    ...Object.keys(local),
    ...clearedMap.keys(),
  ]);
  for (const key of allKeys) {
    const clearedTs = clearedMap.get(key);
    if (clearedTs !== undefined) {
      const localItem = local[key];
      const storedItem = stored[key];
      if (localItem && !isEmptyDraft(localItem)) {
        merged[key] = localItem;
      } else if (
        storedItem &&
        !isEmptyDraft(storedItem) &&
        (storedItem.updatedAt ?? 0) > clearedTs
      ) {
        // Preserve a newer edit made in another tab after this tab cleared the draft.
        merged[key] = storedItem;
      } else {
        delete merged[key];
      }
      continue;
    }
    const localItem = local[key];
    const baseItem = baseline[key];
    const localChanged = JSON.stringify(localItem ?? null) !== JSON.stringify(baseItem ?? null);
    if (localChanged) {
      if (!localItem || isEmptyDraft(localItem)) {
        delete merged[key];
      } else {
        merged[key] = localItem;
      }
    }
  }

  // Bound stored draft count by most-recently updated.
  const entries = Object.entries(merged);
  if (entries.length > MAX_STORED_SESSIONS) {
    entries.sort((a, b) => (b[1].updatedAt ?? 0) - (a[1].updatedAt ?? 0));
    return Object.fromEntries(entries.slice(0, MAX_STORED_SESSIONS));
  }
  return merged;
}

export class CockpitDraftStore {
  private drafts: Record<string, SessionDraftState>;
  private baseline: Record<string, SessionDraftState>;
  private clearedAt = new Map<string, number>();
  private history: Record<string, string[]>;
  private flushTimer: ReturnType<typeof setTimeout> | undefined;
  private listeners = new Set<() => void>();
  private storageHandler: ((ev: StorageEvent) => void) | null = null;

  constructor() {
    this.drafts = safeReadMap<SessionDraftState>(DRAFT_STORAGE_KEY);
    this.baseline = { ...this.drafts };
    this.history = safeReadMap<string[]>(HISTORY_STORAGE_KEY);
  }

  subscribe(fn: () => void): () => void {
    this.listeners.add(fn);
    if (typeof window !== "undefined" && !this.storageHandler) {
      this.storageHandler = (ev: StorageEvent) => {
        if (ev.key === HISTORY_STORAGE_KEY) {
          this.history = safeReadMap<string[]>(HISTORY_STORAGE_KEY);
          this.emit();
          return;
        }
        if (ev.key !== DRAFT_STORAGE_KEY) {
          return;
        }
        const incoming = safeReadMap<SessionDraftState>(DRAFT_STORAGE_KEY);
        this.drafts = mergeDraftMaps(incoming, this.baseline, this.drafts, this.clearedAt);
        this.baseline = { ...incoming };
        this.emit();
      };
      window.addEventListener("storage", this.storageHandler);
    }
    return () => {
      this.listeners.delete(fn);
      if (this.listeners.size === 0 && this.storageHandler && typeof window !== "undefined") {
        window.removeEventListener("storage", this.storageHandler);
        this.storageHandler = null;
      }
    };
  }

  private emit(): void {
    for (const fn of this.listeners) {
      fn();
    }
  }

  get(sessionId: string): SessionDraftState {
    if (!sessionId) {
      return { ...EMPTY_DRAFT };
    }
    const hit = this.drafts[sessionId];
    return hit
      ? {
          text: hit.text ?? "",
          delivery: hit.delivery === "queue" ? "queue" : "steer",
          attachedCommentIds: Array.isArray(hit.attachedCommentIds)
            ? [...hit.attachedCommentIds]
            : [],
          detachedCommentIds: Array.isArray(hit.detachedCommentIds)
            ? [...hit.detachedCommentIds]
            : [],
          updatedAt: hit.updatedAt ?? 0,
        }
      : { ...EMPTY_DRAFT };
  }

  patch(sessionId: string, partial: Partial<SessionDraftState>, immediate = false): void {
    if (!sessionId) {
      return;
    }
    const prev = this.get(sessionId);
    const next: SessionDraftState = {
      ...prev,
      ...partial,
      updatedAt: Date.now(),
    };
    if (isEmptyDraft(next)) {
      delete this.drafts[sessionId];
      this.clearedAt.set(sessionId, next.updatedAt);
    } else {
      this.drafts[sessionId] = next;
      this.clearedAt.delete(sessionId);
    }
    this.emit();
    if (immediate) {
      this.flush();
    } else {
      this.scheduleFlush();
    }
  }

  clear(sessionId: string): void {
    if (!sessionId) {
      return;
    }
    delete this.drafts[sessionId];
    this.clearedAt.set(sessionId, Date.now());
    this.emit();
    this.flush();
  }

  private scheduleFlush(): void {
    if (this.flushTimer !== undefined) {
      clearTimeout(this.flushTimer);
    }
    this.flushTimer = setTimeout(() => {
      this.flushTimer = undefined;
      this.flush();
    }, DEBOUNCE_MS);
  }

  flush(): void {
    if (this.flushTimer !== undefined) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    const stored = safeReadMap<SessionDraftState>(DRAFT_STORAGE_KEY);
    const merged = mergeDraftMaps(stored, this.baseline, this.drafts, this.clearedAt);
    this.drafts = merged;
    this.baseline = { ...merged };
    this.clearedAt.clear();
    safeWriteMap(DRAFT_STORAGE_KEY, merged);
  }

  pushHistory(sessionId: string, prompt: string): void {
    const trimmed = prompt.trim();
    if (!sessionId || !trimmed) {
      return;
    }
    // Re-read and merge prompt history across concurrent tabs so sibling sessions aren't clobbered.
    const stored = safeReadMap<string[]>(HISTORY_STORAGE_KEY);
    const merged: Record<string, string[]> = { ...this.history, ...stored };
    const prev = stored[sessionId] ?? this.history[sessionId] ?? [];
    if (prev[prev.length - 1] !== trimmed) {
      merged[sessionId] = [...prev, trimmed].slice(-MAX_HISTORY_PER_SESSION);
    } else {
      merged[sessionId] = prev;
    }
    const keys = Object.keys(merged);
    if (keys.length > MAX_STORED_SESSIONS) {
      const keep = keys.slice(-MAX_STORED_SESSIONS);
      const bounded: Record<string, string[]> = {};
      for (const k of keep) {
        bounded[k] = merged[k];
      }
      this.history = bounded;
    } else {
      this.history = merged;
    }
    safeWriteMap(HISTORY_STORAGE_KEY, this.history);
  }

  getHistory(sessionId: string): string[] {
    if (!sessionId) {
      return [];
    }
    return this.history[sessionId] ?? [];
  }
}
