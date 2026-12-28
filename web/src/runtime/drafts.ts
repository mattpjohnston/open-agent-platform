export interface ThreadDraft {
  text: string;
  delivery: "steer" | "queue";
  interactionMode: "build" | "plan";
  attachedCommentIds: string[];
  updatedAt: number;
}

export type DraftMap = Record<string, ThreadDraft>;

const DRAFT_STORAGE_KEY = "oap:v2:composer-drafts:v1";
const HISTORY_STORAGE_KEY = "oap:v2:prompt-history:v1";
const MAX_STORED_THREADS = 64;
const MAX_HISTORY_PER_THREAD = 30;
const DEBOUNCE_MS = 120;

export const EMPTY_THREAD_DRAFT: ThreadDraft = {
  text: "",
  delivery: "steer",
  interactionMode: "build",
  attachedCommentIds: [],
  updatedAt: 0,
};

type StorageKind = "local" | "session";

function getStorage(kind: StorageKind): Storage | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    return kind === "session" ? window.sessionStorage : window.localStorage;
  } catch {
    return null;
  }
}

function safeReadMapWithStatus<T>(
  key: string,
  kind: StorageKind = "local",
): { readonly ok: boolean; readonly data: Record<string, T> } {
  const storage = getStorage(kind);
  if (!storage) {
    return { ok: false, data: {} };
  }
  try {
    const raw = storage.getItem(key);
    if (!raw) {
      return { ok: true, data: {} };
    }
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return { ok: true, data: parsed as Record<string, T> };
    }
    return { ok: true, data: {} };
  } catch {
    return { ok: false, data: {} };
  }
}

function safeReadMap<T>(key: string, kind: StorageKind = "local"): Record<string, T> {
  return safeReadMapWithStatus<T>(key, kind).data;
}

function safeWriteMap<T>(
  key: string,
  data: Record<string, T>,
  kind: StorageKind = "local",
): boolean {
  const storage = getStorage(kind);
  if (!storage) {
    return false;
  }
  try {
    storage.setItem(key, JSON.stringify(data));
    return true;
  } catch {
    return false;
  }
}

function safeReadDraftMapWithStatus(): { readonly ok: boolean; readonly data: DraftMap } {
  const res = safeReadMapWithStatus<Partial<ThreadDraft>>(DRAFT_STORAGE_KEY, "local");
  const normalized: DraftMap = {};
  for (const [k, v] of Object.entries(res.data)) {
    normalized[k] = normalizeDraft(v);
  }
  return { ok: res.ok, data: normalized };
}

export function isEmptyThreadDraft(draft: ThreadDraft | undefined): boolean {
  if (!draft) {
    return true;
  }
  return (
    draft.text === "" &&
    draft.delivery === "steer" &&
    draft.interactionMode === "build" &&
    draft.attachedCommentIds.length === 0
  );
}

function draftsEqual(a: ThreadDraft | undefined, b: ThreadDraft | undefined): boolean {
  if (!a && !b) {
    return true;
  }
  if (!a || !b) {
    return false;
  }
  if (
    a.text !== b.text ||
    a.delivery !== b.delivery ||
    a.interactionMode !== b.interactionMode ||
    a.attachedCommentIds.length !== b.attachedCommentIds.length
  ) {
    return false;
  }
  for (let i = 0; i < a.attachedCommentIds.length; i++) {
    if (a.attachedCommentIds[i] !== b.attachedCommentIds[i]) {
      return false;
    }
  }
  return true;
}

function normalizeDraft(raw: Partial<ThreadDraft> | undefined): ThreadDraft {
  return {
    text: typeof raw?.text === "string" ? raw.text : "",
    delivery: raw?.delivery === "queue" ? "queue" : "steer",
    interactionMode: raw?.interactionMode === "plan" ? "plan" : "build",
    attachedCommentIds: Array.isArray(raw?.attachedCommentIds)
      ? raw.attachedCommentIds.filter((id): id is string => typeof id === "string")
      : [],
    updatedAt:
      typeof raw?.updatedAt === "number" && Number.isFinite(raw.updatedAt) ? raw.updatedAt : 0,
  };
}

/**
 * 3-way merge of per-thread localStorage drafts across concurrent browser tabs.
 *
 * - `stored`: freshest snapshot read from localStorage (may include edits from other tabs).
 * - `baseline`: what this tab last read/wrote.
 * - `local`: this tab's current in-memory draft map.
 * - `composerDraftClearedKeys`: keys explicitly cleared by this tab (e.g. after sending a turn),
 *   either as a `Map<threadId, clearedAtMs>` or a `Set<threadId>`. Prevents stale drafts or
 *   attachments from another tab from resurrecting after a send.
 */
export function mergeComposerDraftStates(
  stored: DraftMap,
  baseline: DraftMap,
  local: DraftMap,
  composerDraftClearedKeys: ReadonlyMap<string, number> | ReadonlySet<string>,
): DraftMap {
  const merged: DraftMap = { ...stored };
  const clearedMap = new Map<string, number>();
  if (composerDraftClearedKeys instanceof Map) {
    for (const [k, ts] of composerDraftClearedKeys as ReadonlyMap<string, number>) {
      clearedMap.set(k, ts);
    }
  } else {
    for (const k of composerDraftClearedKeys as ReadonlySet<string>) {
      clearedMap.set(k, Number.POSITIVE_INFINITY);
    }
  }

  const allKeys = new Set<string>([
    ...Object.keys(stored),
    ...Object.keys(baseline),
    ...Object.keys(local),
    ...clearedMap.keys(),
  ]);

  for (const key of allKeys) {
    const clearedTs = clearedMap.get(key);
    const localItem = local[key];
    const storedItem = stored[key];

    if (clearedTs !== undefined) {
      // A local non-empty edit made AFTER clear starts fresh and never merges stale stored fields.
      if (localItem && !isEmptyThreadDraft(localItem)) {
        merged[key] = normalizeDraft(localItem);
      } else if (
        storedItem &&
        !isEmptyThreadDraft(storedItem) &&
        (storedItem.updatedAt ?? 0) > clearedTs
      ) {
        // Another tab authored a genuinely newer draft after this tab cleared.
        merged[key] = normalizeDraft(storedItem);
      } else {
        delete merged[key];
      }
      continue;
    }

    const baseItem = baseline[key];
    const localChanged = !draftsEqual(localItem, baseItem);
    if (localChanged) {
      if (!localItem || isEmptyThreadDraft(localItem)) {
        delete merged[key];
      } else {
        merged[key] = normalizeDraft(localItem);
      }
    }
  }

  const entries = Object.entries(merged);
  if (entries.length > MAX_STORED_THREADS) {
    entries.sort((a, b) => (b[1].updatedAt ?? 0) - (a[1].updatedAt ?? 0));
    return Object.fromEntries(entries.slice(0, MAX_STORED_THREADS));
  }
  return merged;
}

export class ComposerDraftStore {
  private drafts: DraftMap;
  private baseline: DraftMap;
  private readonly composerDraftClearedKeys = new Map<string, number>();
  private readonly revisions = new Map<string, number>();
  private history: Record<string, string[]>;
  private persistenceWarning: string | null = null;
  private flushTimer: ReturnType<typeof setTimeout> | undefined;
  private readonly listeners = new Set<() => void>();
  private storageHandler: ((ev: StorageEvent) => void) | null = null;
  private unloadHandler: (() => void) | null = null;
  private readonly now: () => number;

  constructor(options?: { now?: () => number }) {
    this.now = options?.now ?? (() => Date.now());
    const initial = safeReadDraftMapWithStatus();
    this.drafts = initial.data;
    this.baseline = initial.ok ? { ...initial.data } : {};
    if (!initial.ok && typeof window !== "undefined") {
      this.persistenceWarning =
        "Browser draft storage is unavailable — unsent drafts are kept in memory for this session.";
    }
    this.history = safeReadMap<string[]>(HISTORY_STORAGE_KEY, "session");
    if (typeof window !== "undefined") {
      this.unloadHandler = () => {
        if (this.flushTimer !== undefined) {
          this.flush();
        }
      };
      window.addEventListener("beforeunload", this.unloadHandler);
      window.addEventListener("pagehide", this.unloadHandler);
    }
  }

  subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    if (typeof window !== "undefined" && !this.storageHandler) {
      this.storageHandler = (ev: StorageEvent) => {
        if (ev.key !== DRAFT_STORAGE_KEY) {
          return;
        }
        this.syncFromStorage();
        this.emit();
      };
      window.addEventListener("storage", this.storageHandler);
    }
    return () => {
      this.listeners.delete(listener);
      if (this.listeners.size === 0 && this.storageHandler && typeof window !== "undefined") {
        window.removeEventListener("storage", this.storageHandler);
        this.storageHandler = null;
      }
    };
  }

  private emit(): void {
    for (const listener of this.listeners) {
      listener();
    }
  }

  private bumpRevision(threadId: string): number {
    const next = (this.revisions.get(threadId) ?? 0) + 1;
    this.revisions.set(threadId, next);
    return next;
  }

  private bumpRevisionsForMergedChanges(prevDrafts: DraftMap, nextDrafts: DraftMap): boolean {
    const keys = new Set<string>([...Object.keys(prevDrafts), ...Object.keys(nextDrafts)]);
    let changed = false;
    for (const key of keys) {
      const prev = prevDrafts[key];
      const next = nextDrafts[key];
      if (!draftsEqual(prev, next) || (prev && next && prev.updatedAt !== next.updatedAt)) {
        this.bumpRevision(key);
        changed = true;
      }
    }
    return changed;
  }

  private retireReconciledClearedKeys(storedBefore: DraftMap, merged: DraftMap): void {
    for (const [key, clearedTs] of this.composerDraftClearedKeys.entries()) {
      const storedItem = storedBefore[key];
      const mergedItem = merged[key];
      // Retire once storage already reflects the deletion or a newer edit superseded the clear.
      const storageAlreadyCleared = !storedItem || isEmptyThreadDraft(storedItem);
      const supersededByNewerEdit =
        mergedItem !== undefined &&
        !isEmptyThreadDraft(mergedItem) &&
        mergedItem.updatedAt > clearedTs;
      if (storageAlreadyCleared || supersededByNewerEdit) {
        this.composerDraftClearedKeys.delete(key);
      }
    }
  }

  getClearedKeys(): ReadonlyMap<string, number> {
    return this.composerDraftClearedKeys;
  }

  getPersistenceWarning(): string | null {
    return this.persistenceWarning;
  }

  getRevision(threadId: string): number {
    if (!threadId) {
      return 0;
    }
    return this.revisions.get(threadId) ?? 0;
  }

  get(threadId: string): ThreadDraft {
    if (!threadId) {
      return { ...EMPTY_THREAD_DRAFT, attachedCommentIds: [] };
    }
    return normalizeDraft(this.drafts[threadId]);
  }

  patch(threadId: string, partial: Partial<ThreadDraft>, immediate = false): void {
    if (!threadId) {
      return;
    }
    const prev = this.get(threadId);
    const next: ThreadDraft = normalizeDraft({
      ...prev,
      ...partial,
      updatedAt: this.now(),
    });
    this.bumpRevision(threadId);
    if (isEmptyThreadDraft(next)) {
      delete this.drafts[threadId];
      this.composerDraftClearedKeys.set(threadId, next.updatedAt);
    } else {
      this.drafts[threadId] = next;
    }
    this.emit();
    if (immediate) {
      this.flush();
    } else {
      this.scheduleFlush();
    }
  }

  clear(threadId: string): void {
    if (!threadId) {
      return;
    }
    this.bumpRevision(threadId);
    delete this.drafts[threadId];
    this.composerDraftClearedKeys.set(threadId, this.now());
    this.emit();
    this.flush();
  }

  private syncFromStorage(adoptExternalForThread?: string): boolean {
    const prevDrafts = this.drafts;
    const readResult = safeReadDraftMapWithStatus();
    if (!readResult.ok) {
      return false;
    }
    const incoming = readResult.data;
    const merged = mergeComposerDraftStates(
      incoming,
      this.baseline,
      this.drafts,
      this.composerDraftClearedKeys,
    );
    if (adoptExternalForThread) {
      const incomingItem = incoming[adoptExternalForThread];
      const baseItem = this.baseline[adoptExternalForThread];
      const localItem = prevDrafts[adoptExternalForThread];
      const storageChangedExternally =
        incomingItem !== undefined &&
        !isEmptyThreadDraft(incomingItem) &&
        (!draftsEqual(incomingItem, baseItem) ||
          (baseItem !== undefined && incomingItem.updatedAt !== baseItem.updatedAt)) &&
        (!draftsEqual(incomingItem, localItem) ||
          (localItem !== undefined && incomingItem.updatedAt > localItem.updatedAt));
      if (storageChangedExternally) {
        merged[adoptExternalForThread] = normalizeDraft(incomingItem);
      }
    }
    this.retireReconciledClearedKeys(incoming, merged);
    this.drafts = merged;
    this.baseline = { ...incoming };
    return this.bumpRevisionsForMergedChanges(prevDrafts, merged);
  }

  clearIfRevision(threadId: string, expectedRevision: number): boolean {
    if (!threadId || this.getRevision(threadId) !== expectedRevision) {
      return false;
    }
    // Synchronously read and merge localStorage first so cross-tab edits whose `storage` event
    // has not fired yet advance the revision and abort clearing.
    const changed = this.syncFromStorage(threadId);
    if (changed) {
      this.emit();
    }
    if (this.getRevision(threadId) !== expectedRevision) {
      return false;
    }
    this.clear(threadId);
    return true;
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

  flush(): boolean {
    if (this.flushTimer !== undefined) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    const prevDrafts = this.drafts;
    const prevWarning = this.persistenceWarning;
    const readResult = safeReadDraftMapWithStatus();
    if (!readResult.ok) {
      if (typeof window !== "undefined") {
        this.persistenceWarning =
          "Browser draft storage is unavailable — unsent drafts are kept in memory for this session.";
      }
      if (this.persistenceWarning !== prevWarning) {
        this.emit();
      }
      return false;
    }
    const stored = readResult.data;
    const merged = mergeComposerDraftStates(
      stored,
      this.baseline,
      this.drafts,
      this.composerDraftClearedKeys,
    );
    const wrote = safeWriteMap(DRAFT_STORAGE_KEY, merged, "local");
    this.drafts = merged;
    if (wrote) {
      this.retireReconciledClearedKeys(stored, merged);
      this.baseline = { ...merged };
      this.persistenceWarning = null;
    } else {
      // Never advance baseline past what actually persisted to storage (P0-08):
      // unsent in-memory drafts remain dirty vs `stored` and are preserved across subsequent flushes.
      this.baseline = { ...stored };
      this.persistenceWarning =
        "Browser storage quota exceeded — unsent drafts are kept in memory until space is available.";
    }
    const mergedExternalChanges = this.bumpRevisionsForMergedChanges(prevDrafts, merged);
    if (mergedExternalChanges || this.persistenceWarning !== prevWarning) {
      this.emit();
    }
    return wrote;
  }

  pushHistory(threadId: string, prompt: string): void {
    const trimmed = prompt.trim();
    if (!threadId || !trimmed) {
      return;
    }
    const stored = safeReadMap<string[]>(HISTORY_STORAGE_KEY, "session");
    const merged: Record<string, string[]> = { ...this.history, ...stored };
    const localList = this.history[threadId] ?? [];
    const storedList = stored[threadId] ?? [];
    const prev = localList.length >= storedList.length ? localList : storedList;
    merged[threadId] =
      prev[prev.length - 1] !== trimmed ? [...prev, trimmed].slice(-MAX_HISTORY_PER_THREAD) : prev;

    const keys = Object.keys(merged);
    if (keys.length > MAX_STORED_THREADS) {
      const keep = keys.slice(-MAX_STORED_THREADS);
      const bounded: Record<string, string[]> = {};
      for (const k of keep) {
        bounded[k] = merged[k];
      }
      this.history = bounded;
    } else {
      this.history = merged;
    }
    safeWriteMap(HISTORY_STORAGE_KEY, this.history, "session");
  }

  getHistory(threadId: string): string[] {
    if (!threadId) {
      return [];
    }
    return this.history[threadId] ?? [];
  }

  dispose(): void {
    if (this.flushTimer !== undefined) {
      this.flush();
    }
    if (typeof window !== "undefined") {
      if (this.storageHandler) {
        window.removeEventListener("storage", this.storageHandler);
        this.storageHandler = null;
      }
      if (this.unloadHandler) {
        window.removeEventListener("beforeunload", this.unloadHandler);
        window.removeEventListener("pagehide", this.unloadHandler);
        this.unloadHandler = null;
      }
    }
    this.listeners.clear();
  }
}
