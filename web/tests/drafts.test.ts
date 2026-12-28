import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ComposerDraftStore,
  EMPTY_THREAD_DRAFT,
  isEmptyThreadDraft,
  mergeComposerDraftStates,
  type DraftMap,
} from "../src/runtime/drafts";

afterEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
  vi.useRealTimers();
});

describe("ComposerDraftStore & 3-way cross-tab merge", () => {
  it("merges sibling tab edits on different threads without clobbering either", () => {
    const baseline: DraftMap = {
      "th-1": {
        text: "original",
        delivery: "steer",
        interactionMode: "build",
        attachedCommentIds: [],
        updatedAt: 100,
      },
    };
    const stored: DraftMap = {
      ...baseline,
      "th-2": {
        text: "tab B draft on th-2",
        delivery: "queue",
        interactionMode: "plan",
        attachedCommentIds: ["rc-2"],
        updatedAt: 200,
      },
    };
    const local: DraftMap = {
      "th-1": {
        text: "tab A updated th-1",
        delivery: "steer",
        interactionMode: "build",
        attachedCommentIds: ["rc-1"],
        updatedAt: 250,
      },
    };

    const merged = mergeComposerDraftStates(stored, baseline, local, new Map());
    expect(merged["th-1"]?.text).toBe("tab A updated th-1");
    expect(merged["th-1"]?.attachedCommentIds).toEqual(["rc-1"]);
    expect(merged["th-2"]?.text).toBe("tab B draft on th-2");
    expect(merged["th-2"]?.delivery).toBe("queue");
    expect(merged["th-2"]?.interactionMode).toBe("plan");
  });

  it("uses composerDraftClearedKeys to block stale drafts and attachments from resurrecting", () => {
    const stored: DraftMap = {
      "th-1": {
        text: "stale draft from other tab",
        delivery: "queue",
        interactionMode: "build",
        attachedCommentIds: ["stale-comment"],
        updatedAt: 150,
      },
    };
    const baseline: DraftMap = {};
    const local: DraftMap = {};
    const cleared = new Map<string, number>([["th-1", 200]]);

    const afterClear = mergeComposerDraftStates(stored, baseline, local, cleared);
    expect(afterClear["th-1"]).toBeUndefined();

    // If this tab types a brand-new draft after clear, it starts fresh with zero stale attachments.
    const freshLocal: DraftMap = {
      "th-1": {
        text: "brand new message",
        delivery: "steer",
        interactionMode: "build",
        attachedCommentIds: [],
        updatedAt: 260,
      },
    };
    const afterRetype = mergeComposerDraftStates(stored, baseline, freshLocal, cleared);
    expect(afterRetype["th-1"]?.text).toBe("brand new message");
    expect(afterRetype["th-1"]?.attachedCommentIds).toEqual([]);
  });

  it("preserves a genuinely newer cross-tab edit authored after clear timestamp", () => {
    const stored: DraftMap = {
      "th-1": {
        text: "newer tab B edit",
        delivery: "steer",
        interactionMode: "plan",
        attachedCommentIds: [],
        updatedAt: 500,
      },
    };
    const cleared = new Map<string, number>([["th-1", 300]]);
    const merged = mergeComposerDraftStates(stored, {}, {}, cleared);
    expect(merged["th-1"]?.text).toBe("newer tab B edit");
    expect(merged["th-1"]?.interactionMode).toBe("plan");
  });

  it("persists drafts per thread, clears cleanly on send, and survives cross-tab storage events", () => {
    let clock = 1_000;
    const store = new ComposerDraftStore({ now: () => clock });
    const notify = vi.fn();
    const unsub = store.subscribe(notify);

    store.patch("th-a", { text: "Draft A", delivery: "queue", attachedCommentIds: ["c-1"] }, true);
    expect(store.get("th-a").text).toBe("Draft A");
    expect(store.get("th-a").delivery).toBe("queue");
    expect(isEmptyThreadDraft(EMPTY_THREAD_DRAFT)).toBe(true);

    // Send clears the draft and records composerDraftClearedKeys.
    clock = 2_000;
    store.clear("th-a");
    expect(store.get("th-a").text).toBe("");
    expect(store.getClearedKeys().get("th-a")).toBe(2_000);

    // Simulated stale storage event from another tab (older updatedAt) must NOT resurrect th-a.
    window.localStorage.setItem(
      "oap:v2:composer-drafts:v1",
      JSON.stringify({
        "th-a": {
          text: "stale zombie text",
          delivery: "queue",
          interactionMode: "build",
          attachedCommentIds: ["c-1"],
          updatedAt: 1_500,
        },
        "th-b": {
          text: "sibling thread draft",
          delivery: "steer",
          interactionMode: "build",
          attachedCommentIds: [],
          updatedAt: 1_800,
        },
      }),
    );
    window.dispatchEvent(new StorageEvent("storage", { key: "oap:v2:composer-drafts:v1" }));

    expect(store.get("th-a").text).toBe("");
    expect(store.get("th-b").text).toBe("sibling thread draft");
    expect(notify).toHaveBeenCalled();

    store.pushHistory("th-a", "first prompt");
    store.pushHistory("th-a", "second prompt");
    expect(store.getHistory("th-a")).toEqual(["first prompt", "second prompt"]);

    unsub();
    store.dispose();
  });

  it("guards draft clears by revision, retires reconciled cleared keys, and flushes on beforeunload/dispose (M8)", () => {
    vi.useFakeTimers();
    let clock = 1_000;
    const store = new ComposerDraftStore({ now: () => clock });

    store.patch("th-1", { text: "first prompt" }, true);
    const revBeforeSend = store.getRevision("th-1");

    // User edits the draft while thread.send is in flight -> revision advances.
    clock = 1_500;
    store.patch("th-1", { text: "second prompt typed mid-flight" });
    expect(store.clearIfRevision("th-1", revBeforeSend)).toBe(false);
    expect(store.get("th-1").text).toBe("second prompt typed mid-flight");

    // Debounced write flushes cleanly on beforeunload without waiting for timer.
    window.dispatchEvent(new Event("beforeunload"));
    const savedBeforeUnload = JSON.parse(
      window.localStorage.getItem("oap:v2:composer-drafts:v1") ?? "{}",
    ) as DraftMap;
    expect(savedBeforeUnload["th-1"]?.text).toBe("second prompt typed mid-flight");

    // Matching revision clears cleanly.
    clock = 2_000;
    const currentRev = store.getRevision("th-1");
    expect(store.clearIfRevision("th-1", currentRev)).toBe(true);
    expect(store.get("th-1").text).toBe("");
    expect(store.getClearedKeys().has("th-1")).toBe(true);

    // Once storage confirms reconciliation (key absent in storage), cleared key retires cleanly!
    store.flush();
    expect(store.getClearedKeys().has("th-1")).toBe(false);

    // Debounced write also flushes on dispose().
    clock = 3_000;
    store.patch("th-2", { text: "pending on unmount" });
    store.dispose();
    const savedOnDispose = JSON.parse(
      window.localStorage.getItem("oap:v2:composer-drafts:v1") ?? "{}",
    ) as DraftMap;
    expect(savedOnDispose["th-2"]?.text).toBe("pending on unmount");
  });

  it("increments revision on cross-tab storage events and flush merges so Tab A send cannot clear Tab B edits (M8)", () => {
    vi.useFakeTimers();
    let clock = 1_000;
    const tabA = new ComposerDraftStore({ now: () => clock });
    const notify = vi.fn();
    const unsub = tabA.subscribe(notify);

    // Sub-case A: Tab A writes and flushes, then starts an in-flight thread.send holding revA.
    tabA.patch("th-1", { text: "Tab A original prompt" }, true);
    const revBeforeSendA = tabA.getRevision("th-1");

    // Tab B edits the same thread in localStorage and fires a cross-tab storage event.
    window.localStorage.setItem(
      "oap:v2:composer-drafts:v1",
      JSON.stringify({
        "th-1": {
          text: "Tab B newer follow-up",
          delivery: "queue",
          interactionMode: "build",
          attachedCommentIds: [],
          updatedAt: 1_500,
        },
      }),
    );
    window.dispatchEvent(new StorageEvent("storage", { key: "oap:v2:composer-drafts:v1" }));

    expect(tabA.get("th-1").text).toBe("Tab B newer follow-up");
    expect(tabA.getRevision("th-1")).toBeGreaterThan(revBeforeSendA);
    // Tab A's late thread.send ack MUST NOT clear Tab B's newer text.
    expect(tabA.clearIfRevision("th-1", revBeforeSendA)).toBe(false);
    expect(tabA.get("th-1").text).toBe("Tab B newer follow-up");
    const persistedAfterAck = JSON.parse(
      window.localStorage.getItem("oap:v2:composer-drafts:v1") ?? "{}",
    ) as DraftMap;
    expect(persistedAfterAck["th-1"]?.text).toBe("Tab B newer follow-up");

    // Sub-case B: Tab B writes to localStorage before any storage event fires; Tab A flushes.
    clock = 2_000;
    tabA.patch("th-2", { text: "Tab A second thread" }, true);
    const revBeforeSendB = tabA.getRevision("th-2");
    notify.mockClear();

    const currentStored = JSON.parse(
      window.localStorage.getItem("oap:v2:composer-drafts:v1") ?? "{}",
    ) as DraftMap;
    currentStored["th-2"] = {
      text: "Tab B edit merged during flush",
      delivery: "steer",
      interactionMode: "plan",
      attachedCommentIds: [],
      updatedAt: 2_500,
    };
    window.localStorage.setItem("oap:v2:composer-drafts:v1", JSON.stringify(currentStored));

    // A debounced flush from editing another thread merges Tab B's edit and bumps th-2's revision.
    clock = 2_600;
    tabA.patch("th-3", { text: "unrelated thread edit" });
    vi.advanceTimersByTime(120);

    expect(tabA.get("th-2").text).toBe("Tab B edit merged during flush");
    expect(tabA.getRevision("th-2")).toBeGreaterThan(revBeforeSendB);
    expect(notify).toHaveBeenCalled();
    expect(tabA.clearIfRevision("th-2", revBeforeSendB)).toBe(false);
    expect(tabA.get("th-2").text).toBe("Tab B edit merged during flush");

    // Sub-case C: Tab A's own debounced flush does NOT spuriously bump its own revision.
    clock = 3_000;
    tabA.patch("th-4", { text: "Tab A self-flushed prompt" });
    const revBeforeFlush = tabA.getRevision("th-4");
    vi.advanceTimersByTime(120);
    expect(tabA.getRevision("th-4")).toBe(revBeforeFlush);
    expect(tabA.clearIfRevision("th-4", revBeforeFlush)).toBe(true);
    expect(tabA.get("th-4").text).toBe("");

    unsub();
    tabA.dispose();
  });

  it("stores prompt recall history in sessionStorage (never localStorage) with in-memory fallback (L4)", () => {
    const store = new ComposerDraftStore();
    store.patch("th-1", { text: "unsent draft stays in localStorage" }, true);
    store.pushHistory("th-1", "first recalled prompt");
    store.pushHistory("th-1", "second recalled prompt");

    expect(window.localStorage.getItem("oap:v2:prompt-history:v1")).toBeNull();
    expect(window.localStorage.getItem("oap:v2:composer-drafts:v1")).toContain(
      "unsent draft stays in localStorage",
    );

    const sessionHistory = JSON.parse(
      window.sessionStorage.getItem("oap:v2:prompt-history:v1") ?? "{}",
    ) as Record<string, string[]>;
    expect(sessionHistory["th-1"]).toEqual(["first recalled prompt", "second recalled prompt"]);

    // Another store instance in the same tab session reads recall history from sessionStorage.
    const sameSessionStore = new ComposerDraftStore();
    expect(sameSessionStore.getHistory("th-1")).toEqual([
      "first recalled prompt",
      "second recalled prompt",
    ]);
    sameSessionStore.dispose();
    store.dispose();

    // When sessionStorage is unavailable/throws, history cleanly falls back to in-memory storage.
    const originalDescriptor = Object.getOwnPropertyDescriptor(window, "sessionStorage");
    Object.defineProperty(window, "sessionStorage", {
      configurable: true,
      get() {
        throw new DOMException("sessionStorage disabled", "SecurityError");
      },
    });
    try {
      const memStore = new ComposerDraftStore();
      memStore.pushHistory("th-mem", "ephemeral prompt 1");
      memStore.pushHistory("th-mem", "ephemeral prompt 2");
      expect(memStore.getHistory("th-mem")).toEqual(["ephemeral prompt 1", "ephemeral prompt 2"]);
      expect(window.localStorage.getItem("oap:v2:prompt-history:v1")).toBeNull();
      memStore.dispose();
    } finally {
      if (originalDescriptor) {
        Object.defineProperty(window, "sessionStorage", originalDescriptor);
      }
    }
  });

  it("synchronously reconciles localStorage in clearIfRevision before clearing so Tab B edits without a storage event are never wiped (Astra H9)", () => {
    vi.useFakeTimers();
    let clock = 1_000;
    const tabA = new ComposerDraftStore({ now: () => clock });
    const notify = vi.fn();
    const unsub = tabA.subscribe(notify);

    // Case 1: Tab A flushed before sending; Tab B writes localStorage directly with NO storage event.
    tabA.patch("th-1", { text: "Tab A sent prompt" }, true);
    const revA1 = tabA.getRevision("th-1");
    notify.mockClear();

    window.localStorage.setItem(
      "oap:v2:composer-drafts:v1",
      JSON.stringify({
        "th-1": {
          text: "Tab B direct edit without storage event",
          delivery: "queue",
          interactionMode: "build",
          attachedCommentIds: [],
          updatedAt: 1_500,
        },
      }),
    );

    clock = 2_000;
    expect(tabA.clearIfRevision("th-1", revA1)).toBe(false);
    expect(tabA.getRevision("th-1")).toBeGreaterThan(revA1);
    expect(tabA.get("th-1").text).toBe("Tab B direct edit without storage event");
    expect(notify).toHaveBeenCalled();
    const persisted1 = JSON.parse(
      window.localStorage.getItem("oap:v2:composer-drafts:v1") ?? "{}",
    ) as DraftMap;
    expect(persisted1["th-1"]?.text).toBe("Tab B direct edit without storage event");

    // Case 2: Tab A had an unflushed debounced edit when sending; Tab B writes localStorage directly.
    clock = 2_200;
    tabA.patch("th-2", { text: "Tab A quick debounced send" });
    const revA2 = tabA.getRevision("th-2");

    const storedMap = JSON.parse(
      window.localStorage.getItem("oap:v2:composer-drafts:v1") ?? "{}",
    ) as DraftMap;
    storedMap["th-2"] = {
      text: "Tab B newer edit before debounce flush",
      delivery: "steer",
      interactionMode: "plan",
      attachedCommentIds: [],
      updatedAt: 2_500,
    };
    window.localStorage.setItem("oap:v2:composer-drafts:v1", JSON.stringify(storedMap));

    clock = 2_600;
    expect(tabA.clearIfRevision("th-2", revA2)).toBe(false);
    expect(tabA.getRevision("th-2")).toBeGreaterThan(revA2);
    expect(tabA.get("th-2").text).toBe("Tab B newer edit before debounce flush");
    vi.advanceTimersByTime(120);
    const persisted2 = JSON.parse(
      window.localStorage.getItem("oap:v2:composer-drafts:v1") ?? "{}",
    ) as DraftMap;
    expect(persisted2["th-2"]?.text).toBe("Tab B newer edit before debounce flush");

    // Case 3: Solo Tab A send with no concurrent Tab B edit still clears cleanly.
    clock = 3_000;
    tabA.patch("th-3", { text: "Solo prompt" });
    const revA3 = tabA.getRevision("th-3");
    expect(tabA.clearIfRevision("th-3", revA3)).toBe(true);
    expect(tabA.get("th-3").text).toBe("");
    const persisted3 = JSON.parse(
      window.localStorage.getItem("oap:v2:composer-drafts:v1") ?? "{}",
    ) as DraftMap;
    expect(persisted3["th-3"]).toBeUndefined();

    unsub();
    tabA.dispose();
  });

  it("preserves unsent in-memory drafts and does not advance baseline on localStorage QuotaExceededError (P0-08)", () => {
    let clock = 1_000;
    const store = new ComposerDraftStore({ now: () => clock });
    const notify = vi.fn();
    const unsub = store.subscribe(notify);

    let failWrites = true;
    const backing = new Map<string, string>();
    const setItemSpy = vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (
      this: Storage,
      key: string,
      value: string,
    ) {
      if (this === window.localStorage) {
        if (failWrites) {
          throw new DOMException("Storage quota exceeded", "QuotaExceededError");
        }
        backing.set(key, value);
      }
    });
    const getItemSpy = vi.spyOn(Storage.prototype, "getItem").mockImplementation(function (
      this: Storage,
      key: string,
    ) {
      if (this === window.localStorage) {
        return backing.get(key) ?? null;
      }
      return null;
    });

    try {
      // Save draft A while quota is full -> flush returns false and sets warning, draft A stays in memory.
      store.patch("th-a", { text: "unfinished draft A" }, true);
      expect(store.get("th-a").text).toBe("unfinished draft A");
      expect(store.getPersistenceWarning()).toContain("quota");

      // Save draft B while quota is STILL full -> baseline never advanced, so draft A MUST NOT be erased!
      clock = 2_000;
      store.patch("th-b", { text: "draft B" }, true);
      expect(store.get("th-a").text).toBe("unfinished draft A");
      expect(store.get("th-b").text).toBe("draft B");

      // Once quota frees up, subsequent flush persists BOTH drafts and clears warning.
      failWrites = false;
      expect(store.flush()).toBe(true);
      expect(store.getPersistenceWarning()).toBeNull();
      const persisted = JSON.parse(backing.get("oap:v2:composer-drafts:v1") ?? "{}") as DraftMap;
      expect(persisted["th-a"]?.text).toBe("unfinished draft A");
      expect(persisted["th-b"]?.text).toBe("draft B");
    } finally {
      setItemSpy.mockRestore();
      getItemSpy.mockRestore();
      unsub();
      store.dispose();
    }
  });

  it("retains in-memory drafts when localStorage reads throw SecurityError (P0-08)", () => {
    const store = new ComposerDraftStore();
    store.patch("th-sec", { text: "safe in memory" });

    const originalDescriptor = Object.getOwnPropertyDescriptor(window, "localStorage");
    Object.defineProperty(window, "localStorage", {
      configurable: true,
      get() {
        throw new DOMException("localStorage disabled", "SecurityError");
      },
    });
    try {
      expect(store.flush()).toBe(false);
      expect(store.get("th-sec").text).toBe("safe in memory");
      expect(store.getPersistenceWarning()).toContain("unavailable");
      store.dispose();
    } finally {
      if (originalDescriptor) {
        Object.defineProperty(window, "localStorage", originalDescriptor);
      }
    }
  });
});
