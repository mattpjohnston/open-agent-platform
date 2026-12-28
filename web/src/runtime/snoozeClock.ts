import { createEffect, flush, onSettled } from "solid-js";

export interface SnoozeScheduleEntry {
  readonly id: string;
  readonly snoozedUntilMs: number | null;
}

export interface SnoozeWakeClockOptions {
  readonly now?: () => number;
}

const MAX_TIMEOUT_MS = 2_147_483_647;

/**
 * Single exact-deadline coalesced wake scheduler for snoozed threads.
 *
 * Replaces 1-second polling with one timer aimed at the earliest active deadline.
 * When multiple deadlines elapse together (for example, after laptop sleep or tab
 * suspension), every due thread ID is delivered in a single coalesced callback.
 */
export class SnoozeWakeClock {
  private entries: readonly SnoozeScheduleEntry[] = [];
  private timer: ReturnType<typeof setTimeout> | undefined;
  private nextDeadlineMs: number | null = null;
  private readonly notifiedUntil = new Map<string, number>();
  private readonly onWake: (dueIds: readonly string[], nowMs: number) => void;
  private readonly now: () => number;
  private disposed = false;

  constructor(
    onWake: (dueIds: readonly string[], nowMs: number) => void,
    options?: SnoozeWakeClockOptions,
  ) {
    this.onWake = onWake;
    this.now = options?.now ?? (() => Date.now());
  }

  sync(entries: readonly SnoozeScheduleEntry[]): void {
    if (this.disposed) {
      return;
    }
    this.entries = entries;
    // Prune notification memory for threads that were unsnoozed or re-snoozed to a new deadline.
    const activeIds = new Set<string>();
    for (const entry of entries) {
      activeIds.add(entry.id);
      const prevNotified = this.notifiedUntil.get(entry.id);
      if (
        prevNotified !== undefined &&
        (entry.snoozedUntilMs === null || entry.snoozedUntilMs !== prevNotified)
      ) {
        this.notifiedUntil.delete(entry.id);
      }
    }
    for (const knownId of this.notifiedUntil.keys()) {
      if (!activeIds.has(knownId)) {
        this.notifiedUntil.delete(knownId);
      }
    }
    this.checkNow();
  }

  checkNow(): void {
    if (this.disposed) {
      return;
    }
    this.clearTimer();
    const currentMs = this.now();
    const dueIds: string[] = [];
    let earliestFuture: number | null = null;

    for (const entry of this.entries) {
      const target = entry.snoozedUntilMs;
      if (target === null || !Number.isFinite(target)) {
        continue;
      }
      if (this.notifiedUntil.get(entry.id) === target) {
        continue;
      }
      if (target <= currentMs) {
        dueIds.push(entry.id);
        this.notifiedUntil.set(entry.id, target);
      } else if (earliestFuture === null || target < earliestFuture) {
        earliestFuture = target;
      }
    }

    if (dueIds.length > 0) {
      this.onWake(dueIds, currentMs);
      flush();
    }

    this.nextDeadlineMs = earliestFuture;
    if (earliestFuture !== null && !this.disposed) {
      const remaining = Math.max(0, earliestFuture - this.now());
      const delay = Math.min(remaining, MAX_TIMEOUT_MS);
      this.timer = setTimeout(() => {
        this.timer = undefined;
        this.checkNow();
      }, delay);
    }
  }

  getNextDeadlineMs(): number | null {
    return this.nextDeadlineMs;
  }

  hasScheduledTimer(): boolean {
    return this.timer !== undefined;
  }

  /**
   * Clears wake-dedup memory for thread IDs whose wake RPC failed transiently so a later
   * `checkNow()` (for example after reconnect) can re-emit them cleanly.
   */
  clearNotified(ids: readonly string[]): void {
    for (const id of ids) {
      this.notifiedUntil.delete(id);
    }
  }

  dispose(): void {
    this.disposed = true;
    this.clearTimer();
    this.entries = [];
    this.notifiedUntil.clear();
  }

  private clearTimer(): void {
    if (this.timer !== undefined) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    this.nextDeadlineMs = null;
  }
}

/**
 * Reactive Solid 2.0 wrapper around `SnoozeWakeClock`.
 * Automatically reschedules when snoozed entries change and coalesces wakes on
 * `visibilitychange` when the page returns to the foreground.
 */
export function createSnoozeWakeClock(
  getEntries: () => readonly SnoozeScheduleEntry[],
  onWake: (dueIds: readonly string[], nowMs: number) => void,
  options?: SnoozeWakeClockOptions,
): SnoozeWakeClock {
  const clock = new SnoozeWakeClock(onWake, options);

  createEffect(getEntries, (entries) => {
    clock.sync(entries);
  });

  onSettled(() => {
    const onVisibilityChange = (): void => {
      if (typeof document !== "undefined" && document.visibilityState === "visible") {
        clock.checkNow();
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    return () => {
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
      clock.dispose();
    };
  });

  return clock;
}
