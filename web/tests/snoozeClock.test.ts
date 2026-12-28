import { createRoot, createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  SnoozeWakeClock,
  createSnoozeWakeClock,
  type SnoozeScheduleEntry,
} from "../src/runtime/snoozeClock";

afterEach(() => {
  vi.useRealTimers();
});

describe("SnoozeWakeClock", () => {
  it("schedules a single exact-deadline timer instead of polling", () => {
    vi.useFakeTimers();
    vi.setSystemTime(10_000);
    const wakes: Array<{ ids: readonly string[]; at: number }> = [];
    const clock = new SnoozeWakeClock((ids, at) => wakes.push({ ids, at }));

    clock.sync([
      { id: "th-later", snoozedUntilMs: 60_000 },
      { id: "th-soon", snoozedUntilMs: 25_000 },
      { id: "th-indefinite", snoozedUntilMs: null },
    ]);

    expect(clock.getNextDeadlineMs()).toBe(25_000);
    expect(vi.getTimerCount()).toBe(1);

    vi.advanceTimersByTime(14_999);
    expect(wakes).toHaveLength(0);

    vi.advanceTimersByTime(1);
    expect(wakes).toEqual([{ ids: ["th-soon"], at: 25_000 }]);
    expect(clock.getNextDeadlineMs()).toBe(60_000);
    expect(vi.getTimerCount()).toBe(1);

    vi.advanceTimersByTime(35_000);
    expect(wakes).toEqual([
      { ids: ["th-soon"], at: 25_000 },
      { ids: ["th-later"], at: 60_000 },
    ]);
    expect(clock.getNextDeadlineMs()).toBeNull();
    expect(vi.getTimerCount()).toBe(0);

    clock.dispose();
  });

  it("coalesces multiple elapsed deadlines into a single callback after sleep", () => {
    vi.useFakeTimers();
    let fakeNow = 10_000;
    const wakes: Array<readonly string[]> = [];
    const clock = new SnoozeWakeClock((ids) => wakes.push(ids), { now: () => fakeNow });

    clock.sync([
      { id: "th-1", snoozedUntilMs: 20_000 },
      { id: "th-2", snoozedUntilMs: 30_000 },
      { id: "th-3", snoozedUntilMs: 90_000 },
    ]);

    // Simulate laptop waking after both th-1 and th-2 expired.
    fakeNow = 50_000;
    clock.checkNow();

    expect(wakes).toEqual([["th-1", "th-2"]]);
    expect(clock.getNextDeadlineMs()).toBe(90_000);

    // Calling checkNow() again before 90_000 must not duplicate wakes for th-1/th-2.
    clock.checkNow();
    expect(wakes).toHaveLength(1);

    clock.dispose();
  });

  it("tracks reactive Solid 2.0 entries via createSnoozeWakeClock and cleans up on dispose", () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_000);
    const wakes: Array<readonly string[]> = [];

    const ctx = createRoot((rootDispose) => {
      const [entries, setEntries] = createSignal<readonly SnoozeScheduleEntry[]>([
        { id: "th-a", snoozedUntilMs: 5_000 },
      ]);
      const clock = createSnoozeWakeClock(entries, (ids) => wakes.push(ids));
      return { setEntries, clock, dispose: rootDispose };
    });

    flush();
    expect(ctx.clock.getNextDeadlineMs()).toBe(5_000);

    ctx.setEntries([
      { id: "th-a", snoozedUntilMs: 5_000 },
      { id: "th-b", snoozedUntilMs: 3_000 },
    ]);
    flush();

    expect(ctx.clock.getNextDeadlineMs()).toBe(3_000);
    vi.advanceTimersByTime(2_000);
    expect(wakes).toEqual([["th-b"]]);

    ctx.dispose();
    vi.advanceTimersByTime(10_000);
    expect(wakes).toEqual([["th-b"]]);
  });

  it("allows clearing wake dedup state via clearNotified after transient RPC failures (P2-#10)", () => {
    vi.useFakeTimers();
    let fakeNow = 10_000;
    const wakes: Array<readonly string[]> = [];
    const clock = new SnoozeWakeClock((ids) => wakes.push(ids), { now: () => fakeNow });

    clock.sync([
      { id: "th-1", snoozedUntilMs: 20_000 },
      { id: "th-2", snoozedUntilMs: 20_000 },
    ]);

    fakeNow = 25_000;
    clock.checkNow();
    expect(wakes).toEqual([["th-1", "th-2"]]);

    // Suppose th-1 failed transiently while offline; clearing notified state re-emits only th-1.
    clock.clearNotified(["th-1"]);
    clock.checkNow();
    expect(wakes).toEqual([["th-1", "th-2"], ["th-1"]]);

    clock.dispose();
  });
});
