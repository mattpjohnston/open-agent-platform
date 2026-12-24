import type { UnifiedSessionRecord } from "../api";

const VISITED_STORAGE_KEY = "oap:cockpit:visited:v1";

export type SnoozePreset = "1h" | "tomorrow" | "until_needed";

export function readVisitedMap(): Record<string, string> {
  if (typeof window === "undefined") {
    return {};
  }
  try {
    const raw = window.localStorage.getItem(VISITED_STORAGE_KEY);
    if (!raw) {
      return {};
    }
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, string>;
    }
  } catch {
    // Ignore storage error.
  }
  return {};
}

export function writeVisitedMap(map: Record<string, string>): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(VISITED_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage error.
  }
}

export function hasUnseenCompletion(
  sess: UnifiedSessionRecord,
  visitedMap: Record<string, string>,
  selectedId: string,
): boolean {
  if (sess.id === selectedId) {
    return false;
  }
  if (sess.triage_bucket !== "verified" && sess.triage_bucket !== "needs_approval") {
    return false;
  }
  const visitedAt = visitedMap[sess.id];
  if (!visitedAt) {
    return sess.triage_bucket === "verified" && sess.turn_count > 0;
  }
  const updatedMs = Date.parse(sess.updated_at);
  const visitedMs = Date.parse(visitedAt);
  if (!Number.isFinite(updatedMs) || !Number.isFinite(visitedMs)) {
    return false;
  }
  return updatedMs > visitedMs + 1000;
}

/**
 * Calm attention hygiene: settled (verified & already read), snoozed, and archived rows
 * visually recede so `Needs Approval`, selected, and unread-completion rows stand out naturally.
 */
export function shouldRecedeSessionRow(
  sess: UnifiedSessionRecord,
  isSelected: boolean,
  hasUnread: boolean,
): boolean {
  if (isSelected || hasUnread) {
    return false;
  }
  if (sess.triage_bucket === "needs_approval") {
    return false;
  }
  return (
    sess.triage_bucket === "snoozed" ||
    sess.triage_bucket === "archived" ||
    sess.triage_bucket === "verified"
  );
}

export function computeSnoozeUntilISO(preset: SnoozePreset, now = new Date()): string {
  if (preset === "until_needed") {
    return "until_needed";
  }
  if (preset === "1h") {
    return new Date(now.getTime() + 60 * 60 * 1000).toISOString();
  }
  // Tomorrow at 09:00 local time.
  const next = new Date(now.getTime());
  next.setDate(next.getDate() + 1);
  next.setHours(9, 0, 0, 0);
  return next.toISOString();
}

export function formatSnoozeLabel(snoozeUntil?: string): string {
  if (!snoozeUntil) {
    return "";
  }
  if (snoozeUntil === "until_needed") {
    return "Until needed";
  }
  const d = new Date(snoozeUntil);
  if (Number.isNaN(d.getTime())) {
    return snoozeUntil;
  }
  return `Until ${d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
}
