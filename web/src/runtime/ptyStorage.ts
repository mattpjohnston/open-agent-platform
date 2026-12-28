import type { PtyId, WorkspaceId } from "../generated/protocol";

export const ACTIVE_PTY_STORAGE_KEY = "oap:v2:active-ptys:v1";
export const PTY_DRAWER_SIZE_STORAGE_KEY = "oap:v2:pty-drawer-size:v1";

export type PersistedPtyMap = Record<WorkspaceId, PtyId>;
export type PtyDrawerSize = "compact" | "default" | "tall";

export function readPersistedPtyMap(): PersistedPtyMap {
  if (typeof window === "undefined") {
    return {};
  }
  try {
    const raw = window.localStorage.getItem(ACTIVE_PTY_STORAGE_KEY);
    if (!raw) {
      return {};
    }
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const clean: PersistedPtyMap = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof k === "string" && k.length > 0 && typeof v === "string" && v.length > 0) {
        clean[k] = v;
      }
    }
    return clean;
  } catch {
    return {};
  }
}

export function writePersistedPtyMap(map: PersistedPtyMap): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  try {
    if (Object.keys(map).length === 0) {
      window.localStorage.removeItem(ACTIVE_PTY_STORAGE_KEY);
    } else {
      window.localStorage.setItem(ACTIVE_PTY_STORAGE_KEY, JSON.stringify(map));
    }
    return true;
  } catch {
    return false;
  }
}

export function setPersistedPty(workspaceId: WorkspaceId, ptyId: PtyId): void {
  if (!workspaceId || !ptyId) {
    return;
  }
  const map = readPersistedPtyMap();
  map[workspaceId] = ptyId;
  writePersistedPtyMap(map);
}

export function clearPersistedPty(workspaceId: WorkspaceId): void {
  if (!workspaceId) {
    return;
  }
  const map = readPersistedPtyMap();
  if (workspaceId in map) {
    delete map[workspaceId];
    writePersistedPtyMap(map);
  }
}

export function clearPersistedPtyById(ptyId: PtyId): void {
  if (!ptyId) {
    return;
  }
  const map = readPersistedPtyMap();
  let changed = false;
  for (const [wsId, id] of Object.entries(map)) {
    if (id === ptyId) {
      delete map[wsId];
      changed = true;
    }
  }
  if (changed) {
    writePersistedPtyMap(map);
  }
}

export function readPersistedPtySize(): PtyDrawerSize {
  if (typeof window === "undefined") {
    return "default";
  }
  try {
    const raw = window.localStorage.getItem(PTY_DRAWER_SIZE_STORAGE_KEY);
    if (raw === "compact" || raw === "default" || raw === "tall") {
      return raw;
    }
  } catch {
    // Ignore storage read failures.
  }
  return "default";
}

export function writePersistedPtySize(size: PtyDrawerSize): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  try {
    window.localStorage.setItem(PTY_DRAWER_SIZE_STORAGE_KEY, size);
    return true;
  } catch {
    return false;
  }
}
