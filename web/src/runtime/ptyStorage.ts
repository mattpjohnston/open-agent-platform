import type { PtyId, WorkspaceId } from "../generated/protocol";

export const ACTIVE_PTY_STORAGE_KEY = "oap:v2:active-ptys:v1";

export type PersistedPtyMap = Record<WorkspaceId, PtyId>;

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

export function writePersistedPtyMap(map: PersistedPtyMap): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    if (Object.keys(map).length === 0) {
      window.localStorage.removeItem(ACTIVE_PTY_STORAGE_KEY);
    } else {
      window.localStorage.setItem(ACTIVE_PTY_STORAGE_KEY, JSON.stringify(map));
    }
  } catch {
    // Ignore storage quota failures.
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
