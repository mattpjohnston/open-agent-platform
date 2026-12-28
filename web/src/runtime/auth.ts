export interface AuthStatusResponse {
  readonly auth_required: boolean;
  readonly authenticated: boolean;
}

export interface AuthExchangeResult {
  readonly ok: boolean;
  readonly error?: string;
}

/**
 * Queries `/api/v1/auth/status` using same-origin cookies so the SPA can decide whether
 * to display the sign-in modal before opening `/ws`.
 */
export async function checkAuthStatus(
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<AuthStatusResponse | null> {
  if (typeof fetchImpl !== "function") {
    return null;
  }
  try {
    const res = await fetchImpl("/api/v1/auth/status", {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      return null;
    }
    const body = (await res.json()) as unknown;
    if (!body || typeof body !== "object") {
      return null;
    }
    const record = body as Record<string, unknown>;
    if (typeof record.auth_required !== "boolean" || typeof record.authenticated !== "boolean") {
      return null;
    }
    return {
      auth_required: record.auth_required,
      authenticated: record.authenticated,
    };
  } catch {
    return null;
  }
}

/**
 * Exchanges a bearer token for an `HttpOnly; SameSite=Strict` session cookie via
 * `POST /api/v1/auth/exchange`. Never stores the token in Web Storage or URL query params.
 */
export async function exchangeAuthToken(
  token: string,
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<AuthExchangeResult> {
  const trimmed = token.trim();
  if (!trimmed) {
    return { ok: false, error: "Enter the access token shown by oap server." };
  }
  if (typeof fetchImpl !== "function") {
    return { ok: false, error: "Browser fetch API is unavailable." };
  }
  try {
    const res = await fetchImpl("/api/v1/auth/exchange", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ token: trimmed }),
    });
    if (res.ok) {
      return { ok: true };
    }
    if (res.status === 401 || res.status === 403) {
      return { ok: false, error: "Token rejected. Check the token from oap server and retry." };
    }
    return { ok: false, error: `Sign-in failed (HTTP ${res.status}).` };
  } catch {
    return { ok: false, error: "Could not reach the server to exchange the token." };
  }
}

export async function logoutAuth(fetchImpl: typeof fetch = globalThis.fetch): Promise<boolean> {
  if (typeof fetchImpl !== "function") {
    return false;
  }
  try {
    const res = await fetchImpl("/api/v1/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
    });
    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Reads a one-time `#token=...` URL fragment (if present) and immediately strips the hash
 * via `history.replaceState` so it does not remain in the address bar or navigation history.
 */
export function extractAndStripBootstrapToken(
  win: Pick<Window, "location" | "history"> | undefined = typeof window !== "undefined"
    ? window
    : undefined,
): string | null {
  if (!win?.location?.hash) {
    return null;
  }
  const rawHash = win.location.hash.startsWith("#")
    ? win.location.hash.slice(1)
    : win.location.hash;
  if (!rawHash) {
    return null;
  }
  const params = new URLSearchParams(rawHash);
  const token = params.get("token");
  if (!token) {
    return null;
  }
  params.delete("token");
  const remaining = params.toString();
  const nextUrl = `${win.location.pathname}${win.location.search}${remaining ? `#${remaining}` : ""}`;
  try {
    win.history.replaceState(null, "", nextUrl);
  } catch {
    // Ignore history API restrictions in non-standard embeds.
  }
  const trimmed = token.trim();
  return trimmed.length > 0 ? trimmed : null;
}
