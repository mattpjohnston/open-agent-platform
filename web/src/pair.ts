export type PairGrantScope = "baro_read_only" | "oap_viewer" | "oap_operator" | "oap_worker";

export interface ParsedPairInvite {
  hostEid: string;
  relayUrl: string;
  tailscaleUrl?: string;
  hostLabel?: string;
  scope: PairGrantScope;
  expiresAtUnix: number;
  rawInvite: string;
}

export interface FragmentExtractResult {
  found: boolean;
  stripped: boolean;
  invite?: ParsedPairInvite;
  error?: string;
}

export interface PairWasmModule {
  default?: () => Promise<unknown> | unknown;
  generate_identity_seed_hex: () => string;
  derive_endpoint_id_hex: (secretKeyHex: string) => string;
  sign_relay_token_proof?: (
    secretKeyHex: string,
    tsUnix: bigint,
    nonce: string,
    region: string,
  ) => string;
  parse_pair_invite: (input: string) => string;
  PairWasmClient: unknown;
}

export type PairWasmLoadResult =
  | {
      status: "ready";
      assetPath: string;
      module: PairWasmModule;
    }
  | {
      status: "not_supported";
      assetPath: string;
      reason: string;
    };

export interface PairStreamCursor {
  seq: number;
  eventLogId: string;
}

export interface PairCursorAdvanceResult {
  advanced: boolean;
  rotated: boolean;
  previousEventLogId?: string;
  cursor: PairStreamCursor;
}

export interface LocationLike {
  pathname: string;
  search: string;
  hash: string;
}

export interface HistoryLike {
  replaceState: (data: unknown, unused: string, url?: string | URL | null) => void;
}

export const PAIR_WASM_ASSET_PATH = "/assets/pair_wasm.js";
export const DEFAULT_PAIR_RELAY_URL = "https://pair.mattpjohnston.com";

const PAIR_INVITE_PREFIX = "pair-invite/1:";
const INVITE_VERSION_V1 = 1;
const FLAG_HAS_TAILSCALE_URL = 0x01;
const FLAG_HAS_HOST_LABEL = 0x02;
const ALLOWED_FLAGS_MASK = FLAG_HAS_TAILSCALE_URL | FLAG_HAS_HOST_LABEL;
const MAX_URL_LEN = 512;
const MAX_LABEL_LEN = 64;

function scopeFromWireByte(byte: number): PairGrantScope | null {
  switch (byte) {
    case 1:
      return "baro_read_only";
    case 2:
      return "oap_viewer";
    case 3:
      return "oap_operator";
    case 4:
      return "oap_worker";
    default:
      return null;
  }
}

function decodeBase64UrlNoPad(input: string): Uint8Array | null {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const mod = input.length % 4;
  if (mod === 1) {
    return null;
  }
  const padded =
    input.replace(/-/g, "+").replace(/_/g, "/") + (mod === 0 ? "" : "=".repeat(4 - mod));
  try {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function bytesToLowerHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function isLoopbackHostname(hostname: string): boolean {
  const norm = hostname.toLowerCase();
  return norm === "localhost" || norm === "127.0.0.1" || norm === "[::1]" || norm === "::1";
}

function hasUnsafeUrlChars(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return /[`$&;|<>()'"\\]/.test(raw);
}

export function validateInviteUrl(raw: string, requireHttps: boolean): boolean {
  if (!raw || raw.length > MAX_URL_LEN || hasUnsafeUrlChars(raw)) {
    return false;
  }
  try {
    const parsed = new URL(raw);
    if (!parsed.host || parsed.username || parsed.password) {
      return false;
    }
    if (parsed.protocol === "https:") {
      return true;
    }
    if (!requireHttps && parsed.protocol === "http:" && isLoopbackHostname(parsed.hostname)) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function formatSafeShellRelayArg(raw: string): string | null {
  const trimmed = raw.trim();
  if (!validateInviteUrl(trimmed, false)) {
    return null;
  }
  return `'${trimmed.replace(/'/g, "'\\''")}'`;
}

function decodeBinaryInvite(bytes: Uint8Array, rawInvite: string): ParsedPairInvite | null {
  if (bytes.length < 77) {
    return null;
  }
  if (bytes[0] !== INVITE_VERSION_V1) {
    return null;
  }
  const flags = bytes[1];
  if ((flags & ~ALLOWED_FLAGS_MASK) !== 0) {
    return null;
  }
  const scope = scopeFromWireByte(bytes[2]);
  if (!scope) {
    return null;
  }

  const hostEid = bytesToLowerHex(bytes.subarray(3, 35));
  // bytes[35..67] holds the single-use 256-bit join_token; kept only inside rawInvite in memory.
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const expiresBig = view.getBigUint64(67, false);
  const expiresAtUnix = Number(expiresBig);
  if (!Number.isSafeInteger(expiresAtUnix)) {
    return null;
  }

  const decoder = new TextDecoder("utf-8", { fatal: true });
  let cursor = 75;

  const readU16String = (): string | null => {
    if (cursor + 2 > bytes.length) {
      return null;
    }
    const len = view.getUint16(cursor, false);
    cursor += 2;
    if (len === 0 || len > MAX_URL_LEN || cursor + len > bytes.length) {
      return null;
    }
    try {
      const text = decoder.decode(bytes.subarray(cursor, cursor + len));
      cursor += len;
      return text;
    } catch {
      return null;
    }
  };

  const relayUrl = readU16String();
  if (!relayUrl || !validateInviteUrl(relayUrl, false)) {
    return null;
  }

  let tailscaleUrl: string | undefined;
  if ((flags & FLAG_HAS_TAILSCALE_URL) !== 0) {
    const parsedTs = readU16String();
    if (!parsedTs || !validateInviteUrl(parsedTs, true)) {
      return null;
    }
    tailscaleUrl = parsedTs;
  }

  let hostLabel: string | undefined;
  if ((flags & FLAG_HAS_HOST_LABEL) !== 0) {
    if (cursor >= bytes.length) {
      return null;
    }
    const labelLen = bytes[cursor];
    cursor += 1;
    if (labelLen > MAX_LABEL_LEN || cursor + labelLen > bytes.length) {
      return null;
    }
    try {
      hostLabel = decoder.decode(bytes.subarray(cursor, cursor + labelLen));
      cursor += labelLen;
    } catch {
      return null;
    }
  }

  if (cursor !== bytes.length) {
    return null;
  }

  return {
    hostEid,
    relayUrl,
    tailscaleUrl,
    hostLabel,
    scope,
    expiresAtUnix,
    rawInvite,
  };
}

/**
 * Parses a pairing invite carried in a URL `#fragment` (`#pair-invite/1:...` or bare `#<base64url>`).
 * Returns null for non-pairing hashes such as `#seq=42`.
 */
export function parsePairInviteFragment(rawHash: string): ParsedPairInvite | null {
  const fragment = rawHash.startsWith("#") ? rawHash.slice(1).trim() : rawHash.trim();
  if (!fragment || fragment.startsWith("seq=")) {
    return null;
  }
  const hasPrefix = fragment.startsWith(PAIR_INVITE_PREFIX);
  const b64 = hasPrefix ? fragment.slice(PAIR_INVITE_PREFIX.length) : fragment;
  const bytes = decodeBase64UrlNoPad(b64);
  if (!bytes) {
    return null;
  }
  const canonicalInvite = `${PAIR_INVITE_PREFIX}${b64}`;
  return decodeBinaryInvite(bytes, canonicalInvite);
}

/**
 * Extracts any pairing invite from `location.hash` and immediately strips the `#fragment`
 * via `history.replaceState` BEFORE any network request occurs, keeping `join_token` out of
 * browser history, Referer headers, and HTTP requests.
 */
export function extractAndStripPairInviteFromLocation(
  loc: LocationLike | undefined = typeof window !== "undefined" ? window.location : undefined,
  hist: HistoryLike | undefined = typeof window !== "undefined" ? window.history : undefined,
): FragmentExtractResult {
  if (!loc || !loc.hash) {
    return { found: false, stripped: false };
  }
  const rawHash = loc.hash;
  const fragment = rawHash.startsWith("#") ? rawHash.slice(1).trim() : rawHash.trim();
  if (!fragment || fragment.startsWith("seq=")) {
    return { found: false, stripped: false };
  }

  const parsed = parsePairInviteFragment(rawHash);
  const explicitPrefix = fragment.startsWith(PAIR_INVITE_PREFIX);
  if (!parsed && !explicitPrefix) {
    return { found: false, stripped: false };
  }

  let stripped = false;
  if (hist && typeof hist.replaceState === "function") {
    const cleanUrl = `${loc.pathname || "/"}${loc.search || ""}`;
    hist.replaceState(null, "", cleanUrl);
    stripped = true;
  }

  if (!parsed) {
    return {
      found: true,
      stripped,
      error: "malformed pairing invite fragment",
    };
  }
  return {
    found: true,
    stripped,
    invite: parsed,
  };
}

function isPairWasmModule(candidate: unknown): candidate is PairWasmModule {
  if (!candidate || typeof candidate !== "object") {
    return false;
  }
  const mod = candidate as Record<string, unknown>;
  return (
    typeof mod.generate_identity_seed_hex === "function" &&
    typeof mod.derive_endpoint_id_hex === "function" &&
    typeof mod.parse_pair_invite === "function" &&
    mod.PairWasmClient !== undefined
  );
}

/**
 * Lazily loads optional `/assets/pair_wasm.js` from `'self'` (preserving strict `script-src 'self'` CSP).
 * Degrades cleanly to `{ status: "not_supported" }` when the optional WASM bundle is absent.
 */
export async function loadPairWasm(
  importer: (specifier: string) => Promise<unknown> = (spec) => import(spec),
): Promise<PairWasmLoadResult> {
  try {
    const loaded = await importer(PAIR_WASM_ASSET_PATH);
    if (!isPairWasmModule(loaded)) {
      return {
        status: "not_supported",
        assetPath: PAIR_WASM_ASSET_PATH,
        reason: "optional pair-wasm module missing required exports",
      };
    }
    if (typeof loaded.default === "function") {
      await loaded.default();
    }
    return {
      status: "ready",
      assetPath: PAIR_WASM_ASSET_PATH,
      module: loaded,
    };
  } catch (err) {
    return {
      status: "not_supported",
      assetPath: PAIR_WASM_ASSET_PATH,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Preserves contiguous `(seq, eventLogId)` replay progress across disconnects and detects
 * host event log rotation cleanly so the PWA resyncs without losing or duplicating events.
 */
export class PairReplayCursor {
  private seq: number;
  private eventLogId: string;

  constructor(initial?: Partial<PairStreamCursor>) {
    const initSeq = initial?.seq ?? 0;
    this.seq = Number.isFinite(initSeq) && initSeq > 0 ? Math.floor(initSeq) : 0;
    this.eventLogId = typeof initial?.eventLogId === "string" ? initial.eventLogId : "";
  }

  snapshot(): PairStreamCursor {
    return { seq: this.seq, eventLogId: this.eventLogId };
  }

  advance(seq: number, eventLogId: string): PairCursorAdvanceResult {
    const normalizedSeq = Number.isFinite(seq) && seq >= 0 ? Math.floor(seq) : 0;
    const normalizedLog = typeof eventLogId === "string" ? eventLogId.trim() : "";
    if (!this.eventLogId) {
      this.eventLogId = normalizedLog;
      this.seq = normalizedSeq;
      return { advanced: true, rotated: false, cursor: this.snapshot() };
    }
    if (normalizedLog && this.eventLogId !== normalizedLog) {
      const prev = this.eventLogId;
      this.eventLogId = normalizedLog;
      this.seq = normalizedSeq;
      return {
        advanced: true,
        rotated: true,
        previousEventLogId: prev,
        cursor: this.snapshot(),
      };
    }
    if (normalizedSeq > this.seq) {
      this.seq = normalizedSeq;
      return { advanced: true, rotated: false, cursor: this.snapshot() };
    }
    return { advanced: false, rotated: false, cursor: this.snapshot() };
  }

  toQueryString(): string {
    const params = new URLSearchParams();
    params.set("after_seq", String(this.seq));
    if (this.eventLogId) {
      params.set("event_log_id", this.eventLogId);
    }
    return params.toString();
  }

  reset(): void {
    this.seq = 0;
    this.eventLogId = "";
  }
}
