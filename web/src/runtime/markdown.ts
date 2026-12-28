/**
 * Pure, linear-time, CSP-safe static-HTML Markdown renderer and true-LRU
 * byte-bounded cache for assistant transcript islands.
 *
 * Security & CSP invariants:
 * - ZERO raw HTML passthrough: every untrusted character is HTML-escaped.
 * - ZERO `<style>` tags and ZERO `style="..."` attributes (`style-src 'self'`).
 * - ZERO inline event handlers (`onclick`, `onerror`, etc.): copy-code and
 *   copy-path buttons use `data-copy-code` / `data-copy-path` delegated in `ThreadView`.
 * - Relative URLs validated via `new URL(href, "https://oap.invalid")` with
 *   exact origin match, rejecting backslashes, control chars, and `//`.
 * - Bounded table cells/rows, bounded inline scan, and 512 KiB rendered HTML
 *   budget with clean escaped-text fallback.
 */

const MAX_CACHE_ENTRIES = 512;
const MAX_CACHE_BYTES = 2 * 1024 * 1024;
const MAX_SINGLE_CACHE_ENTRY_BYTES = 256 * 1024;
const MAX_MARKDOWN_INPUT_CHARS = 256 * 1024;
const MAX_RENDERED_HTML_BYTES = 512 * 1024;
const MAX_INLINE_DEPTH = 6;
const MAX_INLINE_SCAN_CHARS = 4096;
// Each run length is searched separately, so an unlimited length would mean unlimited passes.
const MAX_BACKTICK_RUN = 16;
const MAX_LIST_DEPTH = 6;
const MAX_LIST_ITEMS = 500;
const MAX_TABLE_COLS = 32;
const MAX_TABLE_ROWS = 200;
const MAX_TABLE_CELLS = 2000;

export interface MarkdownIslandBlocks {
  readonly completedBlocks: readonly string[];
  readonly tailBlock: string;
}

interface MarkdownCacheEntry {
  readonly length: number;
  readonly source: string;
  readonly fullHtml: string;
  readonly completedBlocks: readonly string[];
  readonly tailBlock: string;
  readonly bytes: number;
}

interface FenceOpen {
  readonly char: string;
  readonly len: number;
  readonly lang: string;
}

/**
 * Where the last search for one token stopped: at a closing match (`hit`), or at the first
 * position not searched yet. Later searches resume there, so no text is searched twice.
 */
interface ForwardCursor {
  readonly pos: number;
  readonly hit: boolean;
}

interface InlineScanState {
  readonly cursors: Map<string, ForwardCursor>;
  brackets?: ReadonlyMap<number, number>;
  parens?: ReadonlyMap<number, number>;
}

interface ListMarker {
  readonly kind: "ul" | "ol";
  readonly indent: number;
  readonly contentIndent: number;
  readonly startNum: number;
  readonly rest: string;
}

const markdownCache = new Map<string, MarkdownCacheEntry>();
let totalCacheBytes = 0;

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Strict URL sanitizer allowing `https:`, `http:`, `mailto:`, `#fragment`, and
 * relative paths validated against `new URL(href, "https://oap.invalid")` with
 * exact origin matching. Rejects backslashes, control chars, and `//`.
 */
export function sanitizeHref(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.includes("\\")) {
    return null;
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return null;
    }
  }
  if (trimmed.startsWith("//")) {
    return null;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return trimmed;
      }
    } catch {
      return null;
    }
    return null;
  }
  if (/^mailto:[^\s]+$/i.test(trimmed)) {
    return trimmed;
  }
  if (trimmed.startsWith("#")) {
    return trimmed;
  }
  if (trimmed.startsWith("/") || trimmed.startsWith("./") || trimmed.startsWith("../")) {
    try {
      const parsed = new URL(trimmed, "https://oap.invalid");
      if (parsed.origin === "https://oap.invalid" && parsed.protocol === "https:") {
        return trimmed;
      }
    } catch {
      return null;
    }
  }
  return null;
}

function isLocalPathHref(href: string): boolean {
  return href.startsWith("/") || href.startsWith("./") || href.startsWith("../");
}

function isWordChar(ch: string | undefined): boolean {
  return ch !== undefined && /[A-Za-z0-9]/.test(ch);
}

function isAsciiPunctuation(ch: string | undefined): boolean {
  return ch !== undefined && /[!"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]/.test(ch);
}

function countLeadingSpaces(line: string): number {
  let count = 0;
  for (let i = 0; i < line.length; i += 1) {
    if (line[i] === " ") {
      count += 1;
    } else if (line[i] === "\t") {
      count += 2;
    } else {
      break;
    }
  }
  return count;
}

function stripLeadingIndent(line: string, maxSpaces: number): string {
  let removed = 0;
  let i = 0;
  while (i < line.length && removed < maxSpaces) {
    if (line[i] === " ") {
      removed += 1;
      i += 1;
    } else if (line[i] === "\t") {
      removed += 2;
      i += 1;
    } else {
      break;
    }
  }
  return line.slice(i);
}

/**
 * Finds the next closing `token` within the scan window. Callers move left to right through
 * `text`, which is what lets the cursor skip everything already searched.
 */
function findClosingToken(
  text: string,
  from: number,
  token: string,
  scan: InlineScanState,
  isCloser: (idx: number) => boolean,
): number {
  const cursor = scan.cursors.get(token);
  let idx = from;
  if (cursor && cursor.pos >= from) {
    if (cursor.hit) {
      return cursor.pos;
    }
    idx = cursor.pos;
  }
  const limit = Math.min(text.length, from + MAX_INLINE_SCAN_CHARS);
  const honoursEscapes = token[0] !== "`";
  while (idx < limit) {
    if (honoursEscapes && text[idx] === "\\") {
      idx += 2;
      continue;
    }
    if (text.startsWith(token, idx) && isCloser(idx)) {
      scan.cursors.set(token, { pos: idx, hit: true });
      return idx;
    }
    idx += 1;
  }
  scan.cursors.set(token, { pos: idx, hit: false });
  return -1;
}

function findClosingDelimiter(
  text: string,
  from: number,
  delimiter: string,
  requireBoundary: boolean,
  scan: InlineScanState,
): number {
  return findClosingToken(text, from, delimiter, scan, (idx) => {
    const prev = text[idx - 1];
    return (
      prev !== undefined &&
      !/\s/.test(prev) &&
      (!requireBoundary || !isWordChar(text[idx + delimiter.length]))
    );
  });
}

/** Pairs every opening character with its balanced closer in one pass over the line. */
function matchPairs(text: string, open: string, close: string): ReadonlyMap<number, number> {
  const pairs = new Map<number, number>();
  let openStack: number[] = [];
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\\") {
      i += 1;
    } else if (ch === "\n") {
      openStack = [];
    } else if (ch === open) {
      openStack.push(i);
    } else if (ch === close) {
      const start = openStack.pop();
      if (start !== undefined) {
        pairs.set(start, i);
      }
    }
  }
  return pairs;
}

function parseLinkAt(
  text: string,
  start: number,
  scan: InlineScanState,
): { readonly label: string; readonly url: string; readonly end: number } | null {
  scan.brackets ??= matchPairs(text, "[", "]");
  const closeBracket = scan.brackets.get(start);
  if (
    closeBracket === undefined ||
    closeBracket - start >= MAX_INLINE_SCAN_CHARS ||
    text[closeBracket + 1] !== "("
  ) {
    return null;
  }
  const openParen = closeBracket + 1;
  scan.parens ??= matchPairs(text, "(", ")");
  const closeParen = scan.parens.get(openParen);
  if (closeParen === undefined || closeParen - openParen > MAX_INLINE_SCAN_CHARS) {
    return null;
  }

  const label = text.slice(start + 1, closeBracket);
  let url = text.slice(openParen + 1, closeParen).trim();
  if (url.startsWith("<") && url.endsWith(">")) {
    url = url.slice(1, -1).trim();
  } else {
    const spaceIdx = url.search(/\s/);
    if (spaceIdx !== -1) {
      url = url.slice(0, spaceIdx);
    }
  }
  return { label, url, end: closeParen + 1 };
}

function matchBareLocalPath(text: string, start: number): string | null {
  if (text[start] !== "/" || text[start + 1] === "/") {
    return null;
  }
  const prev = text[start - 1];
  if (prev !== undefined && !/[\s([{:,-]/.test(prev)) {
    return null;
  }
  let end = start + 1;
  const maxEnd = Math.min(text.length, start + 256);
  while (end < maxEnd && /[A-Za-z0-9._/:-]/.test(text[end]!)) {
    end += 1;
  }
  let candidate = text.slice(start, end);
  while (candidate.length > 1 && /[.,;:!?)]$/.test(candidate)) {
    candidate = candidate.slice(0, -1);
  }
  const localPathRe =
    /^\/(?:[A-Za-z0-9._-]+\/)+[A-Za-z0-9._-]+\.[A-Za-z0-9]{1,10}(?::\d+(?::\d+)?)?$/;
  // Require at least `/dir/file.ext` (optional `:line` / `:line:col`) to avoid false matches.
  if (!localPathRe.test(candidate)) {
    return null;
  }
  return sanitizeHref(candidate);
}

function renderPathButton(pathValue: string, renderedLabel: string, mono: boolean): string {
  const escapedPath = escapeHtml(pathValue);
  const cls = mono ? "md-path-btn mono" : "md-path-btn";
  return (
    `<button type="button" class="${cls}" data-copy-path="${escapedPath}" ` +
    `title="Copy path: ${escapedPath}">${renderedLabel}</button>`
  );
}

function renderSafeLink(safeHref: string, renderedLabel: string): string {
  if (isLocalPathHref(safeHref)) {
    return renderPathButton(safeHref, renderedLabel, false);
  }
  const hrefAttr = escapeHtml(safeHref);
  if (safeHref.startsWith("#")) {
    return `<a class="md-link" href="${hrefAttr}">${renderedLabel}</a>`;
  }
  return (
    `<a class="md-link" href="${hrefAttr}" ` +
    `target="_blank" rel="noopener noreferrer">${renderedLabel}</a>`
  );
}

function renderInlineSegment(text: string, allowLinks: boolean, depth = 0): string {
  if (depth >= MAX_INLINE_DEPTH) {
    return escapeHtml(text);
  }
  const scan: InlineScanState = { cursors: new Map() };
  let out = "";
  let i = 0;

  while (i < text.length) {
    const ch = text[i]!;

    if (ch === "\\" && isAsciiPunctuation(text[i + 1])) {
      out += escapeHtml(text[i + 1]!);
      i += 2;
      continue;
    }

    if (ch === "`") {
      let tickCount = 1;
      while (text[i + tickCount] === "`") {
        tickCount += 1;
      }
      const fence = "`".repeat(tickCount);
      const closeIdx =
        tickCount <= MAX_BACKTICK_RUN
          ? findClosingToken(text, i + tickCount, fence, scan, () => true)
          : -1;
      if (closeIdx !== -1) {
        let code = text.slice(i + tickCount, closeIdx);
        if (code.length >= 2 && code.startsWith(" ") && code.endsWith(" ") && code.trim() !== "") {
          code = code.slice(1, -1);
        }
        out += `<code class="md-inline-code">${escapeHtml(code)}</code>`;
        i = closeIdx + tickCount;
        continue;
      }
      out += escapeHtml(fence);
      i += tickCount;
      continue;
    }

    if (allowLinks && ch === "[") {
      const parsed = parseLinkAt(text, i, scan);
      if (parsed) {
        const safeHref = sanitizeHref(parsed.url);
        const renderedLabel = renderInlineSegment(parsed.label, false, depth + 1);
        if (safeHref !== null) {
          out += renderSafeLink(safeHref, renderedLabel);
        } else {
          out += renderedLabel;
        }
        i = parsed.end;
        continue;
      }
    }

    if (allowLinks && ch === "/") {
      const barePath = matchBareLocalPath(text, i);
      if (barePath !== null) {
        out += renderPathButton(barePath, escapeHtml(barePath), true);
        i += barePath.length;
        continue;
      }
    }

    if ((ch === "*" && text[i + 1] === "*") || (ch === "_" && text[i + 1] === "_")) {
      const delim = ch === "*" ? "**" : "__";
      const requireBoundary = ch === "_";
      const prev = text[i - 1];
      const next = text[i + 2];
      if ((!requireBoundary || !isWordChar(prev)) && next && !/\s/.test(next)) {
        const closeIdx = findClosingDelimiter(text, i + 2, delim, requireBoundary, scan);
        if (closeIdx !== -1) {
          const inner = renderInlineSegment(text.slice(i + 2, closeIdx), allowLinks, depth + 1);
          out += `<strong>${inner}</strong>`;
          i = closeIdx + 2;
          continue;
        }
      }
    }

    if (ch === "~" && text[i + 1] === "~") {
      const next = text[i + 2];
      if (next && !/\s/.test(next)) {
        const closeIdx = findClosingDelimiter(text, i + 2, "~~", false, scan);
        if (closeIdx !== -1) {
          const inner = renderInlineSegment(text.slice(i + 2, closeIdx), allowLinks, depth + 1);
          out += `<del>${inner}</del>`;
          i = closeIdx + 2;
          continue;
        }
      }
    }

    if (ch === "*" || ch === "_") {
      const requireBoundary = ch === "_";
      const prev = text[i - 1];
      const next = text[i + 1];
      if ((!requireBoundary || !isWordChar(prev)) && next && next !== ch && !/\s/.test(next)) {
        const closeIdx = findClosingDelimiter(text, i + 1, ch, requireBoundary, scan);
        if (closeIdx !== -1) {
          const inner = renderInlineSegment(text.slice(i + 1, closeIdx), allowLinks, depth + 1);
          out += `<em>${inner}</em>`;
          i = closeIdx + 1;
          continue;
        }
      }
    }

    out += escapeHtml(ch);
    i += 1;
  }

  return out;
}

/**
 * Deterministic O(n) ATX heading parser without backtracking regexes.
 */
function parseHeadingLine(line: string): { readonly level: number; readonly text: string } | null {
  let pos = 0;
  let spaces = 0;
  while (pos < line.length && line[pos] === " " && spaces < 3) {
    pos += 1;
    spaces += 1;
  }
  let level = 0;
  while (pos < line.length && line[pos] === "#" && level < 7) {
    pos += 1;
    level += 1;
  }
  if (level < 1 || level > 6) {
    return null;
  }
  if (pos < line.length && line[pos] !== " " && line[pos] !== "\t") {
    return null;
  }
  let content = line.slice(pos).trim();
  if (!content) {
    return null;
  }
  // Strip optional closing ATX `#` sequence preceded by whitespace.
  let end = content.length;
  while (end > 0 && content[end - 1] === "#") {
    end -= 1;
  }
  const prevChar = content[end - 1];
  if (end < content.length && (end === 0 || prevChar === " " || prevChar === "\t")) {
    content = content.slice(0, end).trimEnd();
  }
  return content ? { level, text: content } : null;
}

function isHorizontalRule(line: string): boolean {
  const trimmed = line.trim();
  if (trimmed.length < 3) {
    return false;
  }
  const ch = trimmed[0];
  if (ch !== "-" && ch !== "*" && ch !== "_") {
    return false;
  }
  for (let i = 1; i < trimmed.length; i += 1) {
    if (trimmed[i] !== ch) {
      return false;
    }
  }
  return true;
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) {
    trimmed = trimmed.slice(1);
  }
  if (trimmed.endsWith("|")) {
    trimmed = trimmed.slice(0, -1);
  }
  const cells: string[] = [];
  let current = "";
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i]!;
    if (ch === "\\" && trimmed[i + 1] === "|") {
      current += "|";
      i += 1;
    } else if (ch === "|") {
      cells.push(current.trim());
      current = "";
      if (cells.length >= MAX_TABLE_COLS) {
        break;
      }
    } else {
      current += ch;
    }
  }
  if (cells.length < MAX_TABLE_COLS) {
    cells.push(current.trim());
  }
  return cells;
}

function isTableSeparator(line: string): boolean {
  if (!line.includes("-") || !line.includes("|")) {
    return false;
  }
  const cells = splitTableRow(line);
  if (cells.length === 0) {
    return false;
  }
  for (const cell of cells) {
    if (!/^:?-{3,}:?$/.test(cell)) {
      return false;
    }
  }
  return true;
}

function parseFenceOpen(line: string): FenceOpen | null {
  let pos = 0;
  let spaces = 0;
  while (pos < line.length && line[pos] === " " && spaces < 3) {
    pos += 1;
    spaces += 1;
  }
  const ch = line[pos];
  if (ch !== "`" && ch !== "~") {
    return null;
  }
  let len = 0;
  while (pos + len < line.length && line[pos + len] === ch) {
    len += 1;
  }
  if (len < 3) {
    return null;
  }
  const info = line.slice(pos + len).trim();
  if (ch === "`" && info.includes("`")) {
    return null;
  }
  const firstToken = info.split(/\s+/)[0] ?? "";
  const lang = /^[A-Za-z0-9_+#.-]{1,32}$/.test(firstToken) ? firstToken : "";
  return { char: ch, len, lang };
}

function isFenceClose(line: string, fenceChar: string, fenceLen: number): boolean {
  const trimmed = line.trim();
  if (trimmed.length < fenceLen) {
    return false;
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] !== fenceChar) {
      return false;
    }
  }
  return true;
}

function renderCodeBlockHtml(lang: string, codeBody: string): string {
  const langLabel = lang ? escapeHtml(lang) : "text";
  const codeHtml = escapeHtml(codeBody);
  return (
    `<div class="md-code-block" data-md-code-block="true">` +
    `<div class="md-code-header">` +
    `<span class="md-code-lang mono">${langLabel}</span>` +
    `<button type="button" class="md-copy-btn" data-copy-code="true" ` +
    `aria-label="Copy code block">Copy</button>` +
    `</div>` +
    `<pre class="md-code-pre"><code class="md-code">${codeHtml}</code></pre>` +
    `</div>`
  );
}

function parseListMarker(line: string): ListMarker | null {
  const indent = countLeadingSpaces(line);
  const trimmed = line.trimStart();
  if (!trimmed) {
    return null;
  }
  const first = trimmed[0];
  const isBullet = first === "-" || first === "*" || first === "+";
  if (isBullet && (trimmed[1] === " " || trimmed[1] === "\t")) {
    const rest = trimmed.slice(2).trimStart();
    const markerWidth = trimmed.length - rest.length;
    return {
      kind: "ul",
      indent,
      contentIndent: indent + Math.max(2, markerWidth),
      startNum: 1,
      rest,
    };
  }
  let digits = 0;
  while (
    digits < trimmed.length &&
    digits < 9 &&
    trimmed[digits]! >= "0" &&
    trimmed[digits]! <= "9"
  ) {
    digits += 1;
  }
  if (
    digits > 0 &&
    (trimmed[digits] === "." || trimmed[digits] === ")") &&
    (trimmed[digits + 1] === " " || trimmed[digits + 1] === "\t")
  ) {
    const startNum = Number.parseInt(trimmed.slice(0, digits), 10);
    const rest = trimmed.slice(digits + 2).trimStart();
    const markerWidth = trimmed.length - rest.length;
    return {
      kind: "ol",
      indent,
      contentIndent: indent + Math.max(2, markerWidth),
      startNum: Number.isFinite(startNum) ? startNum : 1,
      rest,
    };
  }
  return null;
}

function isTopLevelBlockStarter(lines: readonly string[], idx: number): boolean {
  const line = lines[idx]!;
  if (line.trim() === "") {
    return true;
  }
  if (parseFenceOpen(line) !== null) {
    return true;
  }
  if (parseHeadingLine(line) !== null) {
    return true;
  }
  if (isHorizontalRule(line)) {
    return true;
  }
  if (/^\s{0,3}>/.test(line)) {
    return true;
  }
  if (parseListMarker(line) !== null) {
    return true;
  }
  const nextLine = lines[idx + 1];
  if (nextLine !== undefined && line.includes("|") && isTableSeparator(nextLine)) {
    return true;
  }
  return false;
}

function parseListBlock(
  lines: readonly string[],
  startIdx: number,
  depth: number,
): { readonly html: string; readonly nextIdx: number } {
  const firstMarker = parseListMarker(lines[startIdx]!)!;
  const listKind = firstMarker.kind;
  const baseIndent = firstMarker.indent;
  const startNum = firstMarker.startNum;
  const renderedItems: string[] = [];
  let i = startIdx;

  while (i < lines.length && renderedItems.length < MAX_LIST_ITEMS) {
    const marker = parseListMarker(lines[i]!);
    if (!marker || marker.kind !== listKind || marker.indent !== baseIndent) {
      break;
    }

    const contentIndent = marker.contentIndent;
    type ListItemPart =
      | { readonly kind: "text"; readonly lines: string[] }
      | { readonly kind: "html"; readonly html: string };
    const parts: ListItemPart[] = [{ kind: "text", lines: [marker.rest] }];
    let hasBlankSeparation = false;
    i += 1;

    while (i < lines.length) {
      const current = lines[i]!;
      if (current.trim() === "") {
        let peek = i + 1;
        while (peek < lines.length && lines[peek]!.trim() === "") {
          peek += 1;
        }
        if (peek >= lines.length) {
          i = peek;
          break;
        }
        const nextNonBlank = lines[peek]!;
        const nextIndent = countLeadingSpaces(nextNonBlank);
        const nextMarker = parseListMarker(nextNonBlank);
        if (nextMarker && nextMarker.kind === listKind && nextMarker.indent === baseIndent) {
          i = peek;
          break;
        }
        if (nextIndent < contentIndent && !(nextMarker && nextMarker.indent > baseIndent)) {
          i = peek;
          break;
        }
        hasBlankSeparation = true;
        i = peek;
        continue;
      }

      const curIndent = countLeadingSpaces(current);
      const curMarker = parseListMarker(current);

      // Sibling or parent-level list item ends this item.
      if (curMarker && curMarker.indent <= baseIndent) {
        break;
      }

      // Nested list item.
      if (curMarker && curMarker.indent > baseIndent && depth + 1 < MAX_LIST_DEPTH) {
        const nested = parseListBlock(lines, i, depth + 1);
        parts.push({ kind: "html", html: nested.html });
        i = nested.nextIdx;
        hasBlankSeparation = false;
        continue;
      }

      // Indented fenced code block inside list item.
      const dedented = stripLeadingIndent(current, contentIndent);
      const fence = curIndent >= baseIndent + 2 ? parseFenceOpen(dedented) : null;
      if (fence) {
        const codeLines: string[] = [];
        i += 1;
        while (i < lines.length) {
          const rawLine = lines[i]!;
          const stripped = stripLeadingIndent(rawLine, contentIndent);
          if (isFenceClose(stripped, fence.char, fence.len)) {
            i += 1;
            break;
          }
          codeLines.push(stripped);
          i += 1;
        }
        parts.push({ kind: "html", html: renderCodeBlockHtml(fence.lang, codeLines.join("\n")) });
        hasBlankSeparation = false;
        continue;
      }

      // Stop if a non-indented top-level block starts.
      if (curIndent <= baseIndent && isTopLevelBlockStarter(lines, i)) {
        break;
      }

      const textLine = curIndent >= contentIndent ? dedented : current.trimStart();
      const lastPart = parts[parts.length - 1];
      if (!hasBlankSeparation && lastPart && lastPart.kind === "text") {
        lastPart.lines.push(textLine);
      } else {
        parts.push({ kind: "text", lines: [textLine] });
      }
      hasBlankSeparation = false;
      i += 1;
    }

    const textBlockCount = parts.filter((p) => p.kind === "text").length;
    const hasCodeOrMultiPara =
      textBlockCount > 1 ||
      parts.some((p) => p.kind === "html" && p.html.startsWith('<div class="md-code-block"'));

    const itemHtml = parts
      .map((part) => {
        if (part.kind === "html") {
          return part.html;
        }
        const inline = part.lines.map((l) => renderInlineSegment(l, true)).join(" ");
        return hasCodeOrMultiPara ? `<p class="md-p">${inline}</p>` : inline;
      })
      .join("");
    renderedItems.push(`<li>${itemHtml}</li>`);
  }

  const openTag =
    listKind === "ol"
      ? startNum !== 1
        ? `<ol class="md-list md-list-ordered" start="${startNum}">`
        : `<ol class="md-list md-list-ordered">`
      : `<ul class="md-list">`;
  const closeTag = listKind === "ol" ? "</ol>" : "</ul>";
  return { html: `${openTag}${renderedItems.join("")}${closeTag}`, nextIdx: i };
}

function renderEscapedFallback(markdown: string): string {
  const truncated = markdown.length > MAX_MARKDOWN_INPUT_CHARS;
  const slice = truncated ? markdown.slice(0, MAX_MARKDOWN_INPUT_CHARS) : markdown;
  const suffix = truncated ? "\n\n[Output truncated for display safety]" : "";
  return `<pre class="md-fallback-pre">${escapeHtml(slice + suffix)}</pre>`;
}

function renderMarkdownBlocksCore(markdown: string): readonly string[] {
  if (!markdown) {
    return [];
  }
  if (markdown.length > MAX_MARKDOWN_INPUT_CHARS) {
    return [renderEscapedFallback(markdown)];
  }
  const normalized = markdown.replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  const blocks: string[] = [];
  let htmlBytes = 0;
  let i = 0;

  const pushBlock = (html: string): boolean => {
    htmlBytes += html.length * 2;
    if (htmlBytes > MAX_RENDERED_HTML_BYTES) {
      return false;
    }
    blocks.push(html);
    return true;
  };

  while (i < lines.length) {
    const line = lines[i]!;
    if (line.trim() === "") {
      i += 1;
      continue;
    }

    // 1. Fenced code block (handles unclosed fences during streaming).
    const fence = parseFenceOpen(line);
    if (fence) {
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !isFenceClose(lines[i]!, fence.char, fence.len)) {
        codeLines.push(lines[i]!);
        i += 1;
      }
      if (i < lines.length) {
        i += 1;
      }
      if (!pushBlock(renderCodeBlockHtml(fence.lang, codeLines.join("\n")))) {
        return [renderEscapedFallback(markdown)];
      }
      continue;
    }

    // 2. ATX heading (`#`..`######` -> `<h3>`..`<h6>`).
    const heading = parseHeadingLine(line);
    if (heading) {
      const tagLevel = Math.min(6, heading.level + 2);
      const body = renderInlineSegment(heading.text, true);
      if (!pushBlock(`<h${tagLevel} class="md-h md-h${heading.level}">${body}</h${tagLevel}>`)) {
        return [renderEscapedFallback(markdown)];
      }
      i += 1;
      continue;
    }

    // 3. Pipe table with strict column, row, and cell budgets.
    const nextLine = lines[i + 1];
    if (nextLine !== undefined && line.includes("|") && isTableSeparator(nextLine)) {
      const headers = splitTableRow(line).slice(0, MAX_TABLE_COLS);
      const colCount = headers.length;
      i += 2;
      const rows: string[][] = [];
      let totalCells = colCount;
      let tableTruncated = false;

      while (i < lines.length && lines[i]!.trim() !== "" && lines[i]!.includes("|")) {
        if (rows.length >= MAX_TABLE_ROWS || totalCells + colCount > MAX_TABLE_CELLS) {
          tableTruncated = true;
          while (i < lines.length && lines[i]!.trim() !== "" && lines[i]!.includes("|")) {
            i += 1;
          }
          break;
        }
        rows.push(splitTableRow(lines[i]!).slice(0, colCount));
        totalCells += colCount;
        i += 1;
      }

      const headHtml = headers.map((c) => `<th>${renderInlineSegment(c, true)}</th>`).join("");
      const bodyRows = rows.map((row) => {
        const cells = headers
          .map((_, colIdx) => `<td>${renderInlineSegment(row[colIdx] ?? "", true)}</td>`)
          .join("");
        return `<tr>${cells}</tr>`;
      });
      if (tableTruncated) {
        bodyRows.push(
          `<tr><td colspan="${colCount}" class="text-muted">Table truncated for display.</td></tr>`,
        );
      }
      const tableHtml =
        `<div class="md-table-wrap"><table class="md-table">` +
        `<thead><tr>${headHtml}</tr></thead>` +
        `<tbody>${bodyRows.join("")}</tbody>` +
        `</table></div>`;
      if (!pushBlock(tableHtml)) {
        return [renderEscapedFallback(markdown)];
      }
      continue;
    }

    // 4. Horizontal rule.
    if (isHorizontalRule(line)) {
      if (!pushBlock(`<hr class="md-hr" />`)) {
        return [renderEscapedFallback(markdown)];
      }
      i += 1;
      continue;
    }

    // 5. Blockquote.
    if (/^\s{0,3}>/.test(line)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^\s{0,3}>/.test(lines[i]!)) {
        quoteLines.push(lines[i]!.replace(/^\s{0,3}>\s?/, ""));
        i += 1;
      }
      const inner = quoteLines.map((ql) => renderInlineSegment(ql, true)).join("<br />");
      if (!pushBlock(`<blockquote class="md-quote"><p class="md-p">${inner}</p></blockquote>`)) {
        return [renderEscapedFallback(markdown)];
      }
      continue;
    }

    // 6. Ordered / unordered / nested lists.
    if (parseListMarker(line) !== null) {
      const parsedList = parseListBlock(lines, i, 0);
      i = parsedList.nextIdx;
      if (!pushBlock(parsedList.html)) {
        return [renderEscapedFallback(markdown)];
      }
      continue;
    }

    // 7. Paragraph.
    const paraLines: string[] = [line];
    i += 1;
    while (i < lines.length && !isTopLevelBlockStarter(lines, i)) {
      paraLines.push(lines[i]!);
      i += 1;
    }
    const paraHtml = paraLines.map((pl) => renderInlineSegment(pl, true)).join("<br />");
    if (!pushBlock(`<p class="md-p">${paraHtml}</p>`)) {
      return [renderEscapedFallback(markdown)];
    }
  }

  return blocks;
}

/**
 * Converts Markdown into strictly sanitized static HTML with zero raw HTML
 * passthrough, zero inline `style` attributes, and zero inline event handlers.
 */
export function renderMarkdownToSafeHtml(markdown: string): string {
  return renderMarkdownBlocksCore(markdown).join("");
}

function getOrComputeCacheEntry(cacheKey: string, markdown: string): MarkdownCacheEntry {
  const existing = markdownCache.get(cacheKey);
  if (existing && existing.length === markdown.length && existing.source === markdown) {
    // True-LRU refresh on hit.
    markdownCache.delete(cacheKey);
    markdownCache.set(cacheKey, existing);
    return existing;
  }

  const blocks = renderMarkdownBlocksCore(markdown);
  const fullHtml = blocks.join("");
  const completedBlocks = blocks.length > 1 ? blocks.slice(0, -1) : [];
  const tailBlock = blocks.length > 0 ? blocks[blocks.length - 1]! : "";
  // Every string the entry keeps alive, at two bytes per UTF-16 unit. The blocks repeat fullHtml.
  let retainedChars = cacheKey.length + markdown.length + fullHtml.length;
  for (const block of blocks) {
    retainedChars += block.length;
  }
  const bytes = retainedChars * 2;
  const entry: MarkdownCacheEntry = {
    length: markdown.length,
    source: markdown,
    fullHtml,
    completedBlocks,
    tailBlock,
    bytes,
  };

  // Evict stale entry for this key first so updates refresh LRU order & byte totals.
  if (existing) {
    totalCacheBytes -= existing.bytes;
    markdownCache.delete(cacheKey);
  }

  // Skip caching oversized entries so one huge message cannot flush the cache.
  if (bytes <= MAX_SINGLE_CACHE_ENTRY_BYTES) {
    markdownCache.set(cacheKey, entry);
    totalCacheBytes += bytes;
    while (markdownCache.size > MAX_CACHE_ENTRIES || totalCacheBytes > MAX_CACHE_BYTES) {
      const oldestKey = markdownCache.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      const oldest = markdownCache.get(oldestKey);
      markdownCache.delete(oldestKey);
      if (oldest) {
        totalCacheBytes -= oldest.bytes;
      }
    }
  }

  return entry;
}

/**
 * Renders sanitized Markdown with a true-LRU, 2 MiB byte-bounded cache.
 */
export function renderCachedMarkdown(cacheKey: string, markdown: string): string {
  return getOrComputeCacheEntry(cacheKey, markdown).fullHtml;
}

/**
 * Returns frozen completed blocks + active tail block for streaming stability
 * (updating only the tail block preserves selection, code scroll, and button focus
 * in completed blocks).
 */
export function renderCachedMarkdownBlocks(
  cacheKey: string,
  markdown: string,
): MarkdownIslandBlocks {
  const entry = getOrComputeCacheEntry(cacheKey, markdown);
  return {
    completedBlocks: entry.completedBlocks,
    tailBlock: entry.tailBlock,
  };
}

export function getMarkdownCacheStats(): { readonly entries: number; readonly bytes: number } {
  return { entries: markdownCache.size, bytes: totalCacheBytes };
}

export function clearMarkdownCache(): void {
  markdownCache.clear();
  totalCacheBytes = 0;
}
