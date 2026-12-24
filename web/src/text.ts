export interface DiffClassification {
  tags: string[];
  added: number;
  removed: number;
  hunks: number;
  files: number;
}

export interface DiffLineEntry {
  kind: "header" | "hunk" | "context" | "add" | "del";
  text: string;
  oldLine: number | null;
  newLine: number | null;
  hunkHeader: string;
}

export interface ParsedDiffFile {
  path: string;
  added: number;
  removed: number;
  hunks: number;
  lines: DiffLineEntry[];
}

export interface SplitDiffRow {
  kind: "hunk" | "pair";
  hunkHeader: string;
  leftLine: number | null;
  leftText: string;
  leftKind: "context" | "del" | "empty" | "hunk";
  rightLine: number | null;
  rightText: string;
  rightKind: "context" | "add" | "empty" | "hunk";
}

export interface ViewerTextEngine {
  stripAnsi(raw: string): string;
  classifyDiff(patch: string): DiffClassification;
  countMatches(haystack: string, needle: string): number;
  matchesQuery(haystack: string, needle: string): boolean;
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: |$)/;

function isAsciiOnly(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) > 0x7f) {
      return false;
    }
  }
  return true;
}

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function scanCSI(raw: string, start: number): number {
  let j = start;
  while (j < raw.length) {
    const b = raw.charCodeAt(j);
    if (b >= 0x40 && b <= 0x7e) {
      return j + 1;
    }
    if (b < 0x20 || b > 0x7e) {
      return j;
    }
    j++;
  }
  return j;
}

function scanOSC(raw: string, start: number): number {
  let j = start;
  while (j < raw.length) {
    const b = raw.charCodeAt(j);
    if (b === 0x07 || b === 0x9c) {
      return j + 1;
    }
    if (b === 0x1b && j + 1 < raw.length && raw.charCodeAt(j + 1) === 0x5c) {
      return j + 2;
    }
    if (b < 0x20 || (b >= 0x7f && b <= 0x9f)) {
      return j;
    }
    j++;
  }
  return j;
}

export function stripAnsi(raw: string): string {
  if (
    !raw ||
    (raw.indexOf("\x1b") === -1 && raw.indexOf("\u009b") === -1 && raw.indexOf("\u009d") === -1)
  ) {
    return raw;
  }
  const chunks: string[] = [];
  let segStart = 0;
  let i = 0;
  while (i < raw.length) {
    const code = raw.charCodeAt(i);
    if (code === 0x9b) {
      if (i > segStart) {
        chunks.push(raw.slice(segStart, i));
      }
      i = scanCSI(raw, i + 1);
      segStart = i;
      continue;
    }
    if (code === 0x9d) {
      if (i > segStart) {
        chunks.push(raw.slice(segStart, i));
      }
      i = scanOSC(raw, i + 1);
      segStart = i;
      continue;
    }
    if (code === 0x1b && i + 1 < raw.length) {
      const next = raw.charCodeAt(i + 1);
      if (next === 0x5b) {
        if (i > segStart) {
          chunks.push(raw.slice(segStart, i));
        }
        i = scanCSI(raw, i + 2);
        segStart = i;
        continue;
      }
      if (next === 0x5d) {
        if (i > segStart) {
          chunks.push(raw.slice(segStart, i));
        }
        i = scanOSC(raw, i + 2);
        segStart = i;
        continue;
      }
    }
    i++;
  }
  if (segStart < raw.length) {
    chunks.push(raw.slice(segStart));
  }
  return chunks.join("");
}

function isDiffFileHeader(line: string): boolean {
  return (
    line.startsWith("--- ") ||
    line.startsWith("+++ ") ||
    line.startsWith("index ") ||
    line.startsWith("new file ") ||
    line.startsWith("deleted file ") ||
    line.startsWith("rename ") ||
    line.startsWith("old mode ") ||
    line.startsWith("new mode ") ||
    line.startsWith("similarity index ") ||
    line.startsWith("dissimilarity index ") ||
    line.startsWith("copy from ") ||
    line.startsWith("copy to ") ||
    line.startsWith("Binary files ")
  );
}

export function classifyDiff(patch: string): DiffClassification {
  if (!patch) {
    return { tags: [], added: 0, removed: 0, hunks: 0, files: 0 };
  }
  const lines = patch.split("\n");
  const tags: string[] = [];
  let added = 0;
  let removed = 0;
  let hunks = 0;
  let files = 0;
  let inHunk = false;
  let oldRemaining = 0;
  let newRemaining = 0;
  let sawGitHeader = false;
  let sawOldHeader = false;

  for (const rawLine of lines) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    // Track hunk line budgets so content lines starting with "--- " or "+++ " inside hunks
    // stay classified as deletions or additions rather than file headers.
    if (inHunk) {
      if (line.startsWith("\\")) {
        tags.push(" ");
        continue;
      }
      if (line.startsWith("+") && newRemaining > 0) {
        tags.push("+");
        added++;
        newRemaining--;
        if (oldRemaining === 0 && newRemaining === 0) {
          inHunk = false;
        }
        continue;
      }
      if (line.startsWith("-") && oldRemaining > 0) {
        tags.push("-");
        removed++;
        oldRemaining--;
        if (oldRemaining === 0 && newRemaining === 0) {
          inHunk = false;
        }
        continue;
      }
      if (line.startsWith(" ") || line === "") {
        tags.push(" ");
        if (oldRemaining > 0) {
          oldRemaining--;
        }
        if (newRemaining > 0) {
          newRemaining--;
        }
        if (oldRemaining === 0 && newRemaining === 0) {
          inHunk = false;
        }
        continue;
      }
      inHunk = false;
      oldRemaining = 0;
      newRemaining = 0;
    }

    if (line.startsWith("diff --git ")) {
      tags.push("H");
      files++;
      sawGitHeader = true;
      sawOldHeader = false;
      continue;
    }
    if (line.startsWith("@@")) {
      const match = HUNK_HEADER_RE.exec(line);
      if (match) {
        const oldStart = Number(match[1]);
        const oldCount = match[2] !== undefined ? Number(match[2]) : 1;
        const newStart = Number(match[3]);
        const newCount = match[4] !== undefined ? Number(match[4]) : 1;
        if (
          Number.isSafeInteger(oldStart) &&
          Number.isSafeInteger(oldCount) &&
          Number.isSafeInteger(newStart) &&
          Number.isSafeInteger(newCount)
        ) {
          tags.push("@");
          hunks++;
          sawGitHeader = false;
          sawOldHeader = false;
          oldRemaining = oldCount;
          newRemaining = newCount;
          inHunk = oldRemaining > 0 || newRemaining > 0;
          continue;
        }
      }
      tags.push(" ");
      inHunk = false;
      oldRemaining = 0;
      newRemaining = 0;
      continue;
    }
    if (isDiffFileHeader(line)) {
      if (line.startsWith("--- ")) {
        sawOldHeader = true;
      } else if (line.startsWith("+++ ")) {
        if (sawOldHeader && !sawGitHeader) {
          files++;
        }
        sawOldHeader = false;
        sawGitHeader = false;
      }
      tags.push("H");
    } else if (line.startsWith("+")) {
      tags.push("+");
      added++;
    } else if (line.startsWith("-")) {
      tags.push("-");
      removed++;
    } else {
      tags.push(" ");
    }
  }
  return { tags, added, removed, hunks, files };
}

function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      return JSON.parse(trimmed) as string;
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

function stripDiffPrefix(raw: string): string {
  const p = unquoteGitPath(raw);
  if (p.startsWith("a/") || p.startsWith("b/")) {
    return p.slice(2);
  }
  return p;
}

function extractDiffFilePath(header: string): string {
  const rest = header.slice("diff --git ".length).trim();
  const bIdx = rest.lastIndexOf(" b/");
  if (bIdx >= 0) {
    const candidate = stripDiffPrefix(rest.slice(bIdx + 1));
    if (candidate && candidate !== "/dev/null") {
      return candidate;
    }
  }
  const qbIdx = rest.lastIndexOf(' "b/');
  if (qbIdx >= 0) {
    const candidate = stripDiffPrefix(rest.slice(qbIdx + 1));
    if (candidate && candidate !== "/dev/null") {
      return candidate;
    }
  }
  const parts = header.trim().split(/\s+/);
  if (parts.length >= 4) {
    const bPath = stripDiffPrefix(parts[3]);
    if (bPath && bPath !== "/dev/null") {
      return bPath;
    }
    return stripDiffPrefix(parts[2]);
  }
  return "patch";
}

export function parseUnifiedDiff(patch: string): ParsedDiffFile[] {
  if (!patch.trim()) {
    return [];
  }
  const classified = classifyDiff(patch);
  const rawLines = patch.split("\n");
  const files: ParsedDiffFile[] = [];
  let current: ParsedDiffFile | null = null;
  let oldLine = 0;
  let newLine = 0;
  let currentHunk = "";

  const ensureFile = (name: string): ParsedDiffFile => {
    const next: ParsedDiffFile = { path: name, added: 0, removed: 0, hunks: 0, lines: [] };
    files.push(next);
    current = next;
    currentHunk = "";
    return next;
  };

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    const tag = classified.tags[i] ?? " ";
    if (i === rawLines.length - 1 && line === "") {
      continue;
    }

    if (tag === "H" && line.startsWith("diff --git ")) {
      current = ensureFile(extractDiffFilePath(line));
      continue;
    }
    if (tag === "H" && line.startsWith("rename to ")) {
      const renamed = unquoteGitPath(line.slice("rename to ".length));
      if (current && renamed) {
        current.path = renamed;
      }
      continue;
    }
    if (tag === "H" && line.startsWith("+++ ")) {
      const rawName = unquoteGitPath(line.slice(4));
      const parsedName = rawName === "/dev/null" ? "" : stripDiffPrefix(rawName);
      if (current === null) {
        current = ensureFile(parsedName || "patch");
      } else if (parsedName) {
        current.path = parsedName;
      }
      continue;
    }
    if (tag === "H") {
      if (current === null) {
        current = ensureFile("patch");
      }
      continue;
    }
    const target: ParsedDiffFile = current ?? ensureFile("patch");
    if (tag === "@") {
      const m = HUNK_HEADER_RE.exec(line);
      if (m) {
        oldLine = Number(m[1]);
        newLine = Number(m[3]);
      }
      currentHunk = line;
      target.hunks++;
      target.lines.push({
        kind: "hunk",
        text: line,
        oldLine: null,
        newLine: null,
        hunkHeader: line,
      });
      continue;
    }
    if (tag === "+") {
      target.added++;
      target.lines.push({
        kind: "add",
        text: line,
        oldLine: null,
        newLine,
        hunkHeader: currentHunk,
      });
      newLine++;
      continue;
    }
    if (tag === "-") {
      target.removed++;
      target.lines.push({
        kind: "del",
        text: line,
        oldLine,
        newLine: null,
        hunkHeader: currentHunk,
      });
      oldLine++;
      continue;
    }
    target.lines.push({
      kind: "context",
      text: line,
      oldLine: oldLine > 0 ? oldLine : null,
      newLine: newLine > 0 ? newLine : null,
      hunkHeader: currentHunk,
    });
    if (oldLine > 0) {
      oldLine++;
    }
    if (newLine > 0) {
      newLine++;
    }
  }
  return files;
}

export function buildSplitDiffRows(file: ParsedDiffFile): SplitDiffRow[] {
  const rows: SplitDiffRow[] = [];
  let i = 0;
  const lines = file.lines;
  while (i < lines.length) {
    const entry = lines[i];
    if (entry.kind === "hunk") {
      rows.push({
        kind: "hunk",
        hunkHeader: entry.hunkHeader,
        leftLine: null,
        leftText: entry.text,
        leftKind: "hunk",
        rightLine: null,
        rightText: entry.text,
        rightKind: "hunk",
      });
      i++;
      continue;
    }
    if (entry.kind === "context") {
      rows.push({
        kind: "pair",
        hunkHeader: entry.hunkHeader,
        leftLine: entry.oldLine,
        leftText: entry.text,
        leftKind: "context",
        rightLine: entry.newLine,
        rightText: entry.text,
        rightKind: "context",
      });
      i++;
      continue;
    }
    const dels: DiffLineEntry[] = [];
    const adds: DiffLineEntry[] = [];
    while (i < lines.length && lines[i].kind === "del") {
      dels.push(lines[i]);
      i++;
    }
    while (i < lines.length && lines[i].kind === "add") {
      adds.push(lines[i]);
      i++;
    }
    const maxLen = Math.max(dels.length, adds.length);
    for (let k = 0; k < maxLen; k++) {
      const d = dels[k];
      const a = adds[k];
      rows.push({
        kind: "pair",
        hunkHeader: d?.hunkHeader ?? a?.hunkHeader ?? "",
        leftLine: d ? d.oldLine : null,
        leftText: d ? d.text : "",
        leftKind: d ? "del" : "empty",
        rightLine: a ? a.newLine : null,
        rightText: a ? a.text : "",
        rightKind: a ? "add" : "empty",
      });
    }
  }
  return rows;
}

export function matchesQuery(haystack: string, needle: string): boolean {
  if (!needle) {
    return true;
  }
  if (!haystack) {
    return false;
  }
  if (isAsciiOnly(haystack) && isAsciiOnly(needle)) {
    return haystack.toLowerCase().includes(needle.toLowerCase());
  }
  return new RegExp(escapeRegExp(needle), "iu").test(haystack);
}

export function countMatches(haystack: string, needle: string): number {
  if (!haystack || !needle) {
    return 0;
  }
  if (isAsciiOnly(haystack) && isAsciiOnly(needle)) {
    const hay = haystack.toLowerCase();
    const ndl = needle.toLowerCase();
    let count = 0;
    let pos = 0;
    while (true) {
      const idx = hay.indexOf(ndl, pos);
      if (idx < 0) {
        break;
      }
      count++;
      pos = idx + ndl.length;
    }
    return count;
  }
  const re = new RegExp(escapeRegExp(needle), "giu");
  let count = 0;
  while (re.exec(haystack) !== null) {
    count++;
  }
  return count;
}

export function parseShellCommandArgs(input: string): { args: string[]; error?: string } {
  const args: string[] = [];
  let cur = "";
  let inToken = false;
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
      } else if (ch === "\\" && i + 1 < input.length) {
        const next = input[i + 1];
        if (next === '"' || next === "\\" || next === "$" || next === "`") {
          cur += next;
          i++;
        } else {
          cur += ch;
        }
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }
    if (ch === "\\" && i + 1 < input.length) {
      cur += input[++i];
      inToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (inToken) {
        args.push(cur);
        cur = "";
        inToken = false;
      }
      continue;
    }
    cur += ch;
    inToken = true;
  }

  if (quote !== null) {
    return {
      args: [],
      error: `Unterminated ${quote === '"' ? "double" : "single"} quote in command.`,
    };
  }
  if (inToken) {
    args.push(cur);
  }
  return { args };
}

export function createViewerTextEngine(): ViewerTextEngine {
  return {
    stripAnsi,
    classifyDiff,
    countMatches,
    matchesQuery,
  };
}
