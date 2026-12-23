const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: |$)/;
const ASCII_ONLY_RE = /^[\x00-\x7f]*$/;
function escapeRegExp(raw) {
    return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function scanCSI(raw, start) {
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
function scanOSC(raw, start) {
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
export function stripAnsi(raw) {
    if (!raw || (raw.indexOf("\x1b") === -1 && raw.indexOf("\u009b") === -1 && raw.indexOf("\u009d") === -1)) {
        return raw;
    }
    const chunks = [];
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
function isDiffFileHeader(line) {
    return (line.startsWith("--- ") ||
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
        line.startsWith("Binary files "));
}
export function classifyDiff(patch) {
    if (!patch) {
        return { tags: [], added: 0, removed: 0, hunks: 0, files: 0 };
    }
    const lines = patch.split("\n");
    const tags = [];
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
                if (Number.isSafeInteger(oldStart) &&
                    Number.isSafeInteger(oldCount) &&
                    Number.isSafeInteger(newStart) &&
                    Number.isSafeInteger(newCount)) {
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
            // Malformed or overflowed hunk header must not inflate hunk count or swallow subsequent plain headers.
            tags.push(" ");
            inHunk = false;
            oldRemaining = 0;
            newRemaining = 0;
            continue;
        }
        if (isDiffFileHeader(line)) {
            if (line.startsWith("--- ")) {
                sawOldHeader = true;
            }
            else if (line.startsWith("+++ ")) {
                if (sawOldHeader && !sawGitHeader) {
                    files++;
                }
                sawOldHeader = false;
                sawGitHeader = false;
            }
            tags.push("H");
        }
        else if (line.startsWith("+")) {
            tags.push("+");
            added++;
        }
        else if (line.startsWith("-")) {
            tags.push("-");
            removed++;
        }
        else {
            tags.push(" ");
        }
    }
    return { tags, added, removed, hunks, files };
}
export function matchesQuery(haystack, needle) {
    if (!needle) {
        return true;
    }
    if (!haystack) {
        return false;
    }
    if (ASCII_ONLY_RE.test(haystack) && ASCII_ONLY_RE.test(needle)) {
        return haystack.toLowerCase().includes(needle.toLowerCase());
    }
    return new RegExp(escapeRegExp(needle), "iu").test(haystack);
}
export function countMatches(haystack, needle) {
    if (!haystack || !needle) {
        return 0;
    }
    if (ASCII_ONLY_RE.test(haystack) && ASCII_ONLY_RE.test(needle)) {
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
export function createViewerTextEngine() {
    return {
        stripAnsi,
        classifyDiff,
        countMatches,
        matchesQuery,
    };
}
