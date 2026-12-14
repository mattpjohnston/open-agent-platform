const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });
export async function loadWasmViewer(wasmBytes) {
    try {
        const view = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
        const copy = new Uint8Array(view.byteLength);
        copy.set(view);
        const instantiated = await WebAssembly.instantiate(copy.buffer, {});
        const instance = "instance" in instantiated ? instantiated.instance : instantiated;
        const exports = instance.exports;
        if (!exports ||
            !(exports.memory instanceof WebAssembly.Memory) ||
            typeof exports.alloc !== "function" ||
            typeof exports.dealloc !== "function" ||
            typeof exports.strip_ansi !== "function" ||
            typeof exports.classify_diff_lines !== "function" ||
            typeof exports.count_substring_matches !== "function") {
            return createFallbackEngine();
        }
        const withBuffer = (bytes, outLen, fn) => {
            const inLen = bytes.byteLength;
            const inPtr = inLen > 0 ? exports.alloc(inLen) : 0;
            const outPtr = outLen > 0 ? exports.alloc(outLen) : 0;
            try {
                if (inLen > 0) {
                    new Uint8Array(exports.memory.buffer, inPtr, inLen).set(bytes);
                }
                return fn(inPtr, outPtr);
            }
            finally {
                if (inPtr !== 0) {
                    exports.dealloc(inPtr, inLen);
                }
                if (outPtr !== 0) {
                    exports.dealloc(outPtr, outLen);
                }
            }
        };
        return {
            isWasmBacked: true,
            stripAnsi(raw) {
                if (!raw) {
                    return "";
                }
                const encoded = textEncoder.encode(raw);
                return withBuffer(encoded, encoded.byteLength, (inPtr, outPtr) => {
                    const written = exports.strip_ansi(inPtr, encoded.byteLength, outPtr, encoded.byteLength);
                    const slice = new Uint8Array(exports.memory.buffer, outPtr, written);
                    return textDecoder.decode(slice.slice());
                });
            },
            classifyDiff(patch) {
                if (!patch) {
                    return { tags: [], added: 0, removed: 0, hunks: 0, files: 0 };
                }
                const encoded = textEncoder.encode(patch);
                let maxLines = 1;
                for (let i = 0; i < encoded.length; i++) {
                    if (encoded[i] === 0x0a) {
                        maxLines++;
                    }
                }
                const tagBytes = withBuffer(encoded, maxLines, (inPtr, outPtr) => {
                    const count = exports.classify_diff_lines(inPtr, encoded.byteLength, outPtr, maxLines);
                    return new Uint8Array(exports.memory.buffer, outPtr, count).slice();
                });
                const tags = [];
                let added = 0;
                let removed = 0;
                let hunks = 0;
                const lines = patch.split("\n");
                let files = 0;
                for (let i = 0; i < tagBytes.length; i++) {
                    const tag = String.fromCharCode(tagBytes[i]);
                    tags.push(tag);
                    if (tag === "+") {
                        added++;
                    }
                    else if (tag === "-") {
                        removed++;
                    }
                    else if (tag === "@") {
                        hunks++;
                    }
                    else if (tag === "H" && lines[i]?.startsWith("diff --git ")) {
                        files++;
                    }
                }
                return { tags, added, removed, hunks, files };
            },
            countMatches(haystack, needle) {
                if (!haystack || !needle) {
                    return 0;
                }
                const hayBytes = textEncoder.encode(haystack);
                const needleBytes = textEncoder.encode(needle);
                const hayPtr = exports.alloc(hayBytes.byteLength);
                const needlePtr = exports.alloc(needleBytes.byteLength);
                try {
                    new Uint8Array(exports.memory.buffer, hayPtr, hayBytes.byteLength).set(hayBytes);
                    new Uint8Array(exports.memory.buffer, needlePtr, needleBytes.byteLength).set(needleBytes);
                    return exports.count_substring_matches(hayPtr, hayBytes.byteLength, needlePtr, needleBytes.byteLength);
                }
                finally {
                    exports.dealloc(hayPtr, hayBytes.byteLength);
                    exports.dealloc(needlePtr, needleBytes.byteLength);
                }
            },
        };
    }
    catch {
        return createFallbackEngine();
    }
}
function stripAnsiTS(raw) {
    if (!raw) {
        return "";
    }
    let out = "";
    let i = 0;
    while (i < raw.length) {
        if (raw.charCodeAt(i) === 0x1b && i + 1 < raw.length) {
            const next = raw.charCodeAt(i + 1);
            if (next === 0x5b) {
                i += 2;
                while (i < raw.length) {
                    const b = raw.charCodeAt(i);
                    i++;
                    if (b >= 0x40 && b <= 0x7e) {
                        break;
                    }
                }
                continue;
            }
            if (next === 0x5d) {
                i += 2;
                while (i < raw.length) {
                    const b = raw.charCodeAt(i);
                    if (b === 0x07) {
                        i++;
                        break;
                    }
                    if (b === 0x1b && i + 1 < raw.length && raw.charCodeAt(i + 1) === 0x5c) {
                        i += 2;
                        break;
                    }
                    i++;
                }
                continue;
            }
        }
        out += raw[i];
        i++;
    }
    return out;
}
export function createFallbackEngine() {
    return {
        isWasmBacked: false,
        stripAnsi(raw) {
            return stripAnsiTS(raw);
        },
        classifyDiff(patch) {
            if (!patch) {
                return { tags: [], added: 0, removed: 0, hunks: 0, files: 0 };
            }
            const lines = patch.split("\n");
            const tags = [];
            let added = 0;
            let removed = 0;
            let hunks = 0;
            let files = 0;
            for (const rawLine of lines) {
                const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
                if (line.startsWith("diff --git ") ||
                    line.startsWith("--- ") ||
                    line.startsWith("+++ ") ||
                    line.startsWith("index ") ||
                    line.startsWith("new file ") ||
                    line.startsWith("deleted file ") ||
                    line.startsWith("rename ")) {
                    tags.push("H");
                    if (line.startsWith("diff --git ")) {
                        files++;
                    }
                }
                else if (line.startsWith("@@")) {
                    tags.push("@");
                    hunks++;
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
        },
        countMatches(haystack, needle) {
            if (!haystack || !needle) {
                return 0;
            }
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
        },
    };
}
