import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createFallbackEngine, loadWasmViewer } from "../../internal/ui/dist/assets/wasm.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.resolve(__dirname, "../../internal/ui/dist/assets/viewer.wasm");

test("WASM viewer strips ANSI, classifies diffs, and counts matches", async () => {
  const bytes = await fs.readFile(wasmPath);
  const engine = await loadWasmViewer(bytes);
  assert.equal(engine.isWasmBacked, true, "expected genuine viewer.wasm instantiation");

  const stripped = engine.stripAnsi("\x1b[32mPASS\x1b[0m \x1b]0;oap\x07unit");
  assert.equal(stripped, "PASS unit");

  const patch = [
    "diff --git a/cmd/oap/main.go b/cmd/oap/main.go",
    "--- a/cmd/oap/main.go",
    "+++ b/cmd/oap/main.go",
    "@@ -1,2 +1,2 @@",
    "-old",
    "+new",
    " ctx",
  ].join("\n");
  const diff = engine.classifyDiff(patch);
  assert.equal(diff.files, 1);
  assert.equal(diff.hunks, 1);
  assert.equal(diff.added, 1);
  assert.equal(diff.removed, 1);
  assert.deepEqual(diff.tags, ["H", "H", "H", "@", "-", "+", " "]);

  assert.equal(engine.countMatches("Craft priority CRAFT craft", "craft"), 3);
  assert.equal(engine.countMatches("anything", ""), 0);
});

test("Fallback TS engine preserves semantics parity with WASM", () => {
  const fb = createFallbackEngine();
  assert.equal(fb.isWasmBacked, false);
  assert.equal(fb.stripAnsi("\x1b[31mERR\x1b[0m"), "ERR");
  assert.equal(fb.countMatches("One ONE one", "one"), 3);
  const diff = fb.classifyDiff("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b");
  assert.equal(diff.added, 1);
  assert.equal(diff.removed, 1);
  assert.equal(diff.hunks, 1);
});
