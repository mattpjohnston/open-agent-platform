import { describe, expect, it } from "vitest";
import {
  PairReplayCursor,
  extractAndStripPairInviteFromLocation,
  loadPairWasm,
  parsePairInviteFragment,
} from "../src/pair";
import {
  buildSplitDiffRows,
  classifyDiff,
  countMatches,
  matchesQuery,
  parseShellCommandArgs,
  parseUnifiedDiff,
  stripAnsi,
} from "../src/text";

function buildValidPairInviteFragment(): string {
  const hostEid = new Uint8Array(32).fill(0x11);
  const joinToken = new Uint8Array(32).fill(0x22);
  const relayBytes = new TextEncoder().encode("https://relay.example.com");
  const labelBytes = new TextEncoder().encode("workstation");
  const buf = new Uint8Array(3 + 32 + 32 + 8 + 2 + relayBytes.length + 1 + labelBytes.length);
  buf[0] = 1; // version
  buf[1] = 0x02; // has host label
  buf[2] = 3; // oap_operator
  buf.set(hostEid, 3);
  buf.set(joinToken, 35);
  new DataView(buf.buffer).setBigUint64(67, BigInt(1893456000), false);
  new DataView(buf.buffer).setUint16(75, relayBytes.length, false);
  buf.set(relayBytes, 77);
  buf[77 + relayBytes.length] = labelBytes.length;
  buf.set(labelBytes, 78 + relayBytes.length);
  let bin = "";
  for (const b of buf) {
    bin += String.fromCharCode(b);
  }
  const b64url = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `#pair-invite/1:${b64url}`;
}

describe("text diff and ANSI helpers", () => {
  it("strips ANSI CSI and OSC sequences cleanly", () => {
    const raw = "\x1b[32mPASS\x1b[0m \x1b]0;title\x07ok\u009b31merr\u009b0m";
    expect(stripAnsi(raw)).toBe("PASS okerr");
  });

  it("classifies hunk lines starting with --- and +++ accurately without miscounting files", () => {
    const patch = [
      "diff --git a/doc.md b/doc.md",
      "--- a/doc.md",
      "+++ b/doc.md",
      "@@ -1,2 +1,2 @@",
      "---- old heading",
      "++++ new heading",
      " unchanged",
      "",
    ].join("\n");
    const cls = classifyDiff(patch);
    expect(cls.files).toBe(1);
    expect(cls.hunks).toBe(1);
    expect(cls.added).toBe(1);
    expect(cls.removed).toBe(1);

    const parsed = parseUnifiedDiff(patch);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].path).toBe("doc.md");
    const split = buildSplitDiffRows(parsed[0]);
    expect(split.some((r) => r.leftKind === "del" && r.rightKind === "add")).toBe(true);
  });

  it("parses file paths containing spaces without truncation", () => {
    const patch = [
      "diff --git a/my folder/notes file.txt b/my folder/notes file.txt",
      "--- a/my folder/notes file.txt",
      "+++ b/my folder/notes file.txt",
      "@@ -1,1 +1,2 @@",
      " hello",
      "+world",
      "",
    ].join("\n");
    const parsed = parseUnifiedDiff(patch);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].path).toBe("my folder/notes file.txt");
  });

  it("supports unicode-safe case-insensitive matching", () => {
    expect(matchesQuery("Café résumé", "CAFÉ")).toBe(true);
    expect(countMatches("foo FOO foo", "foo")).toBe(3);
  });

  it("tokenizes quoted schedule shell commands and rejects unterminated quotes", () => {
    expect(parseShellCommandArgs('sh -c "go test ./..."')).toEqual({
      args: ["sh", "-c", "go test ./..."],
    });
    expect(parseShellCommandArgs("bash -lc 'echo \"hello world\"'")).toEqual({
      args: ["bash", "-lc", 'echo "hello world"'],
    });
    const bad = parseShellCommandArgs('sh -c "unterminated');
    expect(bad.error).toContain("Unterminated double quote");
    expect(bad.args).toEqual([]);
  });
});

describe("pairing invite fragment stripping and replay cursor", () => {
  it("synchronously strips pairing #fragment via history.replaceState before any fetch", () => {
    const hash = buildValidPairInviteFragment();
    const parsed = parsePairInviteFragment(hash);
    expect(parsed).not.toBeNull();
    expect(parsed?.scope).toBe("oap_operator");
    expect(parsed?.hostLabel).toBe("workstation");

    let replacedUrl = "";
    const res = extractAndStripPairInviteFromLocation(
      { pathname: "/sessions/craft-1", search: "?v=1", hash },
      {
        replaceState(_data, _unused, url) {
          replacedUrl = String(url ?? "");
        },
      },
    );
    expect(res.found).toBe(true);
    expect(res.stripped).toBe(true);
    expect(replacedUrl).toBe("/sessions/craft-1?v=1");
  });

  it("degrades cleanly when optional pair-wasm module is absent", async () => {
    const res = await loadPairWasm(async () => {
      throw new Error("not bundled");
    });
    expect(res.status).toBe("not_supported");
  });

  it("tracks monotonic replay cursor and detects event log rotation", () => {
    const cur = new PairReplayCursor();
    expect(cur.advance(5, "log-a").advanced).toBe(true);
    expect(cur.advance(3, "log-a").advanced).toBe(false);
    const rotated = cur.advance(1, "log-b");
    expect(rotated.rotated).toBe(true);
    expect(rotated.previousEventLogId).toBe("log-a");
    expect(cur.toQueryString()).toContain("after_seq=1");
  });
});
