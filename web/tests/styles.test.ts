import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { getTerminalTheme } from "../src/runtime/terminalSurface";

const STYLES_DIR = join(dirname(fileURLToPath(import.meta.url)), "../src/styles");

interface CssRule {
  /** Enclosing at-rules and parent selectors, outermost first. */
  readonly context: readonly string[];
  readonly selectors: readonly string[];
  readonly declarations: string;
}

/** Just enough CSS parsing to check rules jsdom cannot, because it has no layout engine. */
function parseRules(fileName: string): CssRule[] {
  const css = readFileSync(join(STYLES_DIR, fileName), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  const rules: CssRule[] = [];
  const open: Array<{ prelude: string; declarations: string }> = [];
  let pending = "";
  for (const ch of css) {
    if (ch === "{") {
      open.push({ prelude: pending.trim().replace(/\s+/g, " "), declarations: "" });
      pending = "";
    } else if (ch === ";") {
      const block = open.at(-1);
      if (block) {
        block.declarations += `${pending.trim()};`;
      }
      pending = "";
    } else if (ch === "}") {
      const block = open.pop();
      if (block) {
        rules.push({
          context: open.map((parent) => parent.prelude),
          selectors: block.prelude.split(",").map((selector) => selector.trim()),
          declarations: block.declarations,
        });
      }
      pending = "";
    } else {
      pending += ch;
    }
  }
  return rules;
}

const APP = parseRules("app.css");
const DIFF = parseRules("diff-pty.css");
const THREAD = parseRules("thread-md.css");

function declarationsFor(rules: readonly CssRule[], selector: string, context?: string): string {
  return rules
    .filter(
      (rule) =>
        rule.selectors.includes(selector) &&
        (context === undefined || rule.context.includes(context)),
    )
    .map((rule) => rule.declarations)
    .join("");
}

describe("stylesheet layout contracts", () => {
  it("never lets a full column scroller squash its children (W2-P0-01)", () => {
    for (const selector of [
      ".event-list > *",
      ".event-card",
      ".event-header",
      ".approval-card",
      ".palette-list > *",
      ".diff-file-card",
      ".diff-file-header",
    ]) {
      expect(declarationsFor(APP, selector), selector).toContain("flex-shrink: 0;");
    }
    for (const selector of [
      ".diff-pane .pane-scroll > *",
      ".diff-file-card",
      ".diff-file-header",
    ]) {
      expect(declarationsFor(DIFF, selector), selector).toContain("flex-shrink: 0;");
    }
    const mentionItems = THREAD.find(
      (rule) => rule.context.includes(".composer-mention-menu") && rule.selectors.includes("& > *"),
    );
    expect(mentionItems?.declarations).toContain("flex-shrink: 0;");
  });

  it("hides desktop-only TopBar buttons from a layer that outranks .btn (W2-P1-01)", () => {
    const hiding = APP.filter((rule) => rule.selectors.includes(".topbar-desktop-only"));
    expect(hiding).toHaveLength(1);
    expect(hiding[0]!.context).toEqual(["@layer utilities", "@media (max-width: 719px)"]);
    expect(hiding[0]!.declarations).toContain("display: none;");
  });

  it("declares CSS @layer order with reset before components and hinge-aware foldable grids", () => {
    const rawApp = readFileSync(join(STYLES_DIR, "app.css"), "utf8");
    const layerOrder = /@layer\s+reset,\s*tokens,\s*layout,\s*components,\s*utilities;/.exec(
      rawApp,
    );
    expect(layerOrder).not.toBeNull();
    expect(rawApp.indexOf("@layer reset {")).toBeLessThan(rawApp.indexOf("@layer components {"));
    expect(declarationsFor(APP, ".cockpit-shell")).toContain("var(--oap-keyboard-inset");
    expect(rawApp).toContain("@media (horizontal-viewport-segments: 2)");
    expect(rawApp).toContain("@media (vertical-viewport-segments: 2)");
    expect(rawApp).toContain("env(viewport-segment-width 0 0");
    expect(rawApp).toContain("env(viewport-segment-left 1 0");
    expect(rawApp).toContain("env(viewport-segment-width 1 0");
    expect(
      declarationsFor(APP, ".cockpit-main::after", "@media (horizontal-viewport-segments: 2)"),
    ).toContain("pointer-events: none;");
    expect(
      declarationsFor(APP, ".cockpit-main::after", "@media (vertical-viewport-segments: 2)"),
    ).toContain("pointer-events: none;");
  });

  it("sizes inline notes to the visible diff width and enlarges touch targets (W2-P1-02)", () => {
    expect(declarationsFor(DIFF, ".diff-code-scroll")).toContain("container-type: inline-size;");
    for (const note of [".diff-inline-comment", ".diff-inline-comment-composer"]) {
      expect(declarationsFor(DIFF, note), note).toContain("position: sticky;");
      expect(declarationsFor(DIFF, `.diff-code-scroll ${note}`), note).toContain(
        "max-width: 100cqi;",
      );
    }
    const touch = declarationsFor(DIFF, ".diff-comment-trigger", "@media (pointer: coarse)");
    expect(touch).toContain("min-width: 44px;");
    expect(touch).toContain("min-height: 44px;");
  });

  it("reveals the comment trigger on hover, keyboard focus and touch (N22)", () => {
    expect(declarationsFor(DIFF, ".diff-row:hover .diff-comment-trigger")).toContain("opacity: 1;");
    expect(declarationsFor(DIFF, ".diff-comment-trigger:focus-visible")).toContain("opacity: 1;");
    expect(declarationsFor(DIFF, ".diff-comment-trigger", "@media (hover: none)")).toContain(
      "opacity: 1;",
    );
  });

  it("hides keyboard hints on touch and keeps the git buttons on one row (N23)", () => {
    const hint = APP.find((rule) => rule.selectors.includes(".shortcut-hint"));
    expect(hint?.context).toEqual(["@layer utilities", "@media (pointer: coarse)"]);
    expect(hint?.declarations).toContain("display: none;");
    expect(declarationsFor(DIFF, ".diff-action-row > .diff-text-input")).toContain(
      "flex-basis: 100%;",
    );
  });

  it("gives approvals a neutral card with an amber edge and a 14px title (N21)", () => {
    const card = declarationsFor(APP, ".approval-card");
    expect(card).toContain("background: var(--surface);");
    expect(card).toContain("border-left: 3px solid var(--warn);");
    const title = declarationsFor(APP, ".approval-title");
    expect(title).toContain("font-size: 14px;");
    expect(title).toContain("color: var(--ink);");
  });

  it("paints the terminal container the same colour as the terminal itself (N20)", () => {
    const light = getTerminalTheme("light").background;
    const dark = getTerminalTheme("dark").background;
    const tokens = APP.map((rule) => rule.declarations).join("");
    expect(tokens).toContain(`--terminal-bg: light-dark(${light}, ${dark});`);
    expect(declarationsFor(DIFF, ".pty-terminal-host")).toContain(
      "background: var(--terminal-bg);",
    );
    expect(declarationsFor(DIFF, ".pty-terminal-host .xterm")).toContain(
      "background-color: var(--terminal-bg);",
    );
    expect(declarationsFor(DIFF, ".pty-terminal-host .xterm .xterm-viewport")).toContain(
      "background-color: var(--terminal-bg);",
    );
  });

  it("keeps horizontal-fold modals in Segment 0 from @layer components and sizes vertical-fold + short landscape cleanly (R1)", () => {
    const rawApp = readFileSync(join(STYLES_DIR, "app.css"), "utf8");
    const compStart = rawApp.indexOf("@layer components {");
    const foldModalIdx = rawApp.indexOf("@media (horizontal-viewport-segments: 2)", compStart);
    expect(foldModalIdx).toBeGreaterThan(compStart);
    expect(rawApp.slice(foldModalIdx)).toContain(".modal-card-wide");
    expect(rawApp.slice(foldModalIdx)).toContain("viewport-segment-width 0 0");

    const vFoldMain = declarationsFor(
      APP,
      ".cockpit-main",
      "@media (vertical-viewport-segments: 2)",
    );
    expect(vFoldMain).toContain("var(--oap-topbar-h");
    expect(vFoldMain).toContain("minmax(0, 1fr)");
    expect(
      declarationsFor(APP, ".cockpit-main > .rail-pane", "@media (vertical-viewport-segments: 2)"),
    ).toContain("position: absolute;");

    expect(
      declarationsFor(APP, ".composer-shell", "@media (max-height: 500px) and (pointer: coarse)"),
    ).toContain("overflow-y: auto;");
    expect(
      declarationsFor(
        THREAD,
        ".workflow-chips",
        "@media (max-height: 500px) and (pointer: coarse)",
      ),
    ).toContain("flex-wrap: nowrap;");
  });

  it("scrolls short onboarding screens cleanly and compacts vertical-fold composer controls (R2)", () => {
    const onboardingShell = declarationsFor(APP, ".onboarding-shell");
    expect(onboardingShell).toContain("align-items: flex-start;");
    expect(onboardingShell).toContain("overflow-y: auto;");
    expect(declarationsFor(APP, ".onboarding-card")).toContain("margin: auto;");

    expect(
      declarationsFor(APP, ".composer-shell", "@media (vertical-viewport-segments: 2)"),
    ).toContain("overflow-y: auto;");
    expect(
      declarationsFor(APP, ".thread-pane", "@media (vertical-viewport-segments: 2)"),
    ).toContain("overflow-y: auto;");
    expect(
      declarationsFor(THREAD, ".workflow-chips", "@media (vertical-viewport-segments: 2)"),
    ).toContain("flex-wrap: nowrap;");
  });

  it("bundles self-hosted Geist Sans and Paper Mono without Instrument Sans", () => {
    const rawApp = readFileSync(join(STYLES_DIR, "app.css"), "utf8");
    expect(rawApp).toContain('font-family: "Geist";');
    expect(rawApp).toContain("font-weight: 100 900;");
    expect(rawApp).toContain('font-family: "Paper Mono";');
    expect(rawApp).toContain(
      '--font-sans: "Geist", ui-sans-serif, system-ui, -apple-system, sans-serif;',
    );
    expect(rawApp).not.toContain("Instrument Sans");
  });
});
