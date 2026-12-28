import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearMarkdownCache,
  getMarkdownCacheStats,
  renderCachedMarkdown,
  renderCachedMarkdownBlocks,
  renderMarkdownToSafeHtml,
  sanitizeHref,
} from "../src/runtime/markdown";

beforeEach(() => {
  clearMarkdownCache();
});

describe("markdown safe static-HTML renderer (P1-23, CSP, Opus/Astra hardening)", () => {
  it("renders headings, lists, emphasis, inline code, tables, and fenced code blocks", () => {
    const md = [
      "# Heading One",
      "",
      "Check **bold**, *italic*, ~~old~~, `allow_once`, and literal snake_case_token.",
      "",
      "- first item",
      "- second item",
      "",
      "1. step one",
      "2. step two",
      "",
      "> Quoted note",
      "",
      "| Col A | Col B |",
      "| --- | --- |",
      "| `a` | **b** |",
      "",
      "```ts",
      "const x = a < b && c > d;",
      "```",
    ].join("\n");

    const html = renderMarkdownToSafeHtml(md);
    expect(html).toContain('<h3 class="md-h md-h1">Heading One</h3>');
    expect(html).toContain("<strong>bold</strong>");
    expect(html).toContain("<em>italic</em>");
    expect(html).toContain("<del>old</del>");
    expect(html).toContain('<code class="md-inline-code">allow_once</code>');
    expect(html).toContain("snake_case_token");
    expect(html).not.toContain("<em>case</em>");
    expect(html).toContain('<ul class="md-list"><li>first item</li><li>second item</li></ul>');
    expect(html).toContain('<ol class="md-list md-list-ordered"><li>step one</li>');
    expect(html).toContain(
      '<blockquote class="md-quote"><p class="md-p">Quoted note</p></blockquote>',
    );
    expect(html).toContain('<table class="md-table">');
    expect(html).toContain('data-md-code-block="true"');
    expect(html).toContain('data-copy-code="true"');
    expect(html).toContain('<span class="md-code-lang mono">ts</span>');
    expect(html).toContain("const x = a &lt; b &amp;&amp; c &gt; d;");
  });

  it("parses ordered list start attrs, nesting, wrapped lines, paragraphs & code", () => {
    const md = [
      "3. Third item",
      "   wrapped continuation",
      "",
      "   Second paragraph in item 3",
      "",
      "   ```ts",
      "   const nested = true;",
      "   ```",
      "   - Nested bullet A",
      "   - Nested bullet B",
      "4. Fourth item",
    ].join("\n");

    const container = document.createElement("div");
    container.innerHTML = renderMarkdownToSafeHtml(md);

    const ol = container.querySelector("ol");
    expect(ol?.getAttribute("start")).toBe("3");
    const topItems = ol?.querySelectorAll(":scope > li");
    expect(topItems).toHaveLength(2);
    expect(topItems?.[0]?.textContent).toContain("Third item wrapped continuation");
    expect(topItems?.[0]?.textContent).toContain("Second paragraph in item 3");
    expect(topItems?.[0]?.querySelector('[data-md-code-block="true"] code')?.textContent).toBe(
      "const nested = true;",
    );
    expect(topItems?.[0]?.querySelectorAll("ul > li")).toHaveLength(2);
  });

  it("renders local filesystem paths as data-copy-path buttons, never target=_blank links", () => {
    const md =
      "See [ThreadView](/abs/path.ts:42) and bare /home/matt/repo/app.tsx:108 " +
      "or [ext](https://example.com).";
    const container = document.createElement("div");
    container.innerHTML = renderMarkdownToSafeHtml(md);

    const pathBtns = container.querySelectorAll<HTMLButtonElement>("[data-copy-path]");
    expect(pathBtns).toHaveLength(2);
    expect(pathBtns[0]?.dataset.copyPath).toBe("/abs/path.ts:42");
    expect(pathBtns[1]?.dataset.copyPath).toBe("/home/matt/repo/app.tsx:108");

    const anchors = container.querySelectorAll("a");
    expect(anchors).toHaveLength(1);
    expect(anchors[0]?.getAttribute("href")).toBe("https://example.com");
    expect(anchors[0]?.getAttribute("target")).toBe("_blank");
  });

  it("handles unclosed code fences cleanly during live streaming", () => {
    const html = renderMarkdownToSafeHtml('Streaming:\n\n```rust\nfn main() {\n  println!("hi");');
    expect(html).toContain('<span class="md-code-lang mono">rust</span>');
    expect(html).toContain("fn main() {");
    expect(html).toContain("println!(&quot;hi&quot;);");
  });

  it("blocks raw HTML passthrough, inline styles, and event handlers in DOM (CSP)", () => {
    const hostile = [
      "<script>alert(1)</script>",
      '<img src="x" onerror="alert(2)">',
      "<svg onload=alert(3)></svg>",
      '<iframe src="https://evil.example"></iframe>',
      "<style>body { background: red; }</style>",
      '<div style="color: red" onclick="steal()">styled</div>',
      "[click](javascript:alert(4))",
      "[sneaky](  JaVaScRiPt:alert(5))",
      "[data](data:text/html,<script>alert(6)</script>)",
      "[vb](vbscript:msgbox(7))",
      "[proto](//evil.example/payload)",
      "[bs](/\\evil.example/payload)",
    ].join("\n\n");

    const html = renderMarkdownToSafeHtml(hostile);
    const el = document.createElement("div");
    el.innerHTML = html;

    expect(el.querySelectorAll("script, style, img, svg, iframe, object, embed")).toHaveLength(0);
    expect(el.querySelectorAll("[style], [onclick], [onerror], [onload]")).toHaveLength(0);
    expect(el.querySelectorAll("a")).toHaveLength(0);
    expect(el.textContent).toContain("<script>alert(1)</script>");
    expect(el.textContent).toContain('<div style="color: red" onclick="steal()">styled</div>');
  });

  it("sanitizes hrefs via URL origin checks and rejects backslashes/controls", () => {
    expect(sanitizeHref("https://example.com/docs")).toBe("https://example.com/docs");
    expect(sanitizeHref("http://localhost:47319/")).toBe("http://localhost:47319/");
    expect(sanitizeHref("mailto:ops@example.com")).toBe("mailto:ops@example.com");
    expect(sanitizeHref("/docs/v2")).toBe("/docs/v2");
    expect(sanitizeHref("./local.md")).toBe("./local.md");
    expect(sanitizeHref("../parent.md")).toBe("../parent.md");
    expect(sanitizeHref("#section-1")).toBe("#section-1");

    expect(sanitizeHref("javascript:alert(1)")).toBeNull();
    expect(sanitizeHref("java\tscript:alert(1)")).toBeNull();
    expect(sanitizeHref("data:text/html,hi")).toBeNull();
    expect(sanitizeHref("vbscript:foo")).toBeNull();
    expect(sanitizeHref("//evil.example/x")).toBeNull();
    expect(sanitizeHref("/\\evil.example/x")).toBeNull();
    expect(sanitizeHref("\\/evil.example/x")).toBeNull();
    expect(sanitizeHref("   ")).toBeNull();
  });

  it("handles pathological delimiters and giant sparse tables in bounded time and size", () => {
    const repeatedStars = "*".repeat(20_000);
    const starsHtml = renderMarkdownToSafeHtml(repeatedStars);
    expect(starsHtml.length).toBeGreaterThan(0);

    const wideHeader = `| ${Array.from({ length: 80 }, (_, i) => `c${i}`).join(" | ")} |`;
    const wideSep = `| ${Array.from({ length: 80 }, () => "---").join(" | ")} |`;
    const wideRow = `| ${Array.from({ length: 80 }, (_, i) => `v${i}`).join(" | ")} |`;
    const giantTable = [wideHeader, wideSep, ...Array.from({ length: 250 }, () => wideRow)].join(
      "\n",
    );
    const el = document.createElement("div");
    el.innerHTML = renderMarkdownToSafeHtml(giantTable);
    expect(el.querySelectorAll("th").length).toBeLessThanOrEqual(32);
    expect(el.querySelectorAll("td").length).toBeLessThanOrEqual(2001);
  });

  it("searches for each unmatched delimiter only once per position (P1-7)", () => {
    for (const unit of ["*a ", "_a ", "~~a "]) {
      const text = unit.repeat(10_000);
      const spy = vi.spyOn(String.prototype, "startsWith");
      const html = renderMarkdownToSafeHtml(text);
      const comparisons = spy.mock.calls.length;
      spy.mockRestore();
      expect(html, unit).not.toMatch(/<(em|strong|del)>/);
      // Rescanning a 4096-character window per opener would need thousands per character.
      expect(comparisons, unit).toBeLessThan(text.length * 3);
    }

    const distantTicks = `\`${"x".repeat(5_000)}`.repeat(6);
    expect(renderMarkdownToSafeHtml(distantTicks)).not.toContain("<code");
    const brackets = "[".repeat(40_000);
    expect(renderMarkdownToSafeHtml(brackets)).toBe(`<p class="md-p">${brackets}</p>`);
  });

  it("still pairs delimiters correctly after earlier unmatched ones (P1-7)", () => {
    const render = (md: string) =>
      renderMarkdownToSafeHtml(md).replace(/^<p class="md-p">|<\/p>$/g, "");
    expect(render("*a* then *b*")).toBe("<em>a</em> then <em>b</em>");
    expect(render("**bold** and ~~gone~~ and **more**")).toBe(
      "<strong>bold</strong> and <del>gone</del> and <strong>more</strong>",
    );
    expect(render("`a` ``b ` c`` `d`")).toBe(
      '<code class="md-inline-code">a</code> <code class="md-inline-code">b ` c</code> ' +
        '<code class="md-inline-code">d</code>',
    );
    const links = render("[open [a [b]](https://x.example/p(1)) [c](https://y.example)");
    expect(links).toContain('href="https://x.example/p(1)"');
    expect(links).toContain(">a [b]</a>");
    expect(links).toContain('href="https://y.example"');
  });

  it("counts the key, source, joined HTML and every block toward the cache budget (P2-12)", () => {
    const key = "msg_budget";
    const source = "First paragraph\n\nSecond paragraph\n\nThird";
    const { completedBlocks, tailBlock } = renderCachedMarkdownBlocks(key, source);
    expect(completedBlocks).toHaveLength(2);
    const blockChars = [...completedBlocks, tailBlock].join("").length;
    expect(getMarkdownCacheStats()).toEqual({
      entries: 1,
      bytes: 2 * (key.length + source.length + 2 * blockChars),
    });
  });

  it("splits frozen completed + live tail blocks and enforces 2 MiB true-LRU cache", () => {
    const chunk1 = "```ts\nconst a = 1;\n```\n\nStreaming start";
    const blocks1 = renderCachedMarkdownBlocks("stream_msg", chunk1);
    expect(blocks1.completedBlocks).toHaveLength(1);
    expect(blocks1.completedBlocks[0]).toContain("const a = 1;");
    expect(blocks1.tailBlock).toContain("Streaming start");

    const chunk2 = "```ts\nconst a = 1;\n```\n\nStreaming start more tokens";
    const blocks2 = renderCachedMarkdownBlocks("stream_msg", chunk2);
    expect(blocks2.completedBlocks[0]).toBe(blocks1.completedBlocks[0]);
    expect(blocks2.tailBlock).toContain("more tokens");

    // True-LRU byte budget + skip oversized entries.
    const huge = "x".repeat(150_000);
    renderCachedMarkdown("oversized", huge);
    expect(getMarkdownCacheStats().bytes).toBeLessThanOrEqual(2 * 1024 * 1024);

    for (let i = 0; i < 60; i += 1) {
      renderCachedMarkdown(`k_${i}`, "a".repeat(25_000));
    }
    expect(getMarkdownCacheStats().bytes).toBeLessThanOrEqual(2 * 1024 * 1024);
  });
});
