# `@wterm/ghostty` + `@wterm/dom` vs `@xterm/xterm 6.0.0` Empirical Spike

**Date:** 2026-12-28
**Track:** Phase 2 Wave 2 Track D (`p2w2-wterm-spike`)
**Verdict:** **NO-GO (Defer)** for replacing `@xterm/xterm 6.0.0` today under OAP's strict CSP and bundle constraints. Revisit once upstream `@wterm/dom` removes HTML `style="..."` attribute emission from `innerHTML` and OAP decides whether to allow `'wasm-unsafe-eval'` in `STRICT_CSP_HEADER`.

> **Environment:** Isolated Vite `8.4.5` scratch project in `/var/tmp/oap-wterm-spike` (disk-backed btrfs; `/tmp` untouched; zero edits to `web/` or `crates/`). Live browser runs executed in Google Chrome for Testing `159.0.8154.112` via `playwright-core 1.66.1` (headless, SwiftShader WebGL2 where WebGL was requested).
>
> **Packages tested:**
> - `@wterm/ghostty@0.6.1` (latest on npm, Apache-2.0, `vercel-labs/wterm`)
> - `@wterm/dom@0.6.1` (latest on npm, Apache-2.0, depends on `@wterm/core@0.6.1`)
> - `@xterm/xterm@6.0.0`, `@xterm/addon-fit@0.11.0`, `@xterm/addon-webgl@0.19.0`

---

## 1. Bundle Footprint

Built with Vite `8.4.5` mirroring `web/vite.config.ts` (`target: "es2022"`, `cssCodeSplit: false`, `assetsInlineLimit: 0`, `sourcemap: false`).

### Current OAP baseline (`web/dist/assets/`)

| Asset | Raw | Gzip (`level 6` / `gzip -c`) | Notes |
| --- | ---: | ---: | --- |
| `web/dist/assets/cockpit.js` | `701,840 B` (`701.84 kB`) | `192,979 B` (`gzip6`) / `192,654 B` (`gzip -c`) / `192,230 B` (`gzip9`) | Task brief cited `194.45 kB` gzip; live file measured `192.98 kB` (`gzip6`). |
| `web/dist/assets/cockpit.css` | `47,102 B` (`47.10 kB`) | `8,675 B` (`gzip -c`) | Includes `@xterm/xterm/css/xterm.css`. |

### Isolated minified app builds (apples-to-apples terminal engine comparison)

| Bundle | Asset | Raw | Gzip (`level 6`) | Gzip (`level 9`) | Loading behavior |
| --- | --- | ---: | ---: | ---: | --- |
| **`appXterm`** (`@xterm/xterm 6.0.0` + `fit` + `webgl` + CSS) | `assets/bench-xterm.js` | `452,349 B` | `115,386 B` | `114,749 B` | Eager in main bundle |
| | `assets/style.css` | `4,584 B` | `1,254 B` | `1,241 B` | Eager CSS |
| | **Total (`appXterm`)** | **`456,933 B`** | **`116,640 B`** | **`115,990 B`** | Zero WASM |
| **`appWterm`** (`@wterm/dom 0.6.1` + `@wterm/ghostty 0.6.1` + CSS) | `assets/bench-wterm.js` | `182,306 B` | `53,056 B` | `52,759 B` | Eager in main bundle |
| | `assets/style.css` | `9,044 B` | `2,378 B` | `2,374 B` | Eager CSS (`@wterm/dom` alone: `8,613 B` raw / `2,241 B` gzip6) |
| | `assets/ghostty-vt-D0NNhGu2.wasm` | `599,627 B` | `198,129 B` | `197,660 B` | **Separate lazy-fetched asset** via `new URL("/assets/ghostty-vt-*.wasm", import.meta.url)` on `GhosttyCore.load()` |
| | `assets/wasm-inline-DZwx1g1P.js` | `73,478 B` | `31,693 B` | `31,686 B` | **Dead dynamic-import chunk** pulled from `@wterm/core/dist/wasm-loading.js` (unused Zig fallback base64 WASM!) |
| | **Active wire total (JS + CSS + `ghostty-vt.wasm`)** | **`790,977 B`** | **`253,563 B`** | **`252,793 B`** | **Not inlined** |
| | **Disk total (incl. dead `wasm-inline-*.js`)** | **`864,455 B`** | **`285,256 B`** | **`284,479 B`** | Emitted even when only `GhosttyCore` is imported |

*(Unminified Vite library-mode checks also recorded: `xterm.js` `535,659 B` raw / `122,993 B` gzip6, `xterm.css` `3,974 B` raw / `1,037 B` gzip6; `wterm-zig.js` `188,888 B` raw / `50,064 B` gzip6; `wterm-ghostty.js` `1,014,675 B` raw / `314,085 B` gzip6 — Vite disables minification for ES `lib` builds by default, so use `appXterm` vs `appWterm` for bundle budgeting.)*

### Net bundle delta vs `@xterm/xterm 6.0.0`

- **Main JS only (before PTY drawer opens):** **-270.0 kB raw / -62.3 kB gzip6** (`cockpit.js` would shrink from `701.84 kB` raw to roughly `~432 kB` raw).
- **CSS:** **+4.5 kB raw / +1.1 kB gzip6**.
- **Active wire total once PTY drawer opens (including lazy `ghostty-vt.wasm`):** **+334.0 kB raw / +136.9 kB gzip6** (**2.17× gzipped** vs xterm).
- **Total emitted `web/dist` assets (if dead `wasm-inline-*.js` is not suppressed):** **+407.5 kB raw / +168.6 kB gzip6**.
- **WASM inlining:** `ghostty-vt.wasm` (`599.6 kB` raw, `586 KiB`) is **NOT inlined** — it is emitted separately and fetched lazily via `fetch()` + `WebAssembly.compileStreaming` / `WebAssembly.compile`. (Even without `assetsInlineLimit: 0`, it exceeds Vite's default 4 kB inline threshold.)
- **Server MIME gap:** `crates/oap-server/src/http_routes.rs:253-267` (`mime_for_path`) has **no `.wasm` mapping** (falls through to `application/octet-stream`), while `with_security_headers` sets `X-Content-Type-Options: nosniff`. Without adding `Some("wasm") => "application/wasm"`, `WebAssembly.compileStreaming` skips streaming compilation and falls back to `arrayBuffer()` + `WebAssembly.compile()`.

---

## 2. Strict CSP Audit (Live Headless Chromium)

Tested against OAP's exact `STRICT_CSP_HEADER` from `crates/oap-server/src/security.rs:16`:

```text
default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'
```

Each cell mounted a terminal and wrote one styled line (`TRUECOLOR-RED`, `BG-BLUE`, bold/italic/underline/strikethrough).

| Engine / Mode | CSP Profile | Init OK? | `<style>` tags | `[style]` attrs | `adoptedStyleSheets` | CSP violations (`securitypolicyviolation`) | Console errors | ANSI truecolor applied? |
| --- | --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| `xterm` (WebGL, **no** proxy) | Exact `STRICT_CSP_HEADER` | Yes | 1 | 9 | 0 | **10** (`style-src-elem \| inline`) | 11 *(10 CSP + 1 favicon 404)* | Canvas |
| `xterm` (WebGL, **with** `createCspSafeDocument`) | Exact `STRICT_CSP_HEADER` | Yes | **1** | 9 | 0 | **2** (`style-src-elem \| inline`) | **2** | Canvas |
| `xterm` (DOM, **with** `createCspSafeDocument`) | Exact `STRICT_CSP_HEADER` | Yes | **1** | 43 | 2 | **2** (`style-src-elem \| inline`) | **4** *(2 `style-src-elem` + 2 `style-src-attr`)* | Blocked on bypassed attrs |
| `wterm-ghostty` (DOM) | Exact `STRICT_CSP_HEADER` | **NO** | 0 | 0 | 0 | **2** (`script-src \| wasm-eval`) | 0 *(rejected promise)* | N/A — hard fail |
| `wterm-ghostty` (DOM) | `+ 'wasm-unsafe-eval'` | Yes | 0 | 38 | 0 | **65** (`style-src-attr \| inline`) | **65** | **NO** (stripped to default `#e6e8ec`) |
| `wterm-ghostty` (WebGL) | `+ 'wasm-unsafe-eval'` | Yes | 0 | 40 | 0 | **59** (`style-src-attr \| inline`) | **65** | **NO** on DOM text layer |
| `wterm-ghostty` (DOM) | `+ 'wasm-unsafe-eval'` + `style-src-attr 'unsafe-inline'` | Yes | 0 | 38 | 0 | **0** | **0** | **YES** (`rgb(255, 100, 80)`) |
| `wterm-ghostty` (WebGL) | `+ 'wasm-unsafe-eval'` + `style-src-attr 'unsafe-inline'` | Yes | 0 | 40 | 0 | **0** | **0** | **YES** (`rgb(255, 100, 80)`) |

### Root causes verified in package source

1. **Why `@wterm/ghostty` fails exact `STRICT_CSP_HEADER`:**
   `@wterm/ghostty/dist/wasm-bindings.js:53,64,111` calls `WebAssembly.compileStreaming` / `WebAssembly.compile` / `WebAssembly.instantiate`. Under `script-src 'self'` without `'wasm-unsafe-eval'`, Chromium rejects immediately with:
   > `CompileError: WebAssembly.compile(): Compiling or instantiating WebAssembly module violates the following Content Security policy directive because 'unsafe-eval' is not an allowed source of script in the following Content Security Policy directive: "script-src 'self'".`
   Adding **`'wasm-unsafe-eval'`** (NOT full `'unsafe-eval'`) resolves WASM compilation cleanly.

2. **Why `@wterm/dom` fails `style-src 'self'` (and why OAP's `createCspSafeDocument` Proxy cannot fix it):**
   `@wterm/dom/dist/renderer.js:152,155,898,910` builds HTML strings containing inline `style="..."` attributes (`<span style="...">`) and injects them via `row.innerHTML = ...` and `range.createContextualFragment(html)`. Chromium blocks every attribute as `style-src-attr | inline` (65 violations for a single styled line in DOM mode; 59 in WebGL mode). Because `innerHTML` and `createContextualFragment` bypass `document.createElement`, a `Document` Proxy cannot intercept them. Minimal CSP change required for zero violations with unmodified `@wterm/dom 0.6.1`:
   ```text
   script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; style-src-attr 'unsafe-inline';
   ```
   *(Note: `wterm` creates **0** `<style>` tags — all stylesheet rules live in `@wterm/dom/src/terminal.css`. So `style-src-elem` remains `'self'`, only `style-src-attr 'unsafe-inline'` and `'wasm-unsafe-eval'` are needed.)*

3. **Bonus finding in OAP's current `@xterm/xterm 6.0.0` setup:**
   Even with OAP's `createCspSafeDocument` Proxy (`web/src/runtime/terminalSurface.ts:209`), `@xterm/xterm@6.0.0` (`lib/xterm.mjs`) executes `n.mainDocument.createElement("style")` inside its scrollable-element implementation, bypassing `options.documentOverride`. That leaves **1 real `<style>` tag** and **2 `style-src-elem | inline` violations** (plus 2 `style-src-attr` errors in DOM fallback mode). Track this as a separate follow-up bug against xterm 6.0.0 regardless of the wterm decision.

---

## 3. Daily-Driver Matrix (Live Headless Chromium)

*(Run under exact `STRICT_CSP_HEADER` for `xterm 6.0.0`, and minimal passing CSP `wasmAndStyleAttr` for `wterm-ghostty 0.6.1`. Note: under unmodified `STRICT_CSP_HEADER`, `wterm` fails all rows at startup.)*

| Capability | `@xterm/xterm 6.0.0` (WebGL) | `@wterm/ghostty 0.6.1` (DOM) | `@wterm/ghostty 0.6.1` (WebGL) | Notes / Caveats |
| --- | --- | --- | --- | --- |
| **5,000-line scrollback retention & scroll perf** | **Pass** — `baseY=5000`, `5029` non-empty lines retained (`SB-00472..SB-05500`), `16` DOM nodes, `30`-step scroll median **`17.4 ms`** / max **`32.5 ms`** (write+paint `284.6 ms`) | **Pass** — `scrollbackCount=5000`, `discardedCount=472`, `5028` non-empty (`SB-00473..SB-05500`), **`170` DOM nodes** (virtualized), `scrollHeight=85,517 px`, `30`-step scroll median **`16.7 ms`** / max **`18.9 ms`** (write+paint **`45.0 ms`**) | **Pass** — identical retention, `171` DOM nodes, scroll median **`16.6 ms`** / max **`18.1 ms`**; write+paint **`474.2 ms`** (SwiftShader WebGL2 upload) | Both cap memory cleanly at 5,000 lines; `wterm` DOM write+paint on 5.5k lines was **6.3× faster** than `xterm` WebGL (`45.0 ms` vs `284.6 ms`), and scroll frame jitter was tighter (`18.9 ms` vs `32.5 ms` max). |
| **Selection + copy (`Ctrl+Shift+C` / `Ctrl+C`)** | **Pass** — mouse drag (`"ELECT-LINE-ONE alpha beta gamma"`), `selectAll()` (`121 B`), and `Ctrl+Shift+C` (via host `attachTerminalKeyHandler`) copied cleanly | **Caveat** — mouse drag & `selectAll()` work and **`Ctrl+C`** copies cleanly (`"ALPHA BETA GAMMA            "`, `selectAll` trimmed hard newlines), **but `Ctrl+Shift+C` does NOT copy natively** | **Caveat** — same as DOM | `wterm` listens to DOM `copy` events (`Ctrl+C` / `Cmd+C`); OAP must wire a capture-phase `keydown` listener for `Ctrl+Shift+C` to match current UX. Partial-row drag in `wterm` preserves trailing cell spaces. |
| **Bracketed paste & ESC smuggling safety** | **Security caveat** — raw `\x1b[201~rm -rf /` passed through verbatim (`\x1b[200~hello\x1b[201~rm -rf /\x1b[201~`) | **Pass (stronger security)** — strips embedded `\x1b` (`\x1b[200~hello[201~rm -rf /\x1b[201~`), blocking bracketed-paste breakout | **Pass (stronger security)** — identical | Clear security win in `@wterm/dom/dist/input.js:454`. Consider sanitizing paste `\x1b` in OAP's xterm path immediately. |
| **`fit` / dynamic resize** | **Pass** — `600×300 → 83×14`, `960×560 → 135×26`, `420×220 → 58×10`, `800×520 → 112×24` | **Pass** — `600×300 → 62×17`, `960×560 → 99×32`, `420×220 → 43×12`, `800×520 → 82×30` (4/4 `onResize` callbacks fired) | **Pass** — identical | `wterm` computed fewer cols/rows at identical CSS size because `@wterm/dom/src/terminal.css` adds default `padding: 12px` (unoverridden due to CSS bundle import order in spike). |
| **Dark / light theme switch (+ mode 2031)** | **Pass** — visually switches `#0d0f14 ↔ #fafbfc` on WebGL canvas (DOM `.xterm-viewport` still reads `rgb(0,0,0)`); mode 2031 reply: none | **Pass** — `#0d0f14 ↔ #fafbfc`, fg `#e6e8ec ↔ #1d2129`, emits mode 2031 `\x1b[?997;2n` on dark→light | **Pass** — identical | Verified visually via PNG screenshots. `wterm` supports DEC private mode `2031` color-scheme reporting natively. |
| **Wide CJK + emoji + ZWJ + combining** | **Partial (visual defect)** — text fidelity exact, **but `👨‍👩‍👧‍👦` splits into 4 overlapping faces** and `😀🎉🚀` slightly overlap in WebGL | **Pass** — text fidelity exact; `libghostty` stores CJK, emoji, **and ZWJ `👨‍👩‍👧‍👦` as single width-2 grapheme clusters** (`col 36, width 2`) + `é` combined | **Pass** — identical cluster widths and crisp spacing | Visual inspection confirmed `wterm` handles ZWJ emoji structurally better than `xterm-webgl`. On this Linux host font stack, `👨‍👩‍👧‍👦` rendered as a crisp monochrome glyph box in `wterm` (no overlap). |
| **Alt-screen TUI ANSI (cursor save/restore, 256/24-bit color, SGR mouse)** | **Pass** — `alternate` buffer, header, italic/curly underline/strike/inverse, SGR mouse `\x1b[<0;12;2M`/`m`, primary screen & `AFTER-RESTORE` intact | **Pass** — `altScreen=true`, crisp **curly underline**, italic/strike/inverse, 256c+24-bit colors, SGR mouse `\x1b[<0;9;2M`/`m`, primary & `AFTER-RESTORE` intact | **Pass (minor caveat)** — same, except **curly underline (`\x1b[4:3m`) rendered as a straight underline** in WebGL mode | `wterm` DOM mode rendered `\x1b[4:3m` curly underline faithfully; `wterm` WebGL simplified it to straight. *(Box-drawing right `│` offset of 1 column on header row in all 3 screenshots was caused by 1 extra space in our test fixture string, not an engine bug.)* |

---

## 4. `100k`-Line Write Throughput Benchmark

**Workload:** `100,000` ANSI-colored lines (`9,947,690` bytes, `152` streaming chunks of ~64 KiB each, `100×30` viewport, `scrollback: 5000`, `1` warmup run + **`5` measured runs** per configuration with a fresh terminal instance each run).

- **`parseDoneMs`**: time from first chunk until VT parsing/buffer update completes (`write(last, cb)` for xterm; synchronous `write()` loop return for wterm-ghostty).
- **`paintedMs`**: time until two consecutive `requestAnimationFrame` callbacks finish after `parseDoneMs`.

| Engine & Renderer | CSP Profile | `parseDoneMs` runs (ms) | `parseDoneMs` median (min–max) | `paintedMs` runs (ms) | `paintedMs` median (min–max) | Parse lines/s | Paint lines/s | Paint MB/s | DOM nodes after |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| `xterm 6.0.0` (DOM) | `strict` | `268.4, 246.5, 234.1, 233.6, 234.1` | **`234.1 ms`** (`233.6–268.4`) | `288.7, 265.1, 262.6, 258.9, 256.9` | **`262.6 ms`** (`256.9–288.7`) | `427,168` | **`380,807`** | **`36.13`** | `167` |
| `wterm-ghostty 0.6.1` (DOM) | `wasmAndStyleAttr` | `286.5, 259.1, 269.9, 258.6, 250.3` | **`259.1 ms`** (`250.3–286.5`) | `293.9, 269.3, 279.6, 266.7, 258.0` | **`269.3 ms`** (`258.0–293.9`) | `385,951` | **`371,333`** | **`35.23`** | `214` |
| `wterm-ghostty 0.6.1` (WebGL) | `wasmAndStyleAttr` | `276.4, 264.0, 264.1, 253.7, 300.1` | **`264.1 ms`** (`253.7–300.1`) | `458.8, 437.7, 435.1, 456.7, 483.9` | **`456.7 ms`** (`435.1–483.9`) | `378,644` | **`218,962`** | **`20.77`** | `215` |
| `xterm 6.0.0` (WebGL) | `strict` | `833.7, 596.9, 609.0, 676.8, 711.7` | **`676.8 ms`** (`596.9–833.7`) | `855.4, 633.2, 649.6, 703.5, 738.6` | **`703.5 ms`** (`633.2–855.4`) | `147,754` | **`142,146`** | **`13.49`** | `16` |

### Interpretation & caveat

- In **DOM mode**, `xterm 6.0.0` and `wterm-ghostty 0.6.1` are **effectively tied** (`262.6 ms` vs `269.3 ms` median painted; xterm is ~10.7% faster on pure parse, ~2.5% faster end-to-end).
- In **WebGL mode**, `wterm-ghostty` is **2.56× faster to parse** and **1.54× faster to paint** than `xterm 6.0.0` (`456.7 ms` vs `703.5 ms`), because `wterm` decouples synchronous WASM parsing from deferred idle DOM sync. **Caveat:** headless Chromium used software **SwiftShader WebGL2** (`--use-angle=swiftshader-webgl`); hardware GPU WebGL numbers will be lower for both engines, so WebGL rankings specifically reflect software-rasterized CI/fallback environments rather than native GPU laptops.
- Note that switching `xterm` **from WebGL to DOM** alone would NOT beat `wterm` on `strict` CSP (and introduces 2 `style-src-attr` errors), but this benchmark proves `wterm` does **not** deliver a transformative raw throughput jump over `xterm` DOM for streaming 100k lines.

---

## 5. Migration Effort Behind `TerminalSurface`

Inspecting `web/src/runtime/terminalSurface.ts`, `web/src/components/PtyDrawer.tsx`, `web/src/styles/app.css`, `web/tests/pty.test.tsx`, and `crates/oap-server/src/http_routes.rs`:

| Touchpoint | Exact gap / required change | Estimate |
| --- | --- | --- |
| `crates/oap-server/src/security.rs:16` | Widen `STRICT_CSP_HEADER` to add `'wasm-unsafe-eval'` AND `style-src-attr 'unsafe-inline'` (weakens `style-src 'self'` across the entire cockpit!) **OR** patch/fork `@wterm/dom`. Update `server_tests.rs:162`. | Decision / security review |
| `crates/oap-server/src/http_routes.rs:253` | Add `Some("wasm") => "application/wasm"` to `mime_for_path` so `WebAssembly.compileStreaming` works under `nosniff`. | ~0.1 d |
| `web/src/runtime/terminalSurface.ts` | `TerminalSurfaceFactory` is **synchronous** (`=> TerminalSurface`), while `GhosttyCore.load()` + `term.init()` is **async**. Requires either a command-queueing wrapper or refactoring `PtyDrawer.tsx` mount lifecycle + error/loading/unmount-race handling. | ~0.5 d |
| Missing `TerminalSurface` APIs | `WTerm` has **no** `clear()`, `reset()`, `isAtBottom()`, `scrollToBottom()`, `attachCustomKeyEventHandler()`, `minimumContrastRatio: 4.5`, or `documentOverride`. Must emulate `clear`/`reset` via `\x1b[2J\x1b[3J\x1b[H` / `\x1bc`, inspect container `scrollTop`/`scrollHeight`/`clientHeight` directly, and install capture-phase `keydown` listeners for `Shift+Escape`, `Ctrl+Shift+]`, and `Ctrl+Shift+C`. | ~0.5 d |
| `web/vite.config.ts` & packaging | Suppress dead `wasm-inline-*.js` (`73.5 kB` raw) from `@wterm/core` (alias or manual chunk check); verify Tauri 2 / embedded static asset serving handles `.wasm`. | ~0.25 d |
| `web/src/styles/app.css` & `web/tests/pty.test.tsx` | Replace `.xterm` selectors with `.wterm`, align `--term-*` tokens and `padding`/`border-radius`/`box-shadow` overrides (after CSS import order), rewrite `createCspSafeDocument` / `createXtermTerminalSurface` tests. | ~0.5 d |
| **Total (excluding upstream `@wterm/dom` CSP patch)** | | **~1.75–2.0 eng days** |

---

## 6. Risks & Decision

### Recommendation: **NO-GO (Defer)**

Do **not** replace `@xterm/xterm 6.0.0` with `@wterm/ghostty 0.6.1 + @wterm/dom 0.6.1` today:
1. **Unacceptable CSP regression without a fork:** `@wterm/dom 0.6.1` requires `style-src-attr 'unsafe-inline'` (bypassing `createCspSafeDocument` via `innerHTML` / `createContextualFragment`) and `@wterm/ghostty 0.6.1` requires `'wasm-unsafe-eval'`.
2. **Net wire size regression:** `+334.0 kB` raw / `+136.9 kB` gzip6 when opening a terminal (plus a dead `73.5 kB` raw `@wterm/core` chunk unless pruned).
3. **No throughput leap over `xterm` DOM** (`269.3 ms` vs `262.6 ms` median for 100k lines).
4. **Surface mismatch** requires ~1.75–2 days of adapter/keybinding/lifecycle plumbing while losing `minimumContrastRatio: 4.5` and native `Ctrl+Shift+C` (without custom handler).

### High-value follow-up actions (do now, without migrating)

1. **Sanitize embedded `\x1b` on bracketed paste in OAP's xterm wrapper** (mitigates the `\x1b[201~` breakout behavior observed on `@xterm/xterm 6.0.0`).
2. **Fix/track the 2 existing `style-src-elem | inline` CSP violations in `@xterm/xterm 6.0.0`** caused by `n.mainDocument.createElement("style")` bypassing `documentOverride` in `createCspSafeDocument`.
3. **Revisit `@wterm/ghostty` + `@wterm/dom` only when:**
   - `@wterm/dom` ships a CSP-strict renderer using CSSOM (`el.style.setProperty`) or stylesheet classes with zero `style="..."` HTML attributes (so `style-src 'self'` stays intact), **and**
   - `@wterm/ghostty` cleanly avoids pulling `@wterm/core/dist/wasm-inline.js` into bundler output, **and**
   - OAP makes an explicit security-boundary decision to allow `'wasm-unsafe-eval'` in `STRICT_CSP_HEADER` (with `application/wasm` MIME in `oap-server/src/http_routes.rs`).

---

## Reproducibility

Raw artifacts and screenshots generated during this spike live outside the repo in `/var/tmp/oap-wterm-spike/`:
- `results.json` — full CSP matrix, daily-driver checks, and 5-run 100k throughput timings
- `shots/{xterm-webgl,wterm-dom,wterm-webgl}-{dark,light,cjk-emoji,alt-tui}.png` — visual captures
- `build-bundles.mjs`, `run-benchmarks.mjs` — exact Vite `8.4.5` build and Playwright harness
