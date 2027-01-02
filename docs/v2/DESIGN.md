# OAP v2 design system ("The Quiet Workbench")

- **Status:** Target visual and interaction specification for OAP v2 (adopted in `web/` in Stage 1b `#156` and aligned to `oap-tui` in Stage 2; Stage 1 currently ships static tokens in `web/src/styles/app.css`).

OAP's target cross-surface contract exposes the same project state, thread status, event positions, evidence, and permitted actions across `oap` CLI (`--json` and human output), the embedded Solid 2.0 cockpit/PWA (`web/`), the optional Tauri 2 desktop/mobile shell (`apps/desktop`), and `oap-tui`.

**Defining principle:** editorial hierarchy over chrome decoration. A thread reads like a calm, typeset working document; the rail tells you where attention belongs; the deck tells you what you can do next.

**Defining craft test:** remove every color, stop every animation, and hide every optional panel. You should still know what happened, what needs you, and where to continue.

---

## 1. Theme-native OKLab palette (dark and light)

Every surface, border, diff tint, and ink step derives mathematically in OKLab from the active canvas background `B = (L, a, b)` and primary foreground, adapting cleanly across dark, light, tinted, and mid-gray themes (zero hardcoded clashing colors, zero external CDNs).

- Polarity: `d = +1` on dark surfaces, `d = -1` on light surfaces (chosen by higher relative-luminance contrast against `B`).
- Supported canvas lightness domain: dark canvases with `L <= 0.34` and light canvases with `L >= 0.84` in OKLab, where pure white/black ink mathematically satisfies all three contrast floors (`7.0:1`, `5.5:1`, `4.5:1`) across `surface.canvas` and every elevated/tinted surface including `diff.addWord` and `diff.delWord`.
- **Canvas preservation vs derived surface formula** (hue `h` in degrees): `surface.canvas` preserves the validated canvas `B` directly (`Δ = 0`, no chroma cap). Every elevated or tinted surface (`Δ != 0`) caps retained background chroma at `0.012` before adding tint:

```ts
// surface.canvas = B_eff = [L_eff, a, b] (unchanged within supported domain)
const cBg = Math.hypot(a, b);
const bgScale = cBg > 0.012 ? 0.012 / cBg : 1;
const [aCap, bCap] = [a * bgScale, b * bgScale];

// Elevated / tinted surfaces (Δ != 0):
S(Δ, k, C = 0, h = 0) = [
  L_eff + d * Δ,
  k * aCap + C * Math.cos((h * Math.PI) / 180),
  k * bCap + C * Math.sin((h * Math.PI) / 180),
]
```

### Surface tokens

| Token | ΔL (Dark / Light) | `k` (BG chroma keep) | Added chroma / hue | Role |
| --- | ---: | ---: | --- | --- |
| `surface.canvas` | `0.000 / 0.000` | direct `B_eff` | — | Assistant prose, main paper |
| `surface.subtle` | `0.026 / 0.018` | `0.94` | — | User prompt turns, quiet controls |
| `surface.card` | `0.050 / 0.036` | `0.88` | — | Active blocking approval or expanded decision card |
| `surface.selected` | `0.077 / 0.060` | `0.72` | `0.035 / 252°` | Focused list or rail row |
| `border.hairline` | `0.143 / 0.119` | `0.76` | — | Single composer rule (`─`), section separator |
| `diff.addBg` | `0.043 / 0.033` | `0.72` | `0.030 / 150°` | Added diff line background |
| `diff.addWord` | `0.112 / 0.089` | `0.48` | `0.073 / 150°` | Added inline word highlight |
| `diff.delBg` | `0.043 / 0.033` | `0.72` | `0.030 / 25°` | Deleted diff line background |
| `diff.delWord` | `0.112 / 0.089` | `0.48` | `0.073 / 25°` | Deleted inline word highlight |

### Ink and semantic accents

Mix ink in OKLab against the **actual underlying surface** (never use terminal ANSI dim or arbitrary low-opacity gray):

| Token | Derivation / OKLCH (Dark `L=0.745` · Light `L=0.485`) | Contrast floor | Role |
| --- | --- | ---: | --- |
| `text.primary` | Active foreground | `7.0:1` | Headings, prose, primary actions |
| `text.secondary` | `78%` primary toward surface | `5.5:1` | Subtitles, paths, secondary copy |
| `text.muted` | `60%` primary toward surface | `4.5:1` | Timestamps, diffstats, quiet shortcuts |
| `accent.focus` | `C=0.125, h=252°` | `4.5:1` | Focus, unread marker, recommended option |
| `state.working` | `C=0.090, h=200°` | `4.5:1` | Active spinner, running state |
| `state.blocked` | `C=0.130, h=77°` | `4.5:1` | Needs input, amber context-fill warning |
| `state.error` | `C=0.150, h=25°` | `4.5:1` | Failed checks, errors, redaction aborts |
| `state.ok` | `C=0.105, h=150°` | `4.5:1` | Passed checks, clean diffs |

**Contrast and gamut guards:**
1. Gamut-map sRGB out-of-range colors by reducing chroma at constant lightness and hue.
2. Push ink toward the higher-contrast black/white endpoint until its contrast floor is met against the actual underlying surface (`7.0:1` primary, `5.5:1` secondary, `4.5:1` muted and semantic ink).
3. **Unreachable / mid-gray canvas fallback:** `L <= 0.34` (dark) and `L >= 0.84` (light) form a conservative supported lightness domain that keeps every tinted and elevated surface above `7.0:1` against its contrast endpoint (avoiding unreachable mid-grays such as `#777777`, which peaks at `4.69:1` against black). On arbitrary custom or terminal canvases inside `0.34 < L < 0.84`, clamp `L_eff` to the nearest supported boundary (`0.34` dark or `0.84` light) — or switch to the built-in quiet dark/light canvas — recompute polarity `d` for `L_eff`, and then derive elevated surfaces and ink contrast.

---

## 2. Typography, spatial rhythm, and glyphs

- **Typefaces:** Self-hosted `Instrument Sans` (`/fonts/sans.woff2`) for explanations, controls, and status prose; self-hosted `Paper Mono` (`/fonts/paper.woff2`) for timestamps, IDs, commands, logs, and diffs (zero external CDNs, zero required local installs). Preserve literal spacing, punctuation, and copyability in commands, logs, and diffs.
- **Measure and padding:** Keep thread prose within an `86ch` (`86c` in TUI) reading measure even on wide displays. Use sentence case everywhere, bold primary for one heading per group, and right-aligned tabular metadata (`2m`, `4d`, `‹ 2/5 ›`, `+42 -11`).
- **Surface hierarchy:** User prompts sit on `surface.subtle`; assistant prose sits directly on `surface.canvas`; only the active approval or expanded decision card uses `surface.card` with a single leading `▎` accent bar. Never nest boxes inside boxes.
- **Ten-glyph TUI/instrument vocabulary:** `▎ ─ ◆ › ‹ · ⋅ : ⸬ ⁙`. Blue `◆` marks unread; ochre `◆` marks needs input. Every exception pairs its glyph with explicit text (`Needs input`, `Failed`, `Passed`, `Done`, `Idle`, `Live`).
- **Motion discipline:** 4-stage `160 ms` spinner (`⋅ : ⸬ ⁙`) occupies one reserved cell on actively working rows only and freezes under reduced motion. Never blink approvals, hijack scroll position while reading history, or reorder the focused row during live updates.
- **Five-tier `/density`:** Adjusts vertical breathing room and default tool-call disclosure depth while preserving alignment, type hierarchy, and action visibility.

---

## 3. Core interaction contracts

- **Blocking-card safety contract (approvals & questions):**
  - Enforce a **1-second anti-accidental-typing guard** on `1`–`9` approval shortcuts while keeping composer focus safe.
  - Pressing `Esc` on a blocking card **parks focus in scrollback** so the operator can inspect prior context while pinning `Tab: permission` in the footer without losing their draft.
  - Expose only the approval scopes backed by the active wire protocol and harness capabilities (Stage 1/1b: `AllowOnce` / `AllowAlways` / `Reject`, serialized as `allow_once | allow_always | reject`; any finer-grained `←`/`→` `Once` / `Session` / `Project` scope widening is gated on explicit `PROTOCOL.md` + `HarnessCapabilities` support). Support `Ctrl+E` to toggle reasoning behind the card.
  - Put `Not now` / non-destructive default first on destructive actions, bind shortcuts strictly to frozen request IDs, and enforce explicit destructive-action confirmation independently of the 1-second anti-accidental-typing guard.
- **Needs Attention Peek:** Expand only the selected decision; reserve **3 fixed content rows** for the live Peek preview (`‹ 2/5 ›`) so browsing never jitters layout; mute routine watchers until changed.
- **Importance-ordered diff review:** Sort behavioral source files first, tests second, and fold generated files/lockfiles last (muted, never hidden). Preserve syntax highlighting over soft OKLab line fills with stronger word-level fills for exact token edits; anchor draft comments inline with code gutters and submit as one batched turn.
- **Subagent Pager & Floating Side Questions:** Render parallel child subagents via a compact `[Main] [Sub 1] [Sub 2]` pager strip rather than interleaved scrollback; render `/side` questions in a dismissible floating layer (`Esc` closes, `Ctrl+O` promotes to a full thread).
- **Zero-config Live Port Bar:** Surface detected listening localhost ports as quiet contextual pills in the thread footer with 1-click preview/forwarding (integrating with Stage 3 Local Portals).
- **Responsive desktop, mobile, and foldable layouts:** Desktop keeps rail + flexible main thread + right deck; narrow screens promote rail/deck to drawers; mobile uses clean flat tabs (`Queue | Thread | Workers`) with `≥ 44×44 px` touch targets and zero controls crossing foldable viewport segments.

---

## 4. Unacceptable friction

- Pull-to-tail scroll hijacking while the reader is inspecting earlier output.
- Boxes inside boxes, rainbow telemetry on routine output, or layout jitter when counters/ages change.
- Showing a different state, event offset, or allowed action between CLI and cockpit.
- Reporting a write, cancel, approval, or publish complete before the host confirms it with a receipt.
- Requiring local font installs or external CDNs to render cockpit assets.
