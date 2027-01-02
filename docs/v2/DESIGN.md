# OAP v2 design system ("The Quiet Workbench")

- **Status:** Target visual and interaction specification for OAP v2 (`web/` and optional `apps/desktop` adopt incrementally across Stage 1b `#156` and Stage 2 `#152`; Stage 1 currently ships static tokens in `web/src/styles/app.css`; `oap-tui` remains frozen).

OAP exposes consistent project state, thread status, verification evidence, and permitted actions across `oap` CLI (`--json` and human output) and the Solid 2.0 cockpit/PWA (`web/`), allowing terminal and web clients to use platform-native controls rather than forcing identical widgets.

**Defining principle:** editorial hierarchy over chrome decoration. Center the interface on **what changed since you last looked, what was verified, what remains uncertain, and what needs your authority**.

**Defining craft test:** remove every color, stop every animation, and hide every optional panel. You should still know immediately what changed, what failed or remains uncertain, and what action is safe next.

---

## 1. Palette and contrast floors (dark and light)

Surface, border, diff-tint, and ink tokens in `web/` use native CSS `light-dark()` and `oklch()` / OKLab values derived against the active canvas `B = (L, a, b)` (zero external CDNs, zero required bespoke runtime derivation in Stage 1).

- Polarity: `d = +1` on dark surfaces, `d = -1` on light surfaces (chosen by higher relative-luminance contrast against `B`).
- Supported canvas lightness domain: dark canvases with `L <= 0.34` and light canvases with `L >= 0.84` in OKLab, keeping every elevated and tinted surface (including `diff.addWord` and `diff.delWord`) above `7.0:1` against its contrast endpoint.
- `surface.canvas` preserves the validated canvas `B` directly (`Δ = 0`, no chroma cap). Elevated or tinted surfaces (`Δ != 0`) cap retained background chroma at `0.012` before adding tint:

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

| Token | Contrast floor (against actual underlying surface) | Role |
| --- | ---: | --- |
| `text.primary` | `7.0:1` | Headings, prose, primary actions |
| `text.secondary` | `5.5:1` | Subtitles, paths, secondary copy |
| `text.muted` | `4.5:1` | Timestamps, diffstats, quiet metadata |
| `accent.focus` / `state.*` | `4.5:1` | Focus, active working, blocked, error, verified |

**Contrast and gamut guards:**
1. Gamut-map sRGB out-of-range colors by reducing chroma at constant lightness and hue.
2. Push ink toward the higher-contrast black/white endpoint until its contrast floor is met against the actual underlying surface.
3. **Mid-gray canvas fallback:** `L <= 0.34` (dark) and `L >= 0.84` (light) form a conservative supported lightness domain (avoiding unreachable mid-grays such as `#777777`, which peaks at `4.69:1` against black). On arbitrary custom canvases inside `0.34 < L < 0.84`, clamp `L_eff` to the nearest supported boundary (`0.34` dark or `0.84` light) — or switch to the built-in quiet dark/light canvas — recompute polarity `d` for `L_eff`, and then derive elevated surfaces and ink contrast.

---

## 2. Typography, spatial rhythm, and state clarity

- **Typefaces:** Self-hosted `Instrument Sans` (`/fonts/sans.woff2`) for explanations, controls, and status prose; self-hosted `Paper Mono` (`/fonts/paper.woff2`) for timestamps, IDs, commands, logs, and diffs (zero external CDNs, zero required local installs). Preserve literal spacing, punctuation, and copyability in commands, logs, and diffs.
- **Measure and density:** Keep thread prose within an `86ch` reading measure even on wide displays, use sentence case and right-aligned tabular metadata (`2m`, `+42 -11`), and provide **at most 2 density tiers (`Compact` | `Standard`)**.
- **Surface hierarchy:** User prompts sit on `surface.subtle`; assistant prose sits on `surface.canvas`; only active authority decisions use `surface.card`. Never nest boxes inside boxes.
- **Seen vs. outcome separation:** *Seen* is an attention property; *Failed* and *Uncertain* are execution outcomes. Viewing a failure quiets its attention badge without changing `Failed` into `Ready`. Every exception pairs color/icons with explicit text (`Needs authority`, `Failed`, `Uncertain`, `Verified`, `Working`, `Stale`).
- **Motion discipline:** Honor `prefers-reduced-motion`; never blink approvals, hijack scroll position while reading history, or reorder the focused row during live updates.

---

## 3. Core interaction contracts

- **Verification-first diff review ("What changed since I last looked?", `#152`):**
  - Pin every review surface to `(base_sha, last_reviewed_sha, candidate_sha)` and lead with a deterministic, zero-LLM **Verification & Risk Brief**: files changed since last review, previously reviewed files modified again, test-integrity delta (deleted/weakened assertions, skipped tests), clean-worktree vs in-loop check provenance, missing/unrun checks, last-green hidden-ref rollback, and behavioural before-vs-after reproduce/verify where meaningful.
  - Support deterministic path navigation (`Cmd+O`/`Ctrl+O`), optional call-graph/concern grouping (with a companion flat section for non-function edits), and SQLite-anchored draft comments submitted as one batched turn.
- **Capabilities up front & rare, story-stripped authority cards (`#156`, `#157`):**
  - Disclose the active enforced confinement boundary before work runs; never advertise boundaries the runtime does not enforce.
  - Reserve interruptions for authority escalation, irreversible/external actions, opt-in Pre-First-Edit steering, or stuck-agent Spec Clarification (targeting `<4%` interruption rate rather than optimizing rapid approval-modal throughput).
  - **Ban free-form agent narrative from decision headers** (hide rationale behind `Ctrl+E`); display only host-verified action, affected resource, exact runtime-offered scope (`AllowOnce` / `AllowAlways` / `Reject`, serialized as `allow_once | allow_always | reject`, mapped faithfully to backend option IDs), and bound digests (`{ candidateOid, baseOid, policyDigest, evidenceDigest, envDigest }`).
  - **No 1-key persistent grants (`AllowAlways`) and no `←`/`→` scope-widening shortcuts.** Default to non-destructive (`Not now`), allow written redirection, bind actions strictly to frozen request IDs, enforce explicit destructive-action confirmation independently of key-repeat/focus guards, and let `Esc` park focus in scrollback/diff with a quiet footer reminder.
- **One derived Needs Attention view:** Aggregate pending authority decisions, failed verifications, uncertain outcomes, spec clarifications, and lost host contact in one list derived from authoritative host records, while keeping underlying semantics strictly distinct (answering a question never grants an execution permission).
- **Responsive desktop, mobile, and foldable layouts:** Desktop keeps rail + flexible main view + contextual inspector; narrow viewports promote side panes to drawers; mobile PWA prioritizes **Decisions, Changed Behaviour, Missing Evidence, and Recovery** (with full diff and terminal one tap away), `≥ 44×44 px` touch targets, and hinge-safe CSS Viewport Segments with zero controls crossing the fold.

---

## 4. Unacceptable friction

- Pull-to-tail scroll hijacking while the reader is inspecting earlier output.
- Reordering the selected row while someone is acting on it, losing drafts, or silently disappearing failures.
- Boxes inside boxes, rainbow telemetry on routine output, or layout jitter when counters/ages change.
- Showing a different state, event offset, or allowed action between CLI and cockpit.
- Reporting a write, cancel, approval, or publish complete before the host confirms it with a receipt.
- Requiring local font installs or external CDNs to render cockpit assets.
