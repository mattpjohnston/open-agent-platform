# Design principles

OAP exposes the same run state, worker status, event positions, evidence, and permitted actions across `oap` CLI (`--json` and human output), the embedded Solid 2.0 cockpit/PWA (`web/`), and the optional Tauri 2 shell (`apps/desktop`).

## Visual bar and typography

- Use bundled `Geist` (`Geist Sans`) proportional text for explanations, controls, and status prose, and `Paper Mono` as the reference face for timestamps, identifiers, commands, logs, and diffs.
- Preserve literal spacing, punctuation, and exact copyability in commands, logs, diffs, and receipts. Test optional duospacing on short activity summaries only.
- Keep routine streaming activity neutral and quiet. Reserve exception colours strictly for failures, blocked gates, stale connections, or canary/redaction aborts, always paired with explicit text labels.

## Layout and navigation rules

- Keep the active run, worker identity, event position, and selection visible while output streams in.
- Follow the tail only when the reader is already at the tail. Never yank scroll position away from someone reading earlier output.
- Show pending human decisions (`gate`, diff review, publish approval) with concrete diff/evidence context and explicit authorized actions.
- Keep `web/` embedded cleanly into `internal/ui/dist` (`./scripts/build-web` verified by `./scripts/check-web-dist`).

## Unacceptable friction

- Pull-to-tail scroll hijacking during live log inspection.
- Showing a different run state, event offset, or allowed action between CLI and cockpit.
- Indicating a write, cancel, or publish as complete before the host confirms it with a receipt.
- Requiring local tool installation or external CDNs to load cockpit fonts or assets.
