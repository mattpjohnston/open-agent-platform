# OAP Desktop & Mobile Shell (Tauri 2)

Thin native wrapper around the embedded Solid 2.0 cockpit (`../../../web/dist`). Zero bundled Chromium, zero Electron, zero secrets written to disk or logs.

## Architecture & Security Invariants

- **Strict CSP:** Matches `STRICT_CSP_HEADER` in `crates/oap-server/src/security.rs` verbatim.
- **Least-privilege ACL:** `src-tauri/capabilities/default.json` grants only window/event primitives plus the 7 typed `oap_*` IPC commands. `app.withGlobalTauri` is enabled (`window.__TAURI__`) and `remote.urls` (`http://127.0.0.1:*/*`, `http://localhost:*/*`, `https://*/*`) keeps those IPC commands available after navigating to the live cockpit origin.
- **Desktop (`#[cfg(desktop)]`):** Probes `127.0.0.1:47319` (`GET /api/v1/health`, stdlib `TcpStream`, bounded 16 KiB response) or spawns `oap server --listen 127.0.0.1:<free_port>` with the 64-hex CSPRNG token passed solely via the `OAP_AUTH_TOKEN` environment variable (never `--token` on argv). On boot, navigates the `main` WebView to `http://127.0.0.1:<port>/#token=<token>` (for owned child servers, where `auth.ts` exchanges `#token=` for an `HttpOnly; SameSite=Strict` cookie and strips it via `replaceState`) or directly to `http://127.0.0.1:47319` when reusing an existing server. Reaps owned child processes cleanly on exit and drop. Enforces the **Active-Run Quit Guard** on both `WindowEvent::CloseRequested` and `RunEvent::ExitRequested` (`Cmd+Q` / app quit) when `active_runs > 0`.
- **Mobile (`#[cfg(mobile)]`):** Strictly thin-client mode (never spawns a local `oap server`). Validates remote hosts (`https://`, or `http://` restricted to loopback / RFC1918 / Tailscale `100.64.0.0/10` / `.ts.net` / IPv6 ULA & link-local with an explicit non-zero port; rejects `javascript:`, `file:`, `data:`, embedded credentials, paths, queries, and fragments).
- **Read-only `oap://` deep links:** Accepts only `oap://thread/<id>` and `oap://compose?text=...`. Never executes mutations, tool calls, or approvals.
- **Background resume:** Emits `oap://lifecycle` (`foreground` / `background`) on `RunEvent::Resumed` and focus transitions so Solid 2.0 pairs native events with `visibilitychange` / `pagehide` to flush drafts and resync immediately (Android freezes JS timers in the background).

## IPC Commands & Events

| Command | Arguments | Behavior |
| --- | --- | --- |
| `oap_runtime_info` | — | Returns secret-free `RuntimeInfo` (`mode`, `platform`, `server_url`, `server_owned`, `has_auth_token`, `remote_host`, `attention_count`, `active_runs`, `quit_guard_pending`, `connectivity_stage`, `startup_note`, `app_version`). |
| `oap_set_attention_count` | `count: u32` | Updates badge count state (and desktop window badge when supported). |
| `oap_set_active_runs` | `count: u32` | Updates Active-Run Quit Guard counter; clears pending confirmation at `0`. |
| `oap_notify` | `title: String, body: String` | Validates bounded text (no control chars, no shell execution) and emits `oap://notification`. |
| `oap_set_remote_host` | `url: String, navigate?: bool` | Validates and stores a remote origin (empty clears back to local mode on desktop), and navigates `main` when `navigate ?? true` is `true`. |
| `oap_get_remote_host` | — | Returns the stored remote origin, if any. |
| `oap_confirm_quit` | `allow: bool` | Resolves an intercepted Active-Run Quit Guard close request (`true` shuts down owned child server and exits). |

Events emitted to the WebView: `oap://notification`, `oap://quit-guard-requested`, `oap://lifecycle`, `oap://deep-link`.

## Prerequisites

- Rust stable (`1.91+`; Cargo locks `tauri 2.12.7` under MSRV `1.91`, or `tauri 2.13+` with Rust `1.92+`), Node/pnpm build of `web/dist`.
- **Linux:** `webkit2gtk-4.1`, `gtk+-3.0`, `libsoup-3.0`, `javascriptcoregtk-4.1` (optional `ayatana-appindicator3-0.1` for trays).
- **macOS:** Xcode Command Line Tools (macOS 12+ deployment target).
- **Windows:** MSVC Build Tools + WebView2 Runtime.
- **iOS:** macOS + Xcode 16+ + `cargo install tauri-cli --version "^2"`.
- **Android:** Android SDK (API 26+), NDK, JDK 17+, `cargo install tauri-cli --version "^2"`.

## Build Commands

Build `web/dist` first from the repo root so Tauri can embed the frontend assets.

```bash
# Direct Cargo checks (no cargo-tauri required)
cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml --check
cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# Desktop bundles (requires cargo-tauri)
cd apps/desktop
cargo tauri build

# iOS (iPhone, iPad, iPhone Duo) — requires macOS + Xcode
cargo tauri ios init
cargo tauri ios build

# Android (phones, tablets, foldables) — requires Android SDK/NDK
cargo tauri android init
cargo tauri android build
```

## Foldables, Tablets & iPhone Duo Testing

- **iOS (`tauri.ios.conf.json` + `Info.ios.plist`):** Targets iOS `16.0+` with `UIRequiresFullScreen = false` and full portrait/landscape orientations so iPad Split View, Stage Manager, and **iPhone Duo** dual-pane/resizable postures work without letterboxing. `CFBundleURLTypes` registers the `oap://` scheme.
- **Android (`tauri.android.conf.json`):** Targets API `26+` with `debugApplicationIdSuffix: ".debug"` for side-by-side test installs. After `cargo tauri android init`, ensure `gen/android/app/src/main/AndroidManifest.xml` declares:
  - `android:resizeableActivity="true"` and `android:configChanges="orientation|screenSize|screenLayout|smallestScreenSize|keyboardHidden"` on `MainActivity` so folding/unfolding preserves the live WebView.
  - A `<intent-filter>` with `VIEW` / `DEFAULT` / `BROWSABLE` and `<data android:scheme="oap" />` for read-only deep links.
- Verify zero interactive controls cross the hinge (`env(viewport-segment-*)` / `@media (horizontal-viewport-segments: 2)`) and that `oap://lifecycle` flushes drafts on fold/background transitions.

## Remote Connectivity Roadmap

- **Stage 1 (current):** Desktop defaults to local loopback `127.0.0.1:47319` (or spawns a managed child `oap server` with `OAP_AUTH_TOKEN` env injection and in-memory `#token=` cookie bootstrap). Mobile (and remote desktop) connect over Tailscale / LAN or HTTPS with cookie auth (`HttpOnly; SameSite=Strict`). Note: `capabilities/default.json` grants `remote.urls` for `http://127.0.0.1:*/*`, `http://localhost:*/*`, and `https://*/*`; plaintext LAN/Tailscale HTTP origins outside loopback should front with Tailscale HTTPS (`*.ts.net`) when native IPC is required on the navigated page.
- **Stage 3 (planned):** Post-quantum `oap-pair` E2EE relay (`X25519MLKEM768`) plus native APNs/FCM push notifications.
