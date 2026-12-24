# Optional Thin Tauri 2 Desktop Shell

This directory contains an optional thin Tauri 2 desktop wrapper around the embedded Open Agent Platform (`oap`) Solid 2.0 coding cockpit.

## Architecture

- Launches the static `oap` binary as a local loopback sidecar (`127.0.0.1:<ephemeral-port>`) authenticated with an ephemeral in-memory bearer token generated via `getrandom`.
- Opens the embedded Solid 2.0 cockpit webview directly against the local control plane with strict CSP.
- Provides a native system tray menu (`Open Cockpit`, live `Needs Approval` count, `Quit OAP`) and updates window/tray indicators when sessions need approval.
- Keeping this shell completely isolated under `apps/desktop/` preserves zero CGO and zero extra Go module dependencies in the core `oap` binary.

## Prerequisites

- Rust stable toolchain (`rustc` / `cargo`)
- Built `oap` binary in `PATH`, `OAP_BIN=/path/to/oap`, or `apps/desktop/src-tauri/binaries/oap`
- Platform WebView libraries (on Linux: `webkit2gtk-4.1`, `gtk3`, `libayatana-appindicator3` or `libappindicator-gtk3`)

## Local Development

```bash
# 1. Build the embedded web cockpit and static oap binary
./scripts/build-web
CGO_ENABLED=0 go build -o ./oap ./cmd/oap

# 2. Launch the desktop shell pointing at the local binary
OAP_BIN="$(pwd)/oap" cargo run --manifest-path apps/desktop/src-tauri/Cargo.toml
```
