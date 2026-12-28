//! Unified thin Tauri 2 desktop and mobile shell for Open Agent Platform (`oap`).
//!
//! - Desktop (`#[cfg(desktop)]`): probes `127.0.0.1:47319` or spawns a managed local
//!   `oap server` child with an ephemeral CSPRNG bearer token, enforces the Active-Run
//!   Quit Guard, tracks validated window bounds, and exposes typed IPC commands.
//! - Mobile (`#[cfg(mobile)]`): runs strictly as a thin client (never spawns a local server),
//!   validates Stage 1 Tailscale/LAN or HTTPS remote origins, parses read-only `oap://` deep
//!   links, and emits foreground/background lifecycle events so Solid 2.0 flushes state cleanly.

#![forbid(unsafe_code)]

pub mod deeplink;
pub mod runtime;
pub mod state;

use std::sync::Mutex;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, Url, WindowEvent};

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "android"))]
use crate::deeplink::parse_deep_link;
use crate::runtime::{resolve_runtime_mode, validate_notification, validate_remote_host_url};
use crate::state::{AppShellState, LifecycleState, QuitGuardDecision, RuntimeInfo, WindowGeometry};

const EVENT_NOTIFICATION: &str = "oap://notification";
const EVENT_QUIT_GUARD: &str = "oap://quit-guard-requested";
const EVENT_LIFECYCLE: &str = "oap://lifecycle";
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "android"))]
const EVENT_DEEP_LINK: &str = "oap://deep-link";

type SharedState = Mutex<AppShellState>;

#[derive(Debug, Clone, Serialize)]
struct QuitGuardEventPayload {
    active_runs: u32,
}

#[derive(Debug, Clone, Serialize)]
struct LifecycleEventPayload {
    state: LifecycleState,
}

#[derive(Debug, Clone, Serialize)]
struct NotificationReceipt {
    accepted: bool,
    channel: &'static str,
}

fn lock_state(shared: &SharedState) -> Result<std::sync::MutexGuard<'_, AppShellState>, String> {
    shared
        .lock()
        .map_err(|_| "shell state lock unavailable".to_owned())
}

#[allow(clippy::needless_pass_by_value)] // 2026-12-28: #[tauri::command] extracts State by value
#[tauri::command]
fn oap_runtime_info(shared: State<'_, SharedState>) -> Result<RuntimeInfo, String> {
    let guard = lock_state(&shared)?;
    Ok(guard.snapshot())
}

#[allow(clippy::needless_pass_by_value)] // 2026-12-28: #[tauri::command] extracts AppHandle and State by value
#[tauri::command]
fn oap_set_attention_count(
    app: AppHandle,
    shared: State<'_, SharedState>,
    count: u32,
) -> Result<u32, String> {
    let mut guard = lock_state(&shared)?;
    guard.attention_count = count;
    drop(guard);

    #[cfg(desktop)]
    if let Some(window) = app.get_webview_window("main") {
        let badge = (count > 0).then(|| i64::from(count));
        let _ = window.set_badge_count(badge);
    }
    #[cfg(mobile)]
    let _ = app;

    Ok(count)
}

#[allow(clippy::needless_pass_by_value)] // 2026-12-28: #[tauri::command] extracts State by value
#[tauri::command]
fn oap_set_active_runs(shared: State<'_, SharedState>, count: u32) -> Result<u32, String> {
    let mut guard = lock_state(&shared)?;
    guard.active_runs = count;
    guard.quit_guard.sync_active_runs(count);
    Ok(count)
}

#[allow(clippy::needless_pass_by_value)] // 2026-12-28: #[tauri::command] extracts AppHandle by value
#[tauri::command]
fn oap_notify(app: AppHandle, title: &str, body: &str) -> Result<NotificationReceipt, String> {
    let payload = validate_notification(title, body).map_err(|err| err.to_string())?;
    let _ = app.emit(EVENT_NOTIFICATION, &payload);
    Ok(NotificationReceipt {
        accepted: true,
        channel: "webview_event",
    })
}

fn resolve_remote_host_update(url: &str) -> Result<Option<String>, String> {
    if url.trim().is_empty() {
        return Ok(None);
    }
    let validated = validate_remote_host_url(url).map_err(|err| err.to_string())?;
    // Parse before mutating state so navigation never leaves state out of sync.
    let _ = Url::parse(validated.as_str()).map_err(|_| "invalid remote host URL".to_owned())?;
    Ok(Some(validated.as_str().to_owned()))
}

fn navigate_main_window(app: &AppHandle, target_url: &str) -> Result<(), String> {
    let parsed = Url::parse(target_url).map_err(|_| "invalid navigation URL".to_owned())?;
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "main window unavailable".to_owned())?;
    window
        .navigate(parsed)
        .map_err(|_| "failed to navigate main window".to_owned())
}

#[allow(clippy::needless_pass_by_value)] // 2026-12-28: #[tauri::command] extracts AppHandle and State by value
#[tauri::command]
fn oap_set_remote_host(
    app: AppHandle,
    shared: State<'_, SharedState>,
    url: String,
    navigate: Option<bool>,
) -> Result<Option<String>, String> {
    let normalized = resolve_remote_host_update(&url)?;

    {
        let mut guard = lock_state(&shared)?;
        guard.remote_host.clone_from(&normalized);
        guard.mode = resolve_runtime_mode(cfg!(mobile), guard.remote_host.is_some());
    }

    if navigate.unwrap_or(true)
        && let Some(ref target) = normalized
    {
        navigate_main_window(&app, target)?;
    }
    Ok(normalized)
}

#[allow(clippy::needless_pass_by_value)] // 2026-12-28: #[tauri::command] extracts State by value
#[tauri::command]
fn oap_get_remote_host(shared: State<'_, SharedState>) -> Result<Option<String>, String> {
    let guard = lock_state(&shared)?;
    Ok(guard.remote_host.clone())
}

#[allow(clippy::needless_pass_by_value)] // 2026-12-28: #[tauri::command] extracts AppHandle and State by value
#[tauri::command]
fn oap_confirm_quit(
    app: AppHandle,
    shared: State<'_, SharedState>,
    allow: bool,
) -> Result<QuitGuardDecision, String> {
    let decision = {
        let mut guard = lock_state(&shared)?;
        let result = guard.quit_guard.resolve(allow);
        #[cfg(desktop)]
        if matches!(result, QuitGuardDecision::AllowClose) {
            guard.shutdown_owned_server();
        }
        result
    };
    if matches!(decision, QuitGuardDecision::AllowClose) {
        app.exit(0);
    }
    Ok(decision)
}

fn emit_lifecycle(app: &AppHandle, shared: &SharedState, state: LifecycleState) {
    let changed = if let Ok(mut guard) = shared.lock() {
        let prev = guard.lifecycle;
        guard.lifecycle = state;
        prev != state
    } else {
        false
    };
    if changed {
        let _ = app.emit(EVENT_LIFECYCLE, LifecycleEventPayload { state });
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "android"))]
fn handle_deep_links(app: &AppHandle, urls: &[String]) {
    for raw in urls {
        if let Ok(action) = parse_deep_link(raw) {
            let _ = app.emit(EVENT_DEEP_LINK, action);
        }
    }
}

#[cfg(desktop)]
fn initialize_desktop_server(state: &mut AppShellState) {
    match runtime::discover_or_spawn_local_server() {
        Ok(runtime::DesktopServerAttach::Existing { url }) => {
            state.local_server_url = Some(url);
            state.server_owned = false;
            state.has_auth_token = false;
            state.startup_note = None;
        }
        Ok(runtime::DesktopServerAttach::Spawned(server)) => {
            state.local_server_url = Some(server.url());
            state.server_owned = true;
            state.has_auth_token = true;
            state.startup_note = None;
            state.owned_server = Some(server);
        }
        Err(err) => {
            state.local_server_url = None;
            state.server_owned = false;
            state.has_auth_token = false;
            state.startup_note = Some(err.to_string());
        }
    }
}

fn update_window_geometry(app: &AppHandle, shared: &SharedState, label: &str) {
    let Some(window) = app.get_webview_window(label) else {
        return;
    };
    let (Ok(pos), Ok(size)) = (window.outer_position(), window.inner_size()) else {
        return;
    };
    let candidate = WindowGeometry {
        x: pos.x,
        y: pos.y,
        width: size.width,
        height: size.height,
    };
    if let Ok(valid) = candidate.validate()
        && let Ok(mut guard) = shared.lock()
    {
        guard.window_geometry = Some(valid);
    }
}

/// Shared Tauri 2 application entrypoint for desktop and mobile targets.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut initial = AppShellState::new(resolve_runtime_mode(cfg!(mobile), false));
    #[cfg(desktop)]
    initialize_desktop_server(&mut initial);
    #[cfg(mobile)]
    {
        initial.startup_note =
            Some("mobile thin client: configure a Tailscale/LAN or HTTPS remote host".to_owned());
    }

    let builder = tauri::Builder::default()
        .manage(Mutex::new(initial))
        .setup(|app| {
            #[cfg(desktop)]
            {
                let target_url = app
                    .state::<SharedState>()
                    .lock()
                    .ok()
                    .and_then(|guard| guard.desktop_startup_navigation_url());
                if let Some(target) = target_url {
                    let _ = navigate_main_window(app.handle(), &target);
                }
            }
            #[cfg(mobile)]
            let _ = app;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            oap_runtime_info,
            oap_set_attention_count,
            oap_set_active_runs,
            oap_notify,
            oap_set_remote_host,
            oap_get_remote_host,
            oap_confirm_quit,
        ]);

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(err) => {
            eprintln!("oap-desktop failed to initialize: {err}");
            std::process::exit(1);
        }
    };

    app.run(handle_run_event);
}

#[allow(clippy::needless_pass_by_value)] // 2026-12-28: matches tauri::App::run event callback signature
fn handle_run_event(app_handle: &AppHandle, event: RunEvent) {
    let shared = app_handle.state::<SharedState>();
    match event {
        RunEvent::Resumed => {
            emit_lifecycle(app_handle, shared.inner(), LifecycleState::Foreground);
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "android"))]
        RunEvent::Opened { urls } => {
            let raw: Vec<String> = urls.iter().map(ToString::to_string).collect();
            handle_deep_links(app_handle, &raw);
        }
        RunEvent::WindowEvent {
            event: WindowEvent::CloseRequested { api, .. },
            ..
        } => match evaluate_quit_guard(shared.inner()) {
            QuitGuardDecision::PromptUser { active_runs } => {
                api.prevent_close();
                let _ = app_handle.emit(EVENT_QUIT_GUARD, QuitGuardEventPayload { active_runs });
            }
            QuitGuardDecision::AllowClose => shutdown_if_desktop(shared.inner()),
            QuitGuardDecision::StayOpen => api.prevent_close(),
        },
        RunEvent::WindowEvent {
            event: WindowEvent::Focused(focused),
            ..
        } => {
            let next = if focused {
                LifecycleState::Foreground
            } else {
                LifecycleState::Background
            };
            emit_lifecycle(app_handle, shared.inner(), next);
        }
        RunEvent::WindowEvent {
            label,
            event: WindowEvent::Resized(_) | WindowEvent::Moved(_),
            ..
        } => {
            update_window_geometry(app_handle, shared.inner(), &label);
        }
        RunEvent::ExitRequested { api, .. } => match evaluate_quit_guard(shared.inner()) {
            QuitGuardDecision::PromptUser { active_runs } => {
                api.prevent_exit();
                let _ = app_handle.emit(EVENT_QUIT_GUARD, QuitGuardEventPayload { active_runs });
            }
            QuitGuardDecision::AllowClose => shutdown_if_desktop(shared.inner()),
            QuitGuardDecision::StayOpen => api.prevent_exit(),
        },
        RunEvent::Exit => shutdown_if_desktop(shared.inner()),
        _ => {}
    }
}

fn evaluate_quit_guard(shared: &SharedState) -> QuitGuardDecision {
    shared
        .lock()
        .map_or(QuitGuardDecision::AllowClose, |mut guard| {
            let active_runs = guard.active_runs;
            guard.quit_guard.on_exit_requested(active_runs)
        })
}

fn shutdown_if_desktop(shared: &SharedState) {
    #[cfg(desktop)]
    if let Ok(mut guard) = shared.lock() {
        guard.shutdown_owned_server();
    }
    #[cfg(mobile)]
    let _ = shared;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_host_update_validates_clears_and_parses_for_navigation() {
        assert_eq!(resolve_remote_host_update(""), Ok(None));
        assert_eq!(resolve_remote_host_update("   "), Ok(None));
        assert_eq!(
            resolve_remote_host_update("https://devbox.tail1234.ts.net:8443/"),
            Ok(Some("https://devbox.tail1234.ts.net:8443".to_owned()))
        );
        assert_eq!(
            resolve_remote_host_update("http://127.0.0.1:47319"),
            Ok(Some("http://127.0.0.1:47319".to_owned()))
        );
        assert!(resolve_remote_host_update("javascript:alert(1)").is_err());
        assert!(resolve_remote_host_update("https://user:pass@oap.example.com").is_err());
        assert!(resolve_remote_host_update("http://oap.example.com:47319").is_err());
    }
}
