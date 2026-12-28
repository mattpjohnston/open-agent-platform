//! Pure shell state types: Active-Run Quit Guard, validated window geometry, lifecycle state,
//! and managed Tauri application state.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(desktop)]
use crate::runtime::OwnedServer;
use crate::runtime::RuntimeMode;

/// Minimum allowed persisted window width (matches `tauri.conf.json`).
pub const MIN_WINDOW_WIDTH: u32 = 360;

/// Minimum allowed persisted window height (matches `tauri.conf.json`).
pub const MIN_WINDOW_HEIGHT: u32 = 600;

/// Maximum allowed persisted window width or height (logical pixels).
pub const MAX_WINDOW_DIMENSION: u32 = 16_384;

/// Maximum absolute window coordinate offset (multi-monitor virtual space).
pub const MAX_WINDOW_COORD: i32 = 16_384;

/// State of the Active-Run Quit Guard state machine.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuitGuardState {
    /// Normal running state; no pending close confirmation.
    #[default]
    Idle,
    /// Close was intercepted because `active_runs > 0`; awaiting explicit user confirmation.
    PendingConfirmation,
    /// User confirmed close or `active_runs == 0` allowed immediate shutdown.
    Confirmed,
}

/// Decision returned by [`QuitGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum QuitGuardDecision {
    /// Allow window close and exit cleanly.
    AllowClose,
    /// Block window close and prompt the user with the active run count.
    PromptUser {
        /// Number of active agent runs that would be interrupted.
        active_runs: u32,
    },
    /// User cancelled close; keep the window open.
    StayOpen,
}

/// Deterministic Active-Run Quit Guard state machine.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QuitGuard {
    state: QuitGuardState,
}

impl QuitGuard {
    /// Creates a new guard in [`QuitGuardState::Idle`].
    pub const fn new() -> Self {
        Self {
            state: QuitGuardState::Idle,
        }
    }

    /// Returns the current guard state.
    pub const fn state(self) -> QuitGuardState {
        self.state
    }

    /// Synchronizes guard state whenever `active_runs` changes.
    pub const fn sync_active_runs(&mut self, active_runs: u32) {
        if active_runs == 0 && matches!(self.state, QuitGuardState::PendingConfirmation) {
            self.state = QuitGuardState::Idle;
        }
    }

    /// Evaluates a window close request against the current active run count.
    pub const fn on_close_requested(&mut self, active_runs: u32) -> QuitGuardDecision {
        if matches!(self.state, QuitGuardState::Confirmed) || active_runs == 0 {
            self.state = QuitGuardState::Confirmed;
            return QuitGuardDecision::AllowClose;
        }
        self.state = QuitGuardState::PendingConfirmation;
        QuitGuardDecision::PromptUser { active_runs }
    }

    /// Evaluates an application-level quit request (`RunEvent::ExitRequested`, e.g. Cmd+Q).
    pub const fn on_exit_requested(&mut self, active_runs: u32) -> QuitGuardDecision {
        self.on_close_requested(active_runs)
    }

    /// Resolves a pending Quit Guard prompt with the user's explicit choice.
    pub const fn resolve(&mut self, allow: bool) -> QuitGuardDecision {
        if allow {
            self.state = QuitGuardState::Confirmed;
            QuitGuardDecision::AllowClose
        } else {
            self.state = QuitGuardState::Idle;
            QuitGuardDecision::StayOpen
        }
    }
}

/// Errors produced when validating shell state updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StateError {
    /// Window coordinates or dimensions were outside sane positive bounds.
    #[error("invalid window geometry bounds")]
    InvalidWindowGeometry,
}

/// Window bounds tracked in memory for desktop persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowGeometry {
    /// Top-left X coordinate (may be negative on multi-monitor layouts).
    pub x: i32,
    /// Top-left Y coordinate (may be negative on multi-monitor layouts).
    pub y: i32,
    /// Window width in pixels.
    pub width: u32,
    /// Window height in pixels.
    pub height: u32,
}

impl WindowGeometry {
    /// Validates sane positive dimensions and bounded multi-monitor coordinates.
    pub fn validate(self) -> Result<Self, StateError> {
        if self.width < MIN_WINDOW_WIDTH
            || self.width > MAX_WINDOW_DIMENSION
            || self.height < MIN_WINDOW_HEIGHT
            || self.height > MAX_WINDOW_DIMENSION
            || self.x.unsigned_abs() > MAX_WINDOW_COORD.unsigned_abs()
            || self.y.unsigned_abs() > MAX_WINDOW_COORD.unsigned_abs()
        {
            return Err(StateError::InvalidWindowGeometry);
        }
        Ok(self)
    }
}

/// Foreground/background lifecycle state emitted to the `WebView`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    /// App window is active and visible.
    #[default]
    Foreground,
    /// App window lost focus or entered the background (timers may freeze on Android).
    Background,
}

/// Serializable runtime summary returned by `oap_runtime_info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInfo {
    /// Operating mode (`desktop_local`, `desktop_remote`, or `mobile_remote`).
    pub mode: RuntimeMode,
    /// Target OS name (`linux`, `macos`, `windows`, `ios`, `android`).
    pub platform: &'static str,
    /// Active server origin URL when discovered, spawned, or configured.
    pub server_url: Option<String>,
    /// `true` when this shell spawned and owns the local child `oap server`.
    pub server_owned: bool,
    /// `true` when an in-memory ephemeral auth token was provisioned for the owned child server.
    pub has_auth_token: bool,
    /// Optional validated remote host URL (Stage 1 Tailscale/LAN or HTTPS).
    pub remote_host: Option<String>,
    /// Pending human-attention count shown in badges.
    pub attention_count: u32,
    /// Active run count enforced by the Active-Run Quit Guard.
    pub active_runs: u32,
    /// `true` when a close request is currently waiting for Quit Guard confirmation.
    pub quit_guard_pending: bool,
    /// Remote connectivity stage descriptor.
    pub connectivity_stage: &'static str,
    /// Optional non-secret startup message when no local `oap` server could be attached.
    pub startup_note: Option<String>,
    /// Shell package version.
    pub app_version: &'static str,
}

/// Managed mutable shell state stored behind a `Mutex` in Tauri.
pub struct AppShellState {
    /// Current runtime mode.
    pub mode: RuntimeMode,
    /// Discovered or spawned local server URL (desktop only).
    pub local_server_url: Option<String>,
    /// Whether this shell owns the local child process.
    pub server_owned: bool,
    /// Whether an in-memory ephemeral token was supplied to the owned child process.
    pub has_auth_token: bool,
    /// Optional non-secret startup note when local discovery/spawn did not attach.
    pub startup_note: Option<String>,
    /// Validated remote host override.
    pub remote_host: Option<String>,
    /// Current attention badge count.
    pub attention_count: u32,
    /// Current active runs count.
    pub active_runs: u32,
    /// Active-Run Quit Guard state machine.
    pub quit_guard: QuitGuard,
    /// Last validated desktop window geometry.
    pub window_geometry: Option<WindowGeometry>,
    /// Current foreground/background lifecycle state.
    pub lifecycle: LifecycleState,
    /// Managed local `oap server` child process (desktop only).
    #[cfg(desktop)]
    pub owned_server: Option<OwnedServer>,
}

impl fmt::Debug for AppShellState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppShellState")
            .field("mode", &self.mode)
            .field("local_server_url", &self.local_server_url)
            .field("server_owned", &self.server_owned)
            .field("has_auth_token", &self.has_auth_token)
            .field("remote_host", &self.remote_host)
            .field("attention_count", &self.attention_count)
            .field("active_runs", &self.active_runs)
            .field("quit_guard", &self.quit_guard)
            .field("window_geometry", &self.window_geometry)
            .field("lifecycle", &self.lifecycle)
            .finish_non_exhaustive()
    }
}

impl AppShellState {
    /// Creates an initial shell state with no remote host configured yet.
    pub const fn new(mode: RuntimeMode) -> Self {
        Self {
            mode,
            local_server_url: None,
            server_owned: false,
            has_auth_token: false,
            startup_note: None,
            remote_host: None,
            attention_count: 0,
            active_runs: 0,
            quit_guard: QuitGuard::new(),
            window_geometry: None,
            lifecycle: LifecycleState::Foreground,
            #[cfg(desktop)]
            owned_server: None,
        }
    }

    /// Produces a secret-free snapshot for `oap_runtime_info`.
    pub fn snapshot(&self) -> RuntimeInfo {
        let server_url = self
            .remote_host
            .clone()
            .or_else(|| self.local_server_url.clone());
        RuntimeInfo {
            mode: self.mode,
            platform: std::env::consts::OS,
            server_url,
            server_owned: self.server_owned && self.remote_host.is_none(),
            has_auth_token: self.has_auth_token && self.remote_host.is_none(),
            remote_host: self.remote_host.clone(),
            attention_count: self.attention_count,
            active_runs: self.active_runs,
            quit_guard_pending: matches!(
                self.quit_guard.state(),
                QuitGuardState::PendingConfirmation
            ),
            connectivity_stage: "stage1_tailscale_or_lan_cookie",
            startup_note: self.startup_note.clone(),
            app_version: env!("CARGO_PKG_VERSION"),
        }
    }

    /// Returns the startup navigation URL for the desktop `WebView` (`bootstrap_url` for owned
    /// child servers, plain `local_server_url` when attached to an existing server).
    #[cfg(desktop)]
    pub fn desktop_startup_navigation_url(&self) -> Option<String> {
        if let Some(ref server) = self.owned_server {
            return Some(server.bootstrap_url());
        }
        self.local_server_url.clone()
    }

    /// Stops and reaps any managed local `oap server` child process.
    #[cfg(desktop)]
    pub fn shutdown_owned_server(&mut self) {
        if let Some(mut server) = self.owned_server.take() {
            server.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quit_guard_allows_close_when_idle() {
        let mut guard = QuitGuard::new();
        assert_eq!(guard.on_close_requested(0), QuitGuardDecision::AllowClose);
        assert_eq!(guard.state(), QuitGuardState::Confirmed);
    }

    #[test]
    fn quit_guard_intercepts_active_runs_and_handles_cancel_or_confirm() {
        let mut guard = QuitGuard::new();
        assert_eq!(
            guard.on_close_requested(2),
            QuitGuardDecision::PromptUser { active_runs: 2 }
        );
        assert_eq!(guard.state(), QuitGuardState::PendingConfirmation);

        // Repeated close while awaiting confirmation stays blocked.
        assert_eq!(
            guard.on_close_requested(2),
            QuitGuardDecision::PromptUser { active_runs: 2 }
        );

        assert_eq!(guard.resolve(false), QuitGuardDecision::StayOpen);
        assert_eq!(guard.state(), QuitGuardState::Idle);

        assert_eq!(
            guard.on_close_requested(1),
            QuitGuardDecision::PromptUser { active_runs: 1 }
        );
        assert_eq!(guard.resolve(true), QuitGuardDecision::AllowClose);
        assert_eq!(guard.state(), QuitGuardState::Confirmed);
        assert_eq!(guard.on_close_requested(1), QuitGuardDecision::AllowClose);
    }

    #[test]
    fn quit_guard_clears_pending_when_runs_finish() {
        let mut guard = QuitGuard::new();
        assert_eq!(
            guard.on_close_requested(3),
            QuitGuardDecision::PromptUser { active_runs: 3 }
        );
        guard.sync_active_runs(0);
        assert_eq!(guard.state(), QuitGuardState::Idle);
        assert_eq!(guard.on_close_requested(0), QuitGuardDecision::AllowClose);
    }

    #[test]
    fn quit_guard_guards_exit_requested_same_as_close_requested() {
        let mut guard = QuitGuard::new();
        assert_eq!(
            guard.on_exit_requested(1),
            QuitGuardDecision::PromptUser { active_runs: 1 }
        );
        assert_eq!(guard.state(), QuitGuardState::PendingConfirmation);
        assert_eq!(guard.resolve(false), QuitGuardDecision::StayOpen);
        assert_eq!(guard.state(), QuitGuardState::Idle);
        assert_eq!(
            guard.on_exit_requested(2),
            QuitGuardDecision::PromptUser { active_runs: 2 }
        );
        assert_eq!(guard.resolve(true), QuitGuardDecision::AllowClose);
        assert_eq!(guard.on_exit_requested(2), QuitGuardDecision::AllowClose);
    }

    #[test]
    fn validates_window_geometry_bounds() {
        let ok = WindowGeometry {
            x: -120,
            y: 40,
            width: 1280,
            height: 820,
        };
        assert_eq!(ok.validate(), Ok(ok));

        let too_small = WindowGeometry {
            x: 0,
            y: 0,
            width: 200,
            height: 300,
        };
        assert_eq!(too_small.validate(), Err(StateError::InvalidWindowGeometry));

        let too_large = WindowGeometry {
            x: 0,
            y: 0,
            width: MAX_WINDOW_DIMENSION + 1,
            height: 820,
        };
        assert_eq!(too_large.validate(), Err(StateError::InvalidWindowGeometry));

        let offscreen = WindowGeometry {
            x: MAX_WINDOW_COORD + 1,
            y: 0,
            width: 1280,
            height: 820,
        };
        assert_eq!(offscreen.validate(), Err(StateError::InvalidWindowGeometry));
    }
}
