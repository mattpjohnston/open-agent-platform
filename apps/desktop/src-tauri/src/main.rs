#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tauri::{
    Manager, Url, WebviewUrl, WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::WebviewWindowBuilder,
};

const HEALTH_POLL_TIMEOUT: Duration = Duration::from_secs(10);
const APPROVAL_POLL_INTERVAL: Duration = Duration::from_secs(5);
const LOOPBACK_HOST: &str = "127.0.0.1";

struct SidecarState {
    child: Mutex<Option<Child>>,
    stop_flag: Arc<AtomicBool>,
}

impl SidecarState {
    fn terminate(&self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut proc) = guard.take()
        {
            let _ = proc.kill();
            let _ = proc.wait();
        }
    }
}

#[derive(Debug, Deserialize)]
struct SessionsResponse {
    counts: SessionCounts,
}

#[derive(Debug, Deserialize)]
struct SessionCounts {
    #[serde(default)]
    needs_approval: usize,
}

fn generate_ephemeral_token() -> Result<String, String> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|err| format!("random token generation failed: {err}"))?;
    let mut hex = String::with_capacity(bytes.len() * 2 + 8);
    hex.push_str("oapdesk_");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn pick_ephemeral_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind((LOOPBACK_HOST, 0))
        .map_err(|err| format!("failed to allocate loopback port: {err}"))?;
    listener
        .local_addr()
        .map(|addr| addr.port())
        .map_err(|err| format!("failed to inspect loopback port: {err}"))
}

fn resolve_oap_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("OAP_BIN")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sidecar = dir.join("oap");
        if sidecar.is_file() {
            return sidecar;
        }
    }
    PathBuf::from("oap")
}

fn loopback_http_get(port: u16, path: &str, token: &str) -> Result<(u16, String), String> {
    let addr = format!("{LOOPBACK_HOST}:{port}");
    let mut stream = TcpStream::connect_timeout(
        &addr
            .parse()
            .map_err(|err| format!("invalid loopback socket addr: {err}"))?,
        Duration::from_millis(500),
    )
    .map_err(|err| format!("connect failed: {err}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|err| format!("write failed: {err}"))?;

    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|err| format!("read failed: {err}"))?;

    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed http response".to_string())?;
    let status_code = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "missing http status code".to_string())?;
    Ok((status_code, body.to_string()))
}

fn wait_for_health(port: u16, token: &str) -> Result<(), String> {
    let deadline = Instant::now() + HEALTH_POLL_TIMEOUT;
    while Instant::now() < deadline {
        if let Ok((200, _)) = loopback_http_get(port, "/api/v1/health", token) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(40));
    }
    Err("timed out waiting for local oap server health check".to_string())
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn main() {
    let port = match pick_ephemeral_loopback_port() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("oap-desktop: {err}");
            std::process::exit(1);
        }
    };
    let token = match generate_ephemeral_token() {
        Ok(t) => t,
        Err(err) => {
            eprintln!("oap-desktop: {err}");
            std::process::exit(1);
        }
    };

    let listen_addr = format!("{LOOPBACK_HOST}:{port}");
    let bin = resolve_oap_binary();
    let child = match Command::new(&bin)
        .args([
            "server",
            "--listen",
            &listen_addr,
            "--auth-token-env",
            "OAP_DESKTOP_TOKEN",
        ])
        .env("OAP_DESKTOP_TOKEN", &token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(proc) => proc,
        Err(err) => {
            eprintln!("oap-desktop: failed to launch sidecar {}: {err}", bin.display());
            std::process::exit(1);
        }
    };

    let sidecar = Arc::new(SidecarState {
        child: Mutex::new(Some(child)),
        stop_flag: Arc::new(AtomicBool::new(false)),
    });

    if let Err(err) = wait_for_health(port, &token) {
        sidecar.terminate();
        eprintln!("oap-desktop: {err}");
        std::process::exit(1);
    }

    let cockpit_url_str = format!("http://{listen_addr}/");
    let cockpit_url = match Url::parse(&cockpit_url_str) {
        Ok(u) => u,
        Err(err) => {
            sidecar.terminate();
            eprintln!("oap-desktop: invalid cockpit url: {err}");
            std::process::exit(1);
        }
    };

    let sidecar_setup = Arc::clone(&sidecar);
    let sidecar_exit = Arc::clone(&sidecar);
    let poll_token = token.clone();
    let bootstrap_origin = format!("http://{listen_addr}");
    let bootstrap_token_json = match serde_json::to_string(&token) {
        Ok(s) => s,
        Err(err) => {
            sidecar.terminate();
            eprintln!("oap-desktop: failed to serialize bootstrap token: {err}");
            std::process::exit(1);
        }
    };
    let bootstrap_origin_json = match serde_json::to_string(&bootstrap_origin) {
        Ok(s) => s,
        Err(err) => {
            sidecar.terminate();
            eprintln!("oap-desktop: failed to serialize bootstrap origin: {err}");
            std::process::exit(1);
        }
    };
    // Seed sessionStorage strictly for this ephemeral loopback origin via native WebView init script
    // so the bearer token never appears in any URL, query string, or browser history.
    let init_script = format!(
        "(function(){{try{{if(window.location.origin==={bootstrap_origin_json}&&!window.sessionStorage.getItem('oap_control_token')){{window.sessionStorage.setItem('oap_control_token',{bootstrap_token_json});}}}}catch(_){{}}}})();"
    );

    let app_result = tauri::Builder::default()
        .setup(move |app| {
            let open_item = MenuItem::with_id(app, "open", "Open Cockpit", true, None::<&str>)?;
            let approval_item =
                MenuItem::with_id(app, "approvals", "Needs Approval: 0", false, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit OAP", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &approval_item, &quit_item])?;

            let sidecar_menu = Arc::clone(&sidecar_setup);
            let mut tray_builder = TrayIconBuilder::with_id("oap-tray")
                .menu(&menu)
                .tooltip("Open Agent Platform — Cockpit")
                .on_menu_event(move |app_handle, event| match event.id.as_ref() {
                    "open" => show_main_window(app_handle),
                    "quit" => {
                        sidecar_menu.terminate();
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _tray = tray_builder.build(app)?;

            // Create the single "main" window dynamically (tauri.conf.json declares "windows": [])
            // so the loopback origin-scoped initialization_script runs before the first load.
            let _ = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(cockpit_url))
                .title("Open Agent Platform — Cockpit")
                .inner_size(1280.0, 840.0)
                .min_inner_size(390.0, 600.0)
                .initialization_script(&init_script)
                .build()?;

            // Poll local loopback /api/v1/sessions to keep system tray Needs Approval count fresh.
            let stop_poll = Arc::clone(&sidecar_setup.stop_flag);
            let app_handle = app.handle().clone();
            thread::spawn(move || {
                let mut last_count = 0usize;
                while !stop_poll.load(Ordering::Acquire) {
                    if let Ok((200, body)) =
                        loopback_http_get(port, "/api/v1/sessions", &poll_token)
                        && let Ok(parsed) = serde_json::from_str::<SessionsResponse>(&body)
                    {
                        let count = parsed.counts.needs_approval;
                        let label = format!("Needs Approval: {count}");
                        let _ = approval_item.set_text(&label);
                        if let Some(tray) = app_handle.tray_by_id("oap-tray") {
                            let tip = if count > 0 {
                                format!("Open Agent Platform — {count} awaiting approval")
                            } else {
                                "Open Agent Platform — Cockpit".to_string()
                            };
                            let _ = tray.set_tooltip(Some(&tip));
                        }
                        if count != last_count
                            && let Some(win) = app_handle.get_webview_window("main")
                        {
                            let title = if count > 0 {
                                format!("({count}) Open Agent Platform — Cockpit")
                            } else {
                                "Open Agent Platform — Cockpit".to_string()
                            };
                            let _ = win.set_title(&title);
                        }
                        last_count = count;
                    }
                    thread::sleep(APPROVAL_POLL_INTERVAL);
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .build(tauri::generate_context!());

    match app_result {
        Ok(app) => {
            app.run(move |_handle, event| {
                if let tauri::RunEvent::Exit = event {
                    sidecar_exit.terminate();
                }
            });
        }
        Err(err) => {
            sidecar.terminate();
            eprintln!("oap-desktop: tauri initialization failed: {err}");
            std::process::exit(1);
        }
    }
}
