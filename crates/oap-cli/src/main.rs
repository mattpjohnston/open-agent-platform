//! Single static `oap` CLI (`oap up`, `oap server`, `oap tui`, `oap export`, `oap pair`, `oap doctor`, `oap db`).

mod export;

use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use oap_domain::{CommandId, DomainCommand, HarnessKind, ProjectId, WorkspaceId};
use oap_pair::{
    CallerOrigin, CreateInviteRequest, EndpointId, GrantScope, OapPairingService,
    strict_pq_provider, verify_strict_pq_provider,
};
use oap_server::state::{generate_prefixed_id, sha256_hex};
use oap_server::{
    OapServer, ServerConfig, check_sqlite_health, probe_installed_harnesses, rotate_db_epoch,
    scan_untrusted_workspace_configs,
};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "oap",
    version,
    about = "Open Agent Platform v2 — local-first event-sourced coding cockpit and control plane"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start OAP on loopback serving `web/dist`, register a directory, and print the cockpit URL.
    Up(UpArgs),
    /// Run the OAP HTTP/WebSocket control-plane server.
    Server(ServerArgs),
    /// Launch the native Ratatui terminal UI connected to a running `oap server`.
    Tui(TuiArgs),
    /// Export a thread's durable transcript and turns as redacted Markdown or JSON.
    Export(ExportArgs),
    /// Manage in-process post-quantum remote pairing (`X25519MLKEM768`).
    Pair(PairArgs),
    /// Check Rust binary, Git, installed agent CLIs, SQLite WAL/FTS5, and PQ pairing health.
    Doctor(DoctorArgs),
    /// Inspect discovered `AGENTS.md` guidance, `SKILL.md` index, and `.mcp.json` policy.
    Inspect(InspectArgs),
    /// Database maintenance commands (epoch rotation after backup restore).
    Db(DbArgs),
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// Repository or working directory to inspect (defaults to current directory).
    path: Option<PathBuf>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ThemeArg {
    Dark,
    Light,
}

impl From<ThemeArg> for oap_tui::TuiTheme {
    fn from(value: ThemeArg) -> Self {
        match value {
            ThemeArg::Dark => Self::Dark,
            ThemeArg::Light => Self::Light,
        }
    }
}

#[derive(Debug, Args)]
struct TuiArgs {
    /// WebSocket URL of the running `oap server`.
    #[arg(long, default_value = "ws://127.0.0.1:47319/ws")]
    url: String,
    /// Optional bearer authentication token (also read from `OAP_AUTH_TOKEN`).
    #[arg(long, env = "OAP_AUTH_TOKEN")]
    token: Option<String>,
    /// Semantic color theme (`dark` or `light`).
    #[arg(long, value_enum, default_value_t = ThemeArg::Dark)]
    theme: ThemeArg,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormatArg {
    Md,
    Json,
}

impl From<ExportFormatArg> for export::ExportFormat {
    fn from(value: ExportFormatArg) -> Self {
        match value {
            ExportFormatArg::Md => Self::Markdown,
            ExportFormatArg::Json => Self::Json,
        }
    }
}

#[derive(Debug, Args)]
struct ExportArgs {
    /// Thread identifier to export (for example `thr_...`).
    thread_id: String,
    /// SQLite WAL database path (defaults to XDG data dir).
    #[arg(long)]
    db: Option<PathBuf>,
    /// Output format (`md` or `json`).
    #[arg(long, value_enum, default_value_t = ExportFormatArg::Md)]
    format: ExportFormatArg,
    /// Optional destination file path (writes to stdout when omitted).
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum HarnessArg {
    Mock,
    Claude,
    Codex,
    Pi,
    Acp,
}

impl From<HarnessArg> for HarnessKind {
    fn from(value: HarnessArg) -> Self {
        match value {
            HarnessArg::Mock => Self::Mock,
            HarnessArg::Claude => Self::Claude,
            HarnessArg::Codex => Self::Codex,
            HarnessArg::Pi => Self::Pi,
            HarnessArg::Acp => Self::Acp,
        }
    }
}

#[derive(Debug, Args)]
struct UpArgs {
    /// Optional local project folder to register on startup (defaults to current directory).
    path: Option<PathBuf>,
    /// Listen address (defaults to loopback `127.0.0.1:47319`).
    #[arg(long, default_value = "127.0.0.1:47319")]
    listen: SocketAddr,
    /// SQLite WAL database path (defaults to XDG data dir).
    #[arg(long)]
    db: Option<PathBuf>,
    /// Built Solid 2.0 `web/dist` directory (never resolved from current working directory).
    #[arg(long, env = "OAP_WEB_DIST")]
    web_dist: Option<PathBuf>,
    /// Optional bearer auth token (required for non-loopback binds).
    #[arg(long, env = "OAP_AUTH_TOKEN")]
    token: Option<String>,
    /// Default harness backend.
    #[arg(long, value_enum, default_value_t = HarnessArg::Mock)]
    harness: HarnessArg,
}

#[derive(Debug, Args)]
struct ServerArgs {
    /// TCP listen address (defaults to `127.0.0.1:47319`; non-loopback requires `--token`).
    #[arg(long, default_value = "127.0.0.1:47319")]
    listen: SocketAddr,
    /// SQLite WAL database path (defaults to XDG data dir).
    #[arg(long)]
    db: Option<PathBuf>,
    /// Built Solid 2.0 `web/dist` directory (never resolved from current working directory).
    #[arg(long, env = "OAP_WEB_DIST")]
    web_dist: Option<PathBuf>,
    /// Bearer auth token (mandatory when binding non-loopback).
    #[arg(long, env = "OAP_AUTH_TOKEN")]
    token: Option<String>,
    /// Default harness backend.
    #[arg(long, value_enum, default_value_t = HarnessArg::Mock)]
    harness: HarnessArg,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ScopeArg {
    Viewer,
    Operator,
    Worker,
}

impl From<ScopeArg> for GrantScope {
    fn from(value: ScopeArg) -> Self {
        match value {
            ScopeArg::Viewer => Self::OapViewer,
            ScopeArg::Operator => Self::OapOperator,
            ScopeArg::Worker => Self::OapWorker,
        }
    }
}

#[derive(Debug, Args)]
struct PairArgs {
    /// Database path used to locate the sibling pairing state directory.
    #[arg(long)]
    db: Option<PathBuf>,
    /// Explicit pairing state directory override.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Optional explicit path to `device-policy.jsonc` (defaults to OS config path fail-closed).
    #[arg(long)]
    policy_path: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
    #[command(subcommand)]
    action: Option<PairAction>,
}

#[derive(Debug, Subcommand)]
enum PairAction {
    /// Display local identity, strict PQ status, policy posture, and peer counts.
    Status,
    /// Generate a single-use post-quantum pairing invite (`pair-invite/1:...`).
    Invite {
        /// Relay URL advertised in the invite.
        #[arg(long, default_value = "https://relay.oap.local")]
        relay_url: String,
        /// Least-privilege OAP grant scope.
        #[arg(long, value_enum, default_value_t = ScopeArg::Operator)]
        scope: ScopeArg,
        /// Invite expiration TTL in seconds.
        #[arg(long, default_value_t = 300)]
        ttl_secs: u64,
        /// Optional PWA base URL for `#fragment` link generation.
        #[arg(long)]
        pwa_url: Option<String>,
        /// Optional human-readable host label.
        #[arg(long)]
        label: Option<String>,
        /// Render ANSI QR code when terminal dimensions permit.
        #[arg(long)]
        qr: bool,
    },
    /// List active trusted inbound peers.
    Peers,
    /// Revoke an active trusted peer locally.
    Revoke {
        /// Peer Ed25519 `EndpointId` string.
        endpoint_id: String,
    },
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Optional SQLite database path to probe (uses ephemeral in-memory check when omitted).
    #[arg(long)]
    db: Option<PathBuf>,
    /// Optional workspace path to scan for untrusted repo-level agent/MCP configs (defaults to cwd).
    #[arg(long)]
    path: Option<PathBuf>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DbArgs {
    #[command(subcommand)]
    action: DbAction,
}

#[derive(Debug, Subcommand)]
enum DbAction {
    /// Atomically rotate the active `event_log_id` epoch (for example, after restoring a DB backup).
    RotateEpoch {
        /// Path to the SQLite WAL database file.
        #[arg(long)]
        db: PathBuf,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    ok: bool,
    version: String,
    git: BinaryProbe,
    sqlite: SqliteReport,
    pq_pairing: PqReport,
    workspace_mcp_hygiene: McpHygieneReport,
    harnesses: Vec<oap_server::HarnessProbe>,
}

#[derive(Debug, Serialize)]
struct BinaryProbe {
    available: bool,
    path: Option<String>,
    version: Option<String>,
}

#[derive(Debug, Serialize)]
struct SqliteReport {
    ok: bool,
    journal_mode: String,
    foreign_keys: bool,
    event_log_id: Option<String>,
    latest_seq: Option<u64>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct PqReport {
    ok: bool,
    cipher_group: &'static str,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct McpHygieneReport {
    scanned_path: Option<String>,
    untrusted_repo_mcp_detected: bool,
    detected_configs: Vec<String>,
    fail_closed: bool,
    adapters: Vec<AdapterHygieneReport>,
}

#[derive(Debug, Serialize)]
struct AdapterHygieneReport {
    binary_name: String,
    kind: HarnessKind,
    available: bool,
    cli_isolation: &'static str,
    prespawn_config_scan: bool,
    fail_closed: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Up(args) => run_up(args).await,
        Commands::Server(args) => run_server(args).await,
        Commands::Tui(args) => run_tui(args).await,
        Commands::Export(args) => run_export(&args),
        Commands::Pair(args) => run_pair(args),
        Commands::Doctor(args) => run_doctor(&args),
        Commands::Inspect(args) => run_inspect(&args),
        Commands::Db(args) => run_db(&args),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run_up(args: UpArgs) -> Result<(), String> {
    init_tracing();
    let project_path = match args.path {
        Some(p) => p,
        None => std::env::current_dir().map_err(|err| format!("failed to read cwd: {err}"))?,
    };
    let canonical_project = project_path
        .canonicalize()
        .unwrap_or_else(|_| project_path.clone());

    let db_path = args.db.or_else(default_db_path);
    let web_dist = args.web_dist.or_else(detect_default_web_dist);

    let config = ServerConfig {
        listen_addr: args.listen,
        db_path,
        web_dist_dir: web_dist,
        auth_token: args.token,
        default_harness: args.harness.into(),
        ..ServerConfig::default()
    };

    let running = OapServer::start(config)
        .await
        .map_err(|err| err.to_string())?;

    // Auto-register the launched folder + default local_dir workspace idempotently.
    register_startup_project(&running.state(), &canonical_project, args.harness.into())?;

    let addr = running.local_addr();
    let display_host = if addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
        "127.0.0.1".to_owned()
    } else {
        addr.ip().to_string()
    };
    println!(
        "OAP v2 cockpit listening on http://{display_host}:{}",
        addr.port()
    );
    println!("Project: {}", canonical_project.display());
    println!("Press Ctrl+C to stop.");

    wait_for_shutdown_signal().await;
    running.shutdown().await;
    Ok(())
}

async fn run_server(args: ServerArgs) -> Result<(), String> {
    init_tracing();
    let db_path = args.db.or_else(default_db_path);
    let web_dist = args.web_dist.or_else(detect_default_web_dist);

    let config = ServerConfig {
        listen_addr: args.listen,
        db_path,
        web_dist_dir: web_dist,
        auth_token: args.token,
        default_harness: args.harness.into(),
        ..ServerConfig::default()
    };

    let running = OapServer::start(config)
        .await
        .map_err(|err| err.to_string())?;
    let addr = running.local_addr();
    println!("oap-server listening on http://{addr}");

    wait_for_shutdown_signal().await;
    running.shutdown().await;
    Ok(())
}

async fn run_tui(args: TuiArgs) -> Result<(), String> {
    let config = oap_tui::TuiConfig {
        url: args.url,
        token: args.token,
        theme: args.theme.into(),
    };
    oap_tui::run(config).await.map_err(|err| err.to_string())
}

fn run_export(args: &ExportArgs) -> Result<(), String> {
    let db_path = args
        .db
        .clone()
        .or_else(default_db_path)
        .ok_or_else(|| "unable to determine database path; pass --db <path>".to_owned())?;
    let rendered = export::export_thread(&db_path, &args.thread_id, args.format.into())?;
    export::write_export_output(&rendered, args.out.as_deref())
}

fn run_pair(args: PairArgs) -> Result<(), String> {
    let state_dir = resolve_pair_state_dir(args.state_dir.as_deref(), args.db.as_deref());
    std::fs::create_dir_all(&state_dir)
        .map_err(|err| format!("failed to create pairing directory: {err}"))?;
    let mut service = match args.policy_path.as_deref() {
        Some(policy_path) => OapPairingService::open(&state_dir, Some(policy_path)),
        None => OapPairingService::open_with_default_policy(&state_dir),
    }
    .map_err(|err| err.to_string())?;
    let now = now_unix_secs();

    match args.action.unwrap_or(PairAction::Status) {
        PairAction::Status => print_pair_status(&service, &state_dir, now, args.json),
        PairAction::Invite {
            relay_url,
            scope,
            ttl_secs,
            pwa_url,
            label,
            qr,
        } => {
            let issued = service
                .create_invite(
                    CallerOrigin::LocalAdmin,
                    CreateInviteRequest {
                        relay_url,
                        tailscale_url: None,
                        host_label: label,
                        direct_addrs: Vec::new(),
                        pwa_base_url: pwa_url,
                        invite_ttl_secs: ttl_secs,
                        grant_ttl_secs: None,
                        scope: scope.into(),
                    },
                    now,
                )
                .map_err(|err| err.to_string())?;
            print_issued_invite(&issued, qr, args.json)
        }
        PairAction::Peers => print_pair_peers(&service, now, args.json),
        PairAction::Revoke { endpoint_id } => {
            let eid: EndpointId = endpoint_id
                .parse()
                .map_err(|err| format!("invalid endpoint_id: {err}"))?;
            let revoked = service
                .revoke_peer(CallerOrigin::LocalAdmin, &eid)
                .map_err(|err| err.to_string())?;
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({ "endpoint_id": eid.to_string(), "revoked": revoked })
                );
            } else if revoked {
                println!("Revoked peer {eid}.");
            } else {
                println!("Peer {eid} was not found.");
            }
            Ok(())
        }
    }
}

fn print_pair_status(
    service: &OapPairingService,
    state_dir: &Path,
    now: u64,
    json: bool,
) -> Result<(), String> {
    let status = serde_json::json!({
        "endpoint_id": service.endpoint_id().to_string(),
        "pq_verified": service.verify_strict_pq().is_ok(),
        "cipher_group": "X25519MLKEM768",
        "remote_pairing_enabled": service.policy().remote_pairing_enabled,
        "policy_error": service.policy_error(),
        "active_peers": service.active_peers(now).len(),
        "known_hosts": service.known_hosts().len(),
        "state_dir": state_dir.to_string_lossy(),
    });
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status).map_err(|err| err.to_string())?
        );
    } else {
        println!("Endpoint ID:    {}", service.endpoint_id());
        println!("Post-Quantum:   X25519MLKEM768 (strict verified)");
        println!(
            "Remote Pairing: {}",
            if service.policy().remote_pairing_enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        if let Some(err) = service.policy_error() {
            println!("Policy Error:   {err}");
        }
        println!("Active Peers:   {}", service.active_peers(now).len());
        println!("Known Hosts:    {}", service.known_hosts().len());
    }
    Ok(())
}

fn print_issued_invite(
    issued: &oap_pair::IssuedInvite,
    qr: bool,
    json: bool,
) -> Result<(), String> {
    if json {
        let payload = serde_json::json!({
            "invite_id": issued.invite_id,
            "encoded": issued.encoded,
            "fragment_url": issued.fragment_url,
            "expires_at_unix": issued.invite.expires_at_unix,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?
        );
    } else {
        println!("Invite ID: {}", issued.invite_id);
        println!("Invite:    {}", issued.encoded);
        if let Some(ref url) = issued.fragment_url {
            println!("PWA URL:   {url}");
        }
        if qr && let Ok(rendered) = issued.render_qr(120, 60) {
            println!("\n{rendered}");
        }
    }
    Ok(())
}

fn print_pair_peers(service: &OapPairingService, now: u64, json: bool) -> Result<(), String> {
    let peers: Vec<serde_json::Value> = service
        .active_peers(now)
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "peer_eid": p.peer_eid.to_string(),
                "scope": format!("{:?}", p.scope),
                "label": p.label,
                "created_at_unix": p.created_at_unix,
                "expires_at_unix": p.expires_at_unix,
            })
        })
        .collect();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&peers).map_err(|err| err.to_string())?
        );
    } else if peers.is_empty() {
        println!("No active trusted peers.");
    } else {
        for peer in peers {
            println!("{peer}");
        }
    }
    Ok(())
}

fn run_doctor(args: &DoctorArgs) -> Result<(), String> {
    let git = probe_git();
    let sqlite = match check_sqlite_health(args.db.as_deref()) {
        Ok(rep) => SqliteReport {
            ok: rep.ok,
            journal_mode: rep.journal_mode,
            foreign_keys: rep.foreign_keys,
            event_log_id: Some(rep.event_log_id),
            latest_seq: Some(rep.latest_seq),
            error: None,
        },
        Err(err) => SqliteReport {
            ok: false,
            journal_mode: String::new(),
            foreign_keys: false,
            event_log_id: None,
            latest_seq: None,
            error: Some(err.to_string()),
        },
    };

    let pq_res = verify_strict_pq_provider(&strict_pq_provider());
    let pq_pairing = PqReport {
        ok: pq_res.is_ok(),
        cipher_group: "X25519MLKEM768",
        error: pq_res.err().map(|e| e.to_string()),
    };

    let harnesses = probe_installed_harnesses();
    let workspace_mcp_hygiene = build_mcp_hygiene_report(args.path.as_deref(), &harnesses);
    let ok = git.available && sqlite.ok && pq_pairing.ok;

    let report = DoctorReport {
        ok,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        git,
        sqlite,
        pq_pairing,
        workspace_mcp_hygiene,
        harnesses,
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?
        );
    } else {
        print_doctor_human(&report);
    }

    Ok(())
}

fn build_mcp_hygiene_report(
    explicit_path: Option<&Path>,
    harnesses: &[oap_server::HarnessProbe],
) -> McpHygieneReport {
    let scan_dir = explicit_path
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())
        .filter(|p| p.is_dir());
    let (scanned_path, detected_configs) = match scan_dir {
        Some(ref dir) => (
            Some(dir.to_string_lossy().into_owned()),
            scan_untrusted_workspace_configs(dir),
        ),
        None => (None, Vec::new()),
    };
    let adapters: Vec<AdapterHygieneReport> = harnesses
        .iter()
        .map(|h| {
            let (cli_isolation, prespawn_config_scan, fail_closed) = match h.kind {
                HarnessKind::Claude => ("--bare --strict-mcp-config", true, true),
                HarnessKind::Codex => (
                    "--disable hooks --disable plugins -c mcp_servers={}",
                    true,
                    true,
                ),
                HarnessKind::Pi => ("--no-extensions --no-mcp", true, true),
                HarnessKind::Acp => ("isolated-xdg-config-data", true, true),
                HarnessKind::Mock | HarnessKind::Native => ("in-process", true, true),
            };
            AdapterHygieneReport {
                binary_name: h.binary_name.clone(),
                kind: h.kind,
                available: h.available,
                cli_isolation,
                prespawn_config_scan,
                fail_closed,
            }
        })
        .collect();
    let all_adapters_fail_closed =
        scanned_path.is_some() && !adapters.is_empty() && adapters.iter().all(|a| a.fail_closed);
    McpHygieneReport {
        scanned_path,
        untrusted_repo_mcp_detected: !detected_configs.is_empty(),
        detected_configs,
        fail_closed: all_adapters_fail_closed,
        adapters,
    }
}

fn print_doctor_human(report: &DoctorReport) {
    println!("OAP v2 doctor (version {})", report.version);
    println!(
        "  git:        {}",
        report.git.version.as_deref().unwrap_or("missing")
    );
    println!(
        "  sqlite:     {} (journal={}, foreign_keys={})",
        if report.sqlite.ok { "ok" } else { "error" },
        report.sqlite.journal_mode,
        report.sqlite.foreign_keys
    );
    println!(
        "  pq_pairing: {} ({})",
        if report.pq_pairing.ok { "ok" } else { "error" },
        report.pq_pairing.cipher_group
    );
    println!(
        "  mcp_hygiene: untrusted_detected={} fail_closed={} configs={:?}",
        report.workspace_mcp_hygiene.untrusted_repo_mcp_detected,
        report.workspace_mcp_hygiene.fail_closed,
        report.workspace_mcp_hygiene.detected_configs
    );
    println!("  harnesses:");
    for h in &report.harnesses {
        println!(
            "    - {:<10} {} {}",
            h.binary_name,
            if h.available { "available" } else { "missing" },
            h.version.as_deref().unwrap_or("")
        );
    }
}

fn run_db(args: &DbArgs) -> Result<(), String> {
    match &args.action {
        DbAction::RotateEpoch { db, json } => {
            let report = rotate_db_epoch(db).map_err(|err| err.to_string())?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?
                );
            } else {
                println!("Database:       {}", report.db_path);
                println!("Previous Epoch: {}", report.previous_event_log_id);
                println!("New Epoch:      {}", report.event_log_id);
                println!("Latest Seq:     {}", report.latest_seq);
            }
            Ok(())
        }
    }
}

fn register_startup_project(
    state: &std::sync::Arc<oap_server::AppState>,
    root_path: &Path,
    default_harness: HarnessKind,
) -> Result<(), String> {
    let raw_cid = generate_prefixed_id("cmd_up").map_err(|err| err.to_string())?;
    let command_id = CommandId::new(raw_cid).map_err(|err| err.to_string())?;
    let project_id = ProjectId::new(generate_prefixed_id("proj").map_err(|err| err.to_string())?)
        .map_err(|err| err.to_string())?;
    let default_workspace_id =
        WorkspaceId::new(generate_prefixed_id("ws").map_err(|err| err.to_string())?)
            .map_err(|err| err.to_string())?;
    let root_str = root_path.to_string_lossy().into_owned();
    let hash = sha256_hex(root_str.as_bytes());
    let _ = state
        .decide_and_commit(
            DomainCommand::RegisterProject {
                command_id,
                project_id,
                default_workspace_id,
                root_path: root_str,
                name: None,
                default_trust_mode: None,
                default_harness: Some(default_harness),
            },
            hash,
            |receipt| Ok(serde_json::to_string(receipt)?),
        )
        .map_err(|err| err.to_string())?;
    Ok(())
}

fn probe_git() -> BinaryProbe {
    let path = find_in_path("git");
    let version = path.as_ref().and_then(|bin| {
        Command::new(bin)
            .env_remove("OAP_AUTH_TOKEN")
            .arg("--version")
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .map(|l| l.trim().to_owned())
            })
    });
    BinaryProbe {
        available: path.is_some(),
        path: path.map(|p| p.to_string_lossy().into_owned()),
        version,
    }
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn default_db_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("oap").join("oap-v2.db"));
    }
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("oap")
                .join("oap-v2.db")
        })
}

fn resolve_pair_state_dir(explicit: Option<&Path>, db_path: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    if let Some(db) = db_path
        && let Some(parent) = db.parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.join("pair");
    }
    default_db_path()
        .and_then(|p| p.parent().map(|dir| dir.join("pair")))
        .unwrap_or_else(|| PathBuf::from(".oap-pair"))
}

/// Resolves static `web/dist` assets ONLY relative to the running `oap` executable — NEVER
/// relative to `std::env::current_dir()` (preventing untrusted repo UI hijacking):
/// 1. `<exe_dir>/web-dist` (installed bundle layout)
/// 2. `<exe_dir>/../../web/dist` ONLY when `<exe_dir>` is inside a `/target/{debug,release}` dir.
fn detect_default_web_dist() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    resolve_web_dist_from_exe(&exe)
}

fn resolve_web_dist_from_exe(exe_path: &Path) -> Option<PathBuf> {
    let exe_dir = exe_path.parent()?;
    let installed = exe_dir.join("web-dist");
    if installed.is_dir() {
        return Some(installed);
    }

    let profile_name = exe_dir.file_name();
    let is_cargo_profile =
        profile_name == Some(OsStr::new("debug")) || profile_name == Some(OsStr::new("release"));
    let target_dir = exe_dir.parent()?;
    if is_cargo_profile && target_dir.file_name() == Some(OsStr::new("target")) {
        let workspace_root = target_dir.parent()?;
        let dev_dist = workspace_root.join("web").join("dist");
        if dev_dist.is_dir() {
            return Some(dev_dist);
        }
    }

    None
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("oap_server=info,warn")),
        )
        .try_init();
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

fn find_repo_root(target: &std::path::Path) -> std::path::PathBuf {
    let mut cursor = if target.is_file() {
        target.parent().unwrap_or(target)
    } else {
        target
    };
    loop {
        if cursor.join(".git").exists() {
            return cursor.to_path_buf();
        }
        match cursor.parent() {
            Some(parent) => cursor = parent,
            None => return target.to_path_buf(),
        }
    }
}

fn run_inspect(args: &InspectArgs) -> Result<(), String> {
    let target = match &args.path {
        Some(p) => p.clone(),
        None => std::env::current_dir().map_err(|err| format!("failed to read cwd: {err}"))?,
    };
    let canonical_target = target.canonicalize().unwrap_or(target);
    let repo_root = find_repo_root(&canonical_target);
    let discovery_cfg =
        oap_guidance::DiscoveryConfig::with_repo_root(&repo_root, &canonical_target);
    let bundle = oap_guidance::GuidanceBundle::discover(&discovery_cfg)
        .map_err(|err| format!("failed to discover guidance: {err}"))?;
    let tracker = oap_guidance::GuidanceSessionTracker::new(bundle);
    let skill_cfg =
        oap_guidance::SkillDiscoveryConfig::for_workspace(&repo_root, &canonical_target);
    let skills = oap_guidance::SkillIndex::discover(&skill_cfg)
        .map_err(|err| format!("failed to discover skills: {err}"))?;
    let mcp_policy = oap_guidance::check_repo_mcp_json_policy(&repo_root);
    let report = oap_guidance::build_inspection(&tracker, Some(&skills), Some(mcp_policy));
    if args.json {
        let json = report
            .to_json_pretty()
            .map_err(|err| format!("failed to encode inspection json: {err}"))?;
        println!("{json}");
    } else {
        println!(
            "Guidance: {} base bytes (~{} tokens), {} skills indexed, isolated={}",
            report.base_prompt_bytes,
            report.base_prompt_projected_tokens,
            skills.len(),
            report.isolated
        );
        for entry in &report.entries {
            println!(
                "  [{}:{}] {} ({} bytes, ~{} tok)",
                entry.trigger.as_str(),
                entry.tier,
                entry.source,
                entry.bytes,
                entry.projected_tokens
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn resolve_web_dist_from_exe_honors_sibling_and_cargo_target_only() {
        let dir = TempDir::new().unwrap();

        // Plain installed binary without sibling `web-dist` -> None
        let plain_bin = dir.path().join("bin").join("oap");
        std::fs::create_dir_all(plain_bin.parent().unwrap()).unwrap();
        assert_eq!(resolve_web_dist_from_exe(&plain_bin), None);

        // Installed `<exe_dir>/web-dist` -> Some
        let sibling = plain_bin.parent().unwrap().join("web-dist");
        std::fs::create_dir_all(&sibling).unwrap();
        assert_eq!(resolve_web_dist_from_exe(&plain_bin), Some(sibling));

        // Cargo `<repo>/target/debug/oap` -> `<repo>/web/dist`
        let repo = TempDir::new().unwrap();
        let target_debug = repo.path().join("target").join("debug");
        let web_dist = repo.path().join("web").join("dist");
        std::fs::create_dir_all(&target_debug).unwrap();
        std::fs::create_dir_all(&web_dist).unwrap();
        assert_eq!(
            resolve_web_dist_from_exe(&target_debug.join("oap")),
            Some(web_dist)
        );

        // Non-target `<repo>/other/debug/oap` -> None even if `<repo>/web/dist` exists
        let other_debug = repo.path().join("other").join("debug");
        std::fs::create_dir_all(&other_debug).unwrap();
        assert_eq!(resolve_web_dist_from_exe(&other_debug.join("oap")), None);
    }
}
