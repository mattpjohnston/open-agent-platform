//! Single static `oap` CLI (`oap up`, `oap server`, `oap tui`, `oap export`, `oap find`,
//! `oap restack`, `oap import`, `oap pair`, `oap paths`, `oap doctor`, `oap inspect`, `oap db`).

mod export;

use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use oap_domain::{CommandId, DomainCommand, HarnessKind, ProjectId, WorkspaceId};
use oap_server::state::{generate_prefixed_id, sha256_hex};
use oap_server::{
    ForeignSessionFormat, ImportSessionRequest, OapPaths, OapServer, RestackGroup, RestackOptions,
    ScanOutcome, SecretBackstop, ServerConfig, build_scrubbed_snippet,
    build_workspace_guidance_configs, check_sqlite_health, find_repo_root,
    import_session_into_store, probe_installed_harnesses, restack_commits, rotate_db_epoch,
    scan_untrusted_workspace_configs, validate_restack_plan,
};
use oap_store::{CommitRequest, EventSink, FindSessionQuery, SqliteEventStore};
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
    /// Post-quantum remote pairing status (scheduled for Stage 3).
    Pair(PairArgs),
    /// Report every config, data, state, cache, guidance, and skill path used by `oap`.
    Paths(PathsArgs),
    /// Check Rust binary, Git, installed agent CLIs, and SQLite WAL/FTS5 health (PQ pairing skipped until Stage 3).
    Doctor(DoctorArgs),
    /// Inspect discovered `AGENTS.md` guidance, `SKILL.md` index, and `.mcp.json` policy.
    Inspect(InspectArgs),
    /// Search durable thread memory via FTS5 and structured filters.
    Find(FindArgs),
    /// Reorganize a linear commit range with host-verified byte-equal tree equality.
    Restack(RestackArgs),
    /// Import a foreign CLI JSONL session rollout as a secret-scrubbed thread record.
    Import(ImportArgs),
    /// Database maintenance commands (epoch rotation after backup restore).
    Db(DbArgs),
}

#[derive(Debug, Args)]
struct FindArgs {
    /// Keyword query and optional `project:`, `repo:`, `commit:`, `pr:`, `after:` filters.
    query: Option<String>,
    /// SQLite WAL database path (defaults to XDG data dir).
    #[arg(long)]
    db: Option<PathBuf>,
    /// Filter by project ID or display name.
    #[arg(long)]
    project: Option<String>,
    /// Filter by registered repository root basename.
    #[arg(long)]
    repo: Option<String>,
    /// Filter by full or abbreviated Git commit SHA.
    #[arg(long)]
    commit: Option<String>,
    /// Filter by pull request number.
    #[arg(long)]
    pr: Option<u32>,
    /// Filter by lower-bound timestamp (Unix milliseconds or UTC `YYYY-MM-DD`).
    #[arg(long)]
    after: Option<String>,
    /// Filter by exact repository-relative file path.
    #[arg(long)]
    file: Option<String>,
    /// Maximum number of hits returned.
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RestackArgs {
    /// Workspace or repository path (defaults to current directory).
    #[arg(long)]
    path: Option<PathBuf>,
    /// Base ref or commit SHA bounding the linear range `base_ref..HEAD`.
    #[arg(long)]
    base_ref: String,
    /// Commit group spec formatted as `<message>=<sha1>,<sha2>` (repeat for each group).
    #[arg(long = "group", required = true)]
    groups: Vec<String>,
    /// Optional expected `HEAD` commit SHA for compare-and-swap verification.
    #[arg(long)]
    expected_head: Option<String>,
    /// Validate the restack plan read-only without advancing `HEAD`.
    #[arg(long)]
    dry_check: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ImportFormatArg {
    Auto,
    Claude,
    Codex,
    Pi,
}

impl ImportFormatArg {
    fn to_harness_format(self) -> Option<ForeignSessionFormat> {
        match self {
            Self::Auto => None,
            Self::Claude => Some(ForeignSessionFormat::Claude),
            Self::Codex => Some(ForeignSessionFormat::Codex),
            Self::Pi => Some(ForeignSessionFormat::Pi),
        }
    }
}

#[derive(Debug, Args)]
struct ImportArgs {
    /// Path to a foreign CLI JSONL session rollout file.
    file: PathBuf,
    /// Rollout format (`auto`, `claude`, `codex`, or `pi`).
    #[arg(long, value_enum, default_value_t = ImportFormatArg::Auto)]
    format: ImportFormatArg,
    /// SQLite WAL database path (defaults to XDG data dir).
    #[arg(long)]
    db: Option<PathBuf>,
    /// Target workspace ID (`ws_...`) or project directory path.
    #[arg(long)]
    workspace: Option<String>,
    /// Optional title override (scrubbed before persistence).
    #[arg(long)]
    title: Option<String>,
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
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
    /// Default harness backend (when omitted, auto-selects first installed CLI: claude -> codex -> opencode -> agy -> pi, falling back to mock with a warning).
    #[arg(long, value_enum)]
    harness: Option<HarnessArg>,
    /// Do not automatically open the cockpit URL in a browser on interactive startup.
    #[arg(long)]
    no_open: bool,
    /// Append `OAP-Thread-ID` trailers to commits created by `git.commit` (disabled by default).
    #[arg(long)]
    thread_trailer: bool,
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
    /// Append `OAP-Thread-ID` trailers to commits created by `git.commit` (disabled by default).
    #[arg(long)]
    thread_trailer: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ScopeArg {
    Viewer,
    Operator,
    Worker,
}

#[derive(Debug, Args)]
struct PairArgs {
    /// Unused until Stage 3 (`oap-pair` is excluded from Stage 1 builds).
    #[arg(long)]
    db: Option<PathBuf>,
    /// Unused until Stage 3 (`oap-pair` is excluded from Stage 1 builds).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Unused until Stage 3 (`oap-pair` is excluded from Stage 1 builds).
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
    /// Report Stage 3 deferred status for post-quantum remote pairing.
    Status,
    /// Deferred to Stage 3; exits non-zero in Stage 1.
    Invite {
        /// Relay URL (unused until Stage 3).
        #[arg(long, default_value = "https://relay.oap.local")]
        relay_url: String,
        /// Least-privilege OAP grant scope (unused until Stage 3).
        #[arg(long, value_enum, default_value_t = ScopeArg::Operator)]
        scope: ScopeArg,
        /// Invite expiration TTL in seconds (unused until Stage 3).
        #[arg(long, default_value_t = 300)]
        ttl_secs: u64,
        /// Optional PWA base URL (unused until Stage 3).
        #[arg(long)]
        pwa_url: Option<String>,
        /// Optional human-readable host label (unused until Stage 3).
        #[arg(long)]
        label: Option<String>,
        /// Render ANSI QR code (unused until Stage 3).
        #[arg(long)]
        qr: bool,
    },
    /// Deferred to Stage 3; exits non-zero in Stage 1.
    Peers,
    /// Deferred to Stage 3; exits non-zero in Stage 1.
    Revoke {
        /// Peer Ed25519 `EndpointId` string (unused until Stage 3).
        endpoint_id: String,
    },
}

#[derive(Debug, Args)]
struct PathsArgs {
    /// Emit structured JSON output.
    #[arg(long)]
    json: bool,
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
    read_only_probe: bool,
    journal_mode: String,
    foreign_keys: bool,
    synchronous: Option<String>,
    event_log_id: Option<String>,
    latest_seq: Option<u64>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct PqReport {
    ok: Option<bool>,
    enabled: bool,
    status: &'static str,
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
        Commands::Paths(args) => run_paths(&args),
        Commands::Doctor(args) => run_doctor(&args),
        Commands::Inspect(args) => run_inspect(&args),
        Commands::Find(args) => run_find(&args),
        Commands::Restack(args) => run_restack(&args),
        Commands::Import(args) => run_import(&args),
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

    let (default_harness, default_harness_id, fell_back_to_mock) =
        resolve_default_up_harness(args.harness);
    if fell_back_to_mock {
        eprintln!(
            "warning: no installed agent CLI found (checked claude, codex, opencode, agy, pi); falling back to mock harness"
        );
    }

    let config = ServerConfig {
        listen_addr: args.listen,
        db_path,
        web_dist_dir: web_dist,
        auth_token: args.token,
        default_harness,
        thread_trailer_enabled: args.thread_trailer,
        ..ServerConfig::default()
    };

    let running = OapServer::start(config)
        .await
        .map_err(|err| err.to_string())?;

    // Auto-register the launched folder + default local_dir workspace idempotently.
    register_startup_project(
        &running.state(),
        &canonical_project,
        default_harness,
        default_harness_id.clone(),
    )?;

    let addr = running.local_addr();
    let display_host = if addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
        "127.0.0.1".to_owned()
    } else {
        addr.ip().to_string()
    };
    let cockpit_url = format!("http://{display_host}:{}", addr.port());
    println!("OAP v2 cockpit listening on {cockpit_url}");
    if !addr.ip().is_loopback()
        && let Some(ts_ip) = detect_tailscale_ipv4()
    {
        println!("Tailscale hint: http://{ts_ip}:{}", addr.port());
    }
    println!(
        "Harness: {}",
        default_harness_id.as_deref().unwrap_or("mock")
    );
    println!("Project: {}", canonical_project.display());
    println!("Press Ctrl+C to stop.");

    let ci_set = std::env::var_os("CI").is_some_and(|v| !v.is_empty());
    if !args.no_open && !ci_set {
        try_open_browser(&cockpit_url);
    }

    wait_for_shutdown_signal().await;
    running.shutdown().await;
    Ok(())
}

fn resolve_default_up_harness(explicit: Option<HarnessArg>) -> (HarnessKind, Option<String>, bool) {
    if let Some(arg) = explicit {
        let kind: HarnessKind = arg.into();
        let id = match arg {
            HarnessArg::Claude => Some("claude".to_owned()),
            HarnessArg::Codex => Some("codex".to_owned()),
            HarnessArg::Pi => Some("pi".to_owned()),
            HarnessArg::Mock => Some("mock".to_owned()),
            HarnessArg::Acp => None,
        };
        return (kind, id, false);
    }
    for (binary, kind) in [
        ("claude", HarnessKind::Claude),
        ("codex", HarnessKind::Codex),
        ("opencode", HarnessKind::Acp),
        ("agy", HarnessKind::Acp),
        ("pi", HarnessKind::Pi),
    ] {
        if find_in_path(binary).is_some() {
            return (kind, Some(binary.to_owned()), false);
        }
    }
    (HarnessKind::Mock, Some("mock".to_owned()), true)
}

fn detect_tailscale_ipv4() -> Option<String> {
    let ts_bin = find_in_path("tailscale")?;
    let out = Command::new(ts_bin)
        .args(["ip", "-4"])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToOwned::to_owned)
}

fn try_open_browser(url: &str) {
    use std::process::Stdio;
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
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
        thread_trailer_enabled: args.thread_trailer,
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
    const DEFERRED_MSG: &str = "post-quantum pairing (oap-pair) is scheduled for Stage 3; use Tailscale or LAN with --token in Stage 1";
    let _ = (&args.db, &args.state_dir, &args.policy_path);

    match args.action.unwrap_or(PairAction::Status) {
        PairAction::Status => {
            if args.json {
                let status = serde_json::json!({
                    "enabled": false,
                    "status": "deferred_stage3",
                    "pq_verified": false,
                    "cipher_group": "X25519MLKEM768",
                    "message": "Post-quantum relay pairing (oap-pair) is scheduled for Stage 3; use Tailscale or LAN with --token in Stage 1.",
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status).map_err(|err| err.to_string())?
                );
            } else {
                println!("Post-Quantum:   deferred_stage3 (X25519MLKEM768)");
                println!("Remote Pairing: disabled ({DEFERRED_MSG})");
            }
            Ok(())
        }
        PairAction::Invite {
            relay_url,
            scope,
            ttl_secs,
            pwa_url,
            label,
            qr,
        } => {
            let _ = (relay_url, scope, ttl_secs, pwa_url, label, qr);
            Err(DEFERRED_MSG.to_owned())
        }
        PairAction::Peers => Err(DEFERRED_MSG.to_owned()),
        PairAction::Revoke { endpoint_id } => {
            let _ = endpoint_id;
            Err(DEFERRED_MSG.to_owned())
        }
    }
}

fn run_doctor(args: &DoctorArgs) -> Result<(), String> {
    let git = probe_git();
    let attempted_read_only_probe = args.db.as_deref().is_some_and(Path::exists);
    let sqlite = match check_sqlite_health(args.db.as_deref()) {
        Ok(rep) => SqliteReport {
            ok: rep.ok,
            read_only_probe: rep.read_only_probe,
            journal_mode: rep.journal_mode,
            foreign_keys: rep.foreign_keys,
            synchronous: rep.synchronous,
            event_log_id: Some(rep.event_log_id),
            latest_seq: Some(rep.latest_seq),
            error: None,
        },
        Err(err) => SqliteReport {
            ok: false,
            read_only_probe: attempted_read_only_probe,
            journal_mode: String::new(),
            foreign_keys: false,
            synchronous: None,
            event_log_id: None,
            latest_seq: None,
            error: Some(err.to_string()),
        },
    };

    let pq_pairing = PqReport {
        ok: None,
        enabled: false,
        status: "skipped_deferred_stage3",
        cipher_group: "X25519MLKEM768",
        error: None,
    };

    let harnesses = probe_installed_harnesses();
    let workspace_mcp_hygiene = build_mcp_hygiene_report(args.path.as_deref(), &harnesses);
    let ok = git.available && sqlite.ok;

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
                HarnessKind::Claude => (
                    "vault-sandbox: --bare --strict-mcp-config; native-local: stock-config (digest-gated)",
                    true,
                    true,
                ),
                HarnessKind::Codex => (
                    "vault-sandbox: --disable hooks --disable plugins -c mcp_servers={}; native-local: stock-config (digest-gated)",
                    true,
                    true,
                ),
                HarnessKind::Pi => (
                    "vault-sandbox: --no-extensions --no-mcp; native-local: stock-config (digest-gated)",
                    true,
                    true,
                ),
                HarnessKind::Acp => (
                    "vault-sandbox: isolated-xdg-config-data; native-local: stock-config (digest-gated)",
                    true,
                    true,
                ),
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
    if let Some(err) = report.sqlite.error.as_deref() {
        let mode = if report.sqlite.read_only_probe {
            "read_only"
        } else {
            "initialized"
        };
        println!("  sqlite:     error (probe={mode}, {err})");
    } else if report.sqlite.read_only_probe {
        println!(
            "  sqlite:     {} (probe=read_only, journal={}, connection_foreign_keys={})",
            if report.sqlite.ok { "ok" } else { "error" },
            report.sqlite.journal_mode,
            report.sqlite.foreign_keys
        );
    } else {
        println!(
            "  sqlite:     {} (probe=initialized, journal={}, connection_foreign_keys={}, connection_synchronous={})",
            if report.sqlite.ok { "ok" } else { "error" },
            report.sqlite.journal_mode,
            report.sqlite.foreign_keys,
            report.sqlite.synchronous.as_deref().unwrap_or("unknown")
        );
    }
    if report.pq_pairing.enabled {
        let state = match report.pq_pairing.ok {
            Some(true) => "ok",
            Some(false) => "error",
            None => "skipped",
        };
        println!(
            "  pq_pairing: {} ({})",
            state, report.pq_pairing.cipher_group
        );
    } else {
        println!(
            "  pq_pairing: skipped ({}, {})",
            report.pq_pairing.status, report.pq_pairing.cipher_group
        );
    }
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
    harness_id: Option<String>,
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
                harness_id,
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
    OapPaths::resolve().db_path
}

fn format_opt_path(path: Option<&Path>) -> String {
    path.map_or_else(
        || "(unresolved)".to_owned(),
        |p| p.to_string_lossy().into_owned(),
    )
}

fn format_path_list(paths: &[PathBuf]) -> String {
    if paths.is_empty() {
        "(none)".to_owned()
    } else {
        paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn run_paths(args: &PathsArgs) -> Result<(), String> {
    let paths = OapPaths::resolve();
    if args.json {
        let json = serde_json::to_string_pretty(&paths)
            .map_err(|err| format!("failed to encode paths json: {err}"))?;
        println!("{json}");
    } else {
        println!(
            "config_dir:            {}",
            format_opt_path(paths.config_dir.as_deref())
        );
        println!(
            "data_dir:              {}",
            format_opt_path(paths.data_dir.as_deref())
        );
        println!(
            "state_dir:             {}",
            format_opt_path(paths.state_dir.as_deref())
        );
        println!(
            "cache_dir:             {}",
            format_opt_path(paths.cache_dir.as_deref())
        );
        println!(
            "db_path:               {}",
            format_opt_path(paths.db_path.as_deref())
        );
        println!(
            "harnesses_config_path: {}",
            format_opt_path(paths.harnesses_config_path.as_deref())
        );
        println!(
            "device_policy_path:    {}",
            format_opt_path(paths.device_policy_path.as_deref())
        );
        println!(
            "system_config_dirs:    {}",
            format_path_list(&paths.system_config_dirs)
        );
        println!(
            "guidance_dirs.system:  {}",
            format_path_list(&paths.guidance_dirs.system)
        );
        println!(
            "guidance_dirs.user:    {}",
            format_path_list(&paths.guidance_dirs.user)
        );
        println!(
            "skill_dirs.system:     {}",
            format_path_list(&paths.skill_dirs.system)
        );
        println!(
            "skill_dirs.user:       {}",
            format_path_list(&paths.skill_dirs.user)
        );
    }
    Ok(())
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

fn run_inspect(args: &InspectArgs) -> Result<(), String> {
    let target = match &args.path {
        Some(p) => p.clone(),
        None => std::env::current_dir().map_err(|err| format!("failed to read cwd: {err}"))?,
    };
    let canonical_target = target.canonicalize().unwrap_or(target);
    let repo_root = find_repo_root(&canonical_target);
    let paths = OapPaths::resolve();
    let (discovery_cfg, skill_cfg) =
        build_workspace_guidance_configs(&paths, &repo_root, &canonical_target);
    let bundle = oap_guidance::GuidanceBundle::discover(&discovery_cfg)
        .map_err(|err| format!("failed to discover guidance: {err}"))?;
    let tracker = oap_guidance::GuidanceSessionTracker::new(bundle);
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
                strip_terminal_controls(&entry.source),
                entry.bytes,
                entry.projected_tokens
            );
        }
        for skipped in &report.skipped {
            let reason = serde_json::to_value(skipped.reason)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "unknown".to_owned());
            println!(
                "  [skipped:{reason}] {}",
                strip_terminal_controls(&skipped.source)
            );
        }
    }
    Ok(())
}

/// Maximum rollout file size read by `oap import` (`16 MiB`).
const MAX_CLI_IMPORT_BYTES: u64 = 16 * 1024 * 1024;

fn scrub_cli_text(backstop: &SecretBackstop, raw: &str) -> Result<String, String> {
    match backstop.scan(raw, None) {
        ScanOutcome::Clean => Ok(raw.to_owned()),
        ScanOutcome::Redacted { scrubbed, .. } => Ok(scrubbed),
        ScanOutcome::CanaryBlocked { .. } => {
            Err("output blocked by canary security guard".to_owned())
        }
    }
}

fn strip_terminal_controls(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn run_find(args: &FindArgs) -> Result<(), String> {
    let db_path = args
        .db
        .clone()
        .or_else(default_db_path)
        .ok_or_else(|| "unable to determine database path; pass --db <path>".to_owned())?;
    if !db_path.is_file() {
        return Err(format!(
            "database file not found: {} (pass --db <path>)",
            db_path.display()
        ));
    }

    let mut query_text = args.query.clone().unwrap_or_default();
    let after_ms = match args.after.as_deref() {
        Some(raw) => {
            if let Ok(ms) = raw.parse::<u64>() {
                Some(ms)
            } else {
                if !query_text.is_empty() {
                    query_text.push(' ');
                }
                query_text.push_str("after:");
                query_text.push_str(raw);
                None
            }
        }
        None => None,
    };

    let store = SqliteEventStore::open_read_only(&db_path)
        .map_err(|err| format!("failed to open database read-only: {err}"))?;
    let hits = store
        .find_session(&FindSessionQuery {
            query: query_text.clone(),
            project: args.project.clone(),
            repo: args.repo.clone(),
            commit: args.commit.clone(),
            pr: args.pr,
            after_ms,
            file: args.file.clone(),
            limit: Some(args.limit.min(500)),
        })
        .map_err(|err| err.to_string())?;

    let backstop = SecretBackstop::new();
    let mut scrubbed = Vec::with_capacity(hits.len());
    for hit in hits {
        let (full_title, full_body) = store
            .load_thread_search_text(&hit.thread_id)
            .map_err(|err| err.to_string())?;
        // Check canaries and scrub secrets on the full un-truncated title/body BEFORE building
        // any token window or `[match]` highlight markers.
        let title = scrub_cli_text(&backstop, &full_title)?;
        let body = scrub_cli_text(&backstop, &full_body)?;
        let mut matched_paths = Vec::with_capacity(hit.matched_paths.len());
        for p in hit.matched_paths {
            matched_paths.push(scrub_cli_text(&backstop, &p)?);
        }
        let snippet = build_scrubbed_snippet(&title, &body, &query_text, &matched_paths, 18);
        scrubbed.push(serde_json::json!({
            "thread_id": hit.thread_id.as_str(),
            "project_id": hit.project_id.as_str(),
            "title": title,
            "snippet": snippet,
            "rank": hit.rank,
            "matched_paths": matched_paths,
            "latest_at_ms": hit.latest_at_ms,
        }));
    }

    if args.json {
        let payload = serde_json::json!({ "hits": scrubbed });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?
        );
    } else if scrubbed.is_empty() {
        println!("No matching threads.");
    } else {
        for hit in scrubbed {
            println!(
                "{}  {}  {}",
                strip_terminal_controls(hit["thread_id"].as_str().unwrap_or("")),
                strip_terminal_controls(hit["title"].as_str().unwrap_or("")),
                strip_terminal_controls(hit["snippet"].as_str().unwrap_or(""))
            );
        }
    }
    Ok(())
}

fn parse_restack_group(spec: &str) -> Result<RestackGroup, String> {
    let (raw_msg, raw_commits) = spec
        .rsplit_once('=')
        .ok_or_else(|| format!("invalid --group '{spec}': expected '<message>=<sha1>,<sha2>'"))?;
    let message = raw_msg.trim();
    if message.is_empty() {
        return Err(format!(
            "invalid --group '{spec}': message must not be empty"
        ));
    }
    let commits: Vec<String> = raw_commits
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if commits.is_empty() {
        return Err(format!(
            "invalid --group '{spec}': provide at least one commit SHA"
        ));
    }
    Ok(RestackGroup {
        message: message.to_owned(),
        commits,
        preserve_original_message: false,
    })
}

fn run_restack(args: &RestackArgs) -> Result<(), String> {
    let target = match &args.path {
        Some(p) => p.clone(),
        None => std::env::current_dir().map_err(|err| format!("failed to read cwd: {err}"))?,
    };
    let mut groups = Vec::with_capacity(args.groups.len());
    for spec in &args.groups {
        groups.push(parse_restack_group(spec)?);
    }
    let opts = RestackOptions {
        base_ref: args.base_ref.clone(),
        expected_head: args.expected_head.clone(),
        expected_branch: None,
        groups,
    };

    if args.dry_check {
        let plan = validate_restack_plan(&target, &opts).map_err(|err| err.to_string())?;
        let payload = serde_json::json!({
            "dry_check": true,
            "ok": true,
            "base_sha": plan.base_sha,
            "head_sha": plan.head_sha,
            "commit_count": plan.commit_count,
            "group_count": plan.group_count,
        });
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?
            );
        } else {
            println!(
                "Restack dry-check ok: {} commits into {} groups (base={}, head={})",
                plan.commit_count, plan.group_count, plan.base_sha, plan.head_sha
            );
        }
        return Ok(());
    }

    let result = restack_commits(&target, &opts).map_err(|err| err.to_string())?;
    let payload = serde_json::json!({
        "dry_check": false,
        "base_sha": result.base_sha,
        "original_head": result.original_head,
        "new_head": result.new_head,
        "tree_sha": result.tree_sha,
        "new_commits": result.new_commits,
    });
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?
        );
    } else {
        println!(
            "Restacked {} -> {} ({} commits, tree={})",
            result.original_head,
            result.new_head,
            result.new_commits.len(),
            result.tree_sha
        );
    }
    Ok(())
}

fn resolve_or_register_import_workspace(
    store: &mut SqliteEventStore,
    workspace_arg: Option<&str>,
    now_ms: u64,
) -> Result<WorkspaceId, String> {
    let snap = store
        .load_snapshot()
        .map_err(|err| format!("failed to load store snapshot: {err}"))?;
    if let Some(raw) = workspace_arg {
        if let Some(ws) = snap.workspaces.iter().find(|w| w.id.as_str() == raw) {
            return Ok(ws.id.clone());
        }
        let candidate = Path::new(raw);
        if candidate.is_dir() {
            let canon = candidate
                .canonicalize()
                .unwrap_or_else(|_| candidate.to_path_buf());
            let canon_str = canon.to_string_lossy().into_owned();
            if let Some(ws) = snap.workspaces.iter().find(|w| {
                let wp = Path::new(&w.path);
                wp.canonicalize().unwrap_or_else(|_| wp.to_path_buf()) == canon
            }) {
                return Ok(ws.id.clone());
            }
            let cmd_id =
                CommandId::new(generate_prefixed_id("cmd_impws").map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let project_id =
                ProjectId::new(generate_prefixed_id("proj").map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let ws_id = WorkspaceId::new(generate_prefixed_id("ws").map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            let domain_snap = store
                .load_domain_snapshot()
                .map_err(|err| format!("failed to load domain snapshot: {err}"))?;
            let decision = oap_domain::Orchestrator::decide(
                &domain_snap,
                DomainCommand::RegisterProject {
                    command_id: cmd_id,
                    project_id,
                    default_workspace_id: ws_id.clone(),
                    root_path: canon_str.clone(),
                    name: None,
                    default_trust_mode: None,
                    default_harness: Some(HarnessKind::Mock),
                    harness_id: None,
                },
                now_ms,
            )
            .map_err(|err| err.to_string())?;
            let resolved_ws_id = match &decision.receipt {
                oap_domain::DecisionReceipt::ProjectRegistered {
                    default_workspace, ..
                } => default_workspace.id.clone(),
                _ => ws_id,
            };
            let response_json =
                serde_json::to_string(&decision.receipt).map_err(|e| e.to_string())?;
            store
                .commit_decision(CommitRequest {
                    decision,
                    payload_sha256: sha256_hex(canon_str.as_bytes()),
                    response_json,
                    now_ms,
                })
                .map_err(|err| format!("failed to register workspace: {err}"))?;
            return Ok(resolved_ws_id);
        }
        return Err(format!(
            "workspace '{raw}' not found in database and is not an existing directory"
        ));
    }

    snap.workspaces
        .iter()
        .find(|w| !w.archived)
        .or_else(|| snap.workspaces.first())
        .map(|w| w.id.clone())
        .ok_or_else(|| "no workspace found in database; pass --workspace <id-or-dir>".to_owned())
}

fn run_import(args: &ImportArgs) -> Result<(), String> {
    let meta = std::fs::metadata(&args.file)
        .map_err(|err| format!("failed to stat {}: {err}", args.file.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "import path is not a regular file: {}",
            args.file.display()
        ));
    }
    if meta.len() > MAX_CLI_IMPORT_BYTES {
        return Err(format!(
            "import file size {} exceeds maximum of {MAX_CLI_IMPORT_BYTES} bytes",
            meta.len()
        ));
    }
    let raw_bytes = std::fs::read(&args.file)
        .map_err(|err| format!("failed to read {}: {err}", args.file.display()))?;
    let db_path = args
        .db
        .clone()
        .or_else(default_db_path)
        .ok_or_else(|| "unable to determine database path; pass --db <path>".to_owned())?;
    let mut store = SqliteEventStore::open_exclusive(&db_path)
        .map_err(|err| format!("failed to open database: {err}"))?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let workspace_id =
        resolve_or_register_import_workspace(&mut store, args.workspace.as_deref(), now_ms)?;
    let cmd_id = CommandId::new(generate_prefixed_id("cmd_imp").map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let payload_sha256 = sha256_hex(&raw_bytes);
    let max_bytes = usize::try_from(MAX_CLI_IMPORT_BYTES).unwrap_or(16 * 1024 * 1024);

    let outcome = import_session_into_store(
        &mut store,
        &SecretBackstop::new(),
        &ImportSessionRequest {
            command_id: cmd_id,
            workspace_id,
            format: args.format.to_harness_format(),
            raw_bytes: &raw_bytes,
            max_bytes,
            title_override: args.title.as_deref(),
            payload_sha256,
            now_ms,
        },
    )
    .map_err(|err| err.message)?;

    let res = outcome.result;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|err| err.to_string())?
        );
    } else {
        let status = if res.already_imported {
            "already imported"
        } else {
            "imported"
        };
        println!(
            "{status}: {} ({} messages, format={:?}, title={})",
            res.thread.id, res.imported_message_count, res.source_format, res.thread.title
        );
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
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

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[test]
    fn parse_restack_group_accepts_message_with_colons_and_equals() {
        let g = parse_restack_group("feat(a::b): set x=1=abc1234,def5678").unwrap();
        assert_eq!(g.message, "feat(a::b): set x=1");
        assert_eq!(g.commits, vec!["abc1234", "def5678"]);
        assert!(parse_restack_group("missing_equals").is_err());
        assert!(parse_restack_group("=abc1234").is_err());
        assert!(parse_restack_group("msg=,,,").is_err());
    }

    #[test]
    fn cli_import_find_and_restack_end_to_end() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "Test"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        std::fs::write(repo.join("base.txt"), "base\n").unwrap();
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-m", "base"]);
        let base_sha = git(&repo, &["rev-parse", "HEAD"]);

        std::fs::write(repo.join("a.txt"), "a\n").unwrap();
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-m", "commit a"]);
        let c1 = git(&repo, &["rev-parse", "HEAD"]);

        std::fs::write(repo.join("b.txt"), "b\n").unwrap();
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-m", "commit b"]);
        let c2 = git(&repo, &["rev-parse", "HEAD"]);
        let tree_before = git(&repo, &["rev-parse", "HEAD^{tree}"]);

        // Dry-check validates cleanly without moving HEAD.
        let dry = validate_restack_plan(
            &repo,
            &RestackOptions {
                base_ref: base_sha.clone(),
                expected_head: Some(c2.clone()),
                expected_branch: None,
                groups: vec![RestackGroup {
                    message: "squashed".to_owned(),
                    commits: vec![c1.clone(), c2.clone()],
                    preserve_original_message: false,
                }],
            },
        )
        .unwrap();
        assert_eq!(dry.commit_count, 2);
        assert_eq!(dry.group_count, 1);
        assert_eq!(git(&repo, &["rev-parse", "HEAD"]), c2);

        // Execute restack via run_restack.
        run_restack(&RestackArgs {
            path: Some(repo.clone()),
            base_ref: base_sha,
            groups: vec![format!("squashed={c1},{c2}")],
            expected_head: Some(c2),
            dry_check: false,
            json: true,
        })
        .unwrap();
        assert_eq!(git(&repo, &["rev-parse", "HEAD^{tree}"]), tree_before);

        // Import a Claude rollout containing a secret and find it safely.
        let db = dir.path().join("oap.db");
        let rollout = dir.path().join("session.jsonl");
        let secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
        let line1 = serde_json::json!({
            "type": "user",
            "sessionId": "sess-cli-1",
            "message": { "role": "user", "content": format!("Check needleword token {secret}") }
        });
        let line2 = serde_json::json!({
            "type": "assistant",
            "message": {
                "role": "assistant",
                "model": "claude-sonnet-4",
                "content": [{ "type": "tool_use", "name": "Write", "input": { "file_path": "src/main.rs" } }, { "type": "text", "text": "Done." }]
            }
        });
        std::fs::write(&rollout, format!("{line1}\n{line2}\n")).unwrap();

        run_import(&ImportArgs {
            file: rollout,
            format: ImportFormatArg::Auto,
            db: Some(db.clone()),
            workspace: Some(repo.to_string_lossy().into_owned()),
            title: Some("CLI imported".to_owned()),
            json: true,
        })
        .unwrap();

        // Confirm raw secret never entered SQLite and search finds the imported thread.
        let store = SqliteEventStore::open_read_only(&db).unwrap();
        let hits = store
            .find_session(&FindSessionQuery {
                query: "needleword".to_owned(),
                file: Some("src/main.rs".to_owned()),
                ..FindSessionQuery::default()
            })
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].snippet.contains(secret));
        let raw_db = std::fs::read(&db).unwrap();
        assert!(!String::from_utf8_lossy(&raw_db).contains(secret));

        run_find(&FindArgs {
            query: Some("needleword".to_owned()),
            db: Some(db),
            project: None,
            repo: None,
            commit: None,
            pr: None,
            after: None,
            file: Some("src/main.rs".to_owned()),
            limit: 10,
            json: true,
        })
        .unwrap();
    }
}
