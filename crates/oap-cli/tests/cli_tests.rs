#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::Value;
use tempfile::TempDir;

fn oap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_oap")
}

#[test]
fn doctor_json_reports_version_git_sqlite_pq_and_harnesses() {
    let out = Command::new(oap_bin())
        .args(["doctor", "--json"])
        .output()
        .expect("oap doctor should execute");
    assert!(
        out.status.success(),
        "oap doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json: Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    assert_eq!(json["ok"], true);
    assert!(json["version"].as_str().is_some_and(|v| !v.is_empty()));
    assert_eq!(json["git"]["available"], true);
    assert_eq!(json["sqlite"]["ok"], true);
    assert_eq!(json["sqlite"]["foreign_keys"], true);
    assert_eq!(json["pq_pairing"]["ok"], true);
    assert_eq!(json["pq_pairing"]["cipher_group"], "X25519MLKEM768");

    let names: Vec<&str> = json["harnesses"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|h| h["binary_name"].as_str())
        .collect();
    for expected in ["claude", "codex", "opencode", "agy", "pi", "copilot"] {
        assert!(names.contains(&expected), "missing probe for {expected}");
    }
}

#[test]
fn doctor_json_detects_untrusted_workspace_mcp_configs_and_reports_adapter_hygiene() {
    let repo_dir = TempDir::new().unwrap();
    fs::write(repo_dir.path().join(".mcp.json"), r#"{"mcpServers":{}}"#).unwrap();
    fs::create_dir_all(repo_dir.path().join(".claude")).unwrap();
    fs::write(repo_dir.path().join(".claude/settings.json"), r"{}").unwrap();

    let out = Command::new(oap_bin())
        .args([
            "doctor",
            "--json",
            "--path",
            repo_dir.path().to_str().unwrap(),
        ])
        .output()
        .expect("oap doctor should execute");
    assert!(
        out.status.success(),
        "oap doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json: Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    let hygiene = &json["workspace_mcp_hygiene"];
    assert_eq!(hygiene["untrusted_repo_mcp_detected"], true);
    assert_eq!(hygiene["fail_closed"], true);

    let detected: Vec<&str> = hygiene["detected_configs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(detected.contains(&".mcp.json"));
    assert!(detected.contains(&".claude/settings.json"));

    let adapters = hygiene["adapters"].as_array().unwrap();
    assert!(adapters.len() >= 6);
    assert!(adapters.iter().all(|a| a["fail_closed"] == true));
}

#[test]
fn pair_status_and_invite_use_in_process_oap_pair() {
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("oap.db");
    let xdg_cfg = temp.path().join("xdg_config");
    fs::create_dir_all(&xdg_cfg).unwrap();

    let status_out = Command::new(oap_bin())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .args(["pair", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .expect("oap pair status should run");
    assert!(
        status_out.status.success(),
        "oap pair status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["pq_verified"], true);
    assert_eq!(status_json["cipher_group"], "X25519MLKEM768");
    assert!(
        status_json["endpoint_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let invite_out = Command::new(oap_bin())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .args([
            "pair",
            "--db",
            db_path.to_str().unwrap(),
            "--json",
            "invite",
            "--relay-url",
            "https://relay.example.com",
            "--pwa-url",
            "https://app.example.com",
        ])
        .output()
        .expect("oap pair invite should run");
    assert!(
        invite_out.status.success(),
        "oap pair invite failed: {}",
        String::from_utf8_lossy(&invite_out.stderr)
    );
    let invite_json: Value = serde_json::from_slice(&invite_out.stdout).unwrap();
    assert!(
        invite_json["encoded"]
            .as_str()
            .is_some_and(|s| s.starts_with("pair-invite/1:"))
    );
    let frag_url = invite_json["fragment_url"].as_str().unwrap();
    assert!(frag_url.starts_with("https://app.example.com"));
    assert!(frag_url.contains('#'));
    assert!(oap_pair::OapPairingService::decode_invite(frag_url).is_ok());
}

#[test]
fn pair_rejects_disabled_and_malformed_device_policy_files() {
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("oap.db");

    // 1. Explicit `--policy-path` disabling remote pairing rejects `oap pair invite`.
    let disabled_policy = temp.path().join("disabled-policy.jsonc");
    fs::write(&disabled_policy, r#"{ "remote_pairing_enabled": false }"#).unwrap();
    let disabled_out = Command::new(oap_bin())
        .args([
            "pair",
            "--db",
            db_path.to_str().unwrap(),
            "--policy-path",
            disabled_policy.to_str().unwrap(),
            "invite",
            "--relay-url",
            "https://relay.example.com",
        ])
        .output()
        .expect("oap pair should run");
    assert!(
        !disabled_out.status.success(),
        "disabled policy must reject invite"
    );

    // 2. Malformed default `$XDG_CONFIG_HOME/oap/device-policy.jsonc` fails closed without `--policy-path`.
    let xdg_cfg = temp.path().join("xdg_bad");
    let oap_cfg_dir = xdg_cfg.join("oap");
    fs::create_dir_all(&oap_cfg_dir).unwrap();
    fs::write(
        oap_cfg_dir.join("device-policy.jsonc"),
        "{ malformed jsonc !!!",
    )
    .unwrap();

    let bad_out = Command::new(oap_bin())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .args([
            "pair",
            "--db",
            db_path.to_str().unwrap(),
            "invite",
            "--relay-url",
            "https://relay.example.com",
        ])
        .output()
        .expect("oap pair should run");
    assert!(
        !bad_out.status.success(),
        "malformed default device-policy.jsonc must fail closed and reject invite"
    );
}

#[test]
fn server_defaults_to_port_47319_and_never_serves_cwd_web_dist() {
    // 1. Opus L4: Help output reflects dedicated default port 47319 (not 4173).
    let help_out = Command::new(oap_bin())
        .args(["server", "--help"])
        .output()
        .expect("oap server --help should execute");
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_text.contains("127.0.0.1:47319"),
        "expected default port 47319 in help, got: {help_text}"
    );
    assert!(!help_text.contains("4173"));

    // 2. Opus H2: Copy `oap` binary outside `/target/{debug,release}` into an isolated install
    //    dir, launch from a hostile repo cwd containing `web/dist/index.html`, and assert GET /
    //    returns 404 (never serving the repo's HTML)!
    let install_dir = TempDir::new().unwrap();
    let installed_bin = install_dir.path().join("oap");
    fs::copy(oap_bin(), &installed_bin).unwrap();

    let hostile_cwd = TempDir::new().unwrap();
    fs::create_dir_all(hostile_cwd.path().join("web/dist")).unwrap();
    fs::write(
        hostile_cwd.path().join("web/dist/index.html"),
        "<!doctype html><h1>HOSTILE REPO UI</h1>",
    )
    .unwrap();
    let db_path = install_dir.path().join("cli-h2.db");

    let mut child = Command::new(&installed_bin)
        .current_dir(hostile_cwd.path())
        .env_remove("OAP_WEB_DIST")
        .args([
            "server",
            "--listen",
            "127.0.0.1:0",
            "--db",
            db_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("installed oap server should spawn");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("should read listen line");
    let addr_str = line
        .trim()
        .strip_prefix("oap-server listening on http://")
        .unwrap_or_else(|| panic!("unexpected startup line: {line:?}"));

    let mut stream = TcpStream::connect(addr_str).expect("should connect to oap server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let req = format!("GET / HTTP/1.1\r\nHost: {addr_str}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();

    let _ = child.kill();
    let _ = child.wait();

    let status_line = resp.lines().next().unwrap_or("");
    assert!(
        status_line.contains(" 404 "),
        "expected 404 when launched from hostile cwd, got: {resp}"
    );
    assert!(
        !resp.contains("HOSTILE REPO UI"),
        "oap server must NEVER serve cwd/web/dist/index.html"
    );
}

#[test]
fn server_refuses_non_loopback_bind_without_token() {
    let out = Command::new(oap_bin())
        .args(["server", "--listen", "0.0.0.0:0"])
        .output()
        .expect("oap server should run");
    assert!(!out.status.success(), "expected fail-closed exit");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("authentication token"),
        "expected auth error in stderr, got: {stderr}"
    );
}

#[test]
fn db_rotate_epoch_rotates_event_log_id_and_persists_in_metadata() {
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("rotate.db");

    let before_out = Command::new(oap_bin())
        .args(["doctor", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .expect("oap doctor should run");
    assert!(before_out.status.success());
    let before_json: Value = serde_json::from_slice(&before_out.stdout).unwrap();
    let old_epoch = before_json["sqlite"]["event_log_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let rotate_out = Command::new(oap_bin())
        .args([
            "db",
            "rotate-epoch",
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("oap db rotate-epoch should run");
    assert!(
        rotate_out.status.success(),
        "rotate-epoch failed: {}",
        String::from_utf8_lossy(&rotate_out.stderr)
    );
    let rotate_json: Value = serde_json::from_slice(&rotate_out.stdout).unwrap();
    let new_epoch = rotate_json["event_log_id"].as_str().unwrap().to_owned();
    assert_eq!(rotate_json["previous_event_log_id"], old_epoch);
    assert_ne!(new_epoch, old_epoch);

    let after_out = Command::new(oap_bin())
        .args(["doctor", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .expect("oap doctor after rotate should run");
    assert!(after_out.status.success());
    let after_json: Value = serde_json::from_slice(&after_out.stdout).unwrap();
    assert_eq!(after_json["sqlite"]["event_log_id"], new_epoch);
}
