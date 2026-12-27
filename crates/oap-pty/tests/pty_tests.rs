#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::path::Path;
use std::time::{Duration, Instant};

use oap_domain::{CommandId, CommandOutputStream, ThreadId, TurnId, WorkspaceId};
use oap_pty::{
    CommandOutputChunk, CommandOutputHub, PtyError, PtyManager, PtyOpenRequest, build_pty_command,
};
use tempfile::TempDir;

#[tokio::test]
async fn pty_spawns_sh_echoes_resizes_attaches_and_closes_without_leaking_child() {
    let temp = TempDir::new().unwrap();
    let manager = PtyManager::new();
    let mut rx = manager.subscribe();

    let open_cmd = CommandId::new("cmd_pty_open_1").unwrap();
    let ws_id = WorkspaceId::new("ws_pty").unwrap();
    let req = PtyOpenRequest {
        command_id: Some(open_cmd.clone()),
        workspace_id: ws_id.clone(),
        thread_id: Some(ThreadId::new("thr_pty").unwrap()),
        cwd: temp.path().to_path_buf(),
        cols: 80,
        rows: 24,
        shell: Some("/bin/sh".to_owned()),
    };

    let opened = manager.open(&req).unwrap();
    assert_eq!(manager.active_count(), 1);
    assert_eq!(opened.thread_id, Some(ThreadId::new("thr_pty").unwrap()));

    // Idempotent replay with same command_id returns the identical PtyId without spawning a second shell.
    let replayed = manager.open(&req).unwrap();
    assert_eq!(replayed.pty_id, opened.pty_id);
    assert_eq!(manager.active_count(), 1);

    let child_pid = manager.process_id(&opened.pty_id);

    manager
        .write(&opened.pty_id, b"echo hello-pty\n")
        .expect("write to pty");

    let mut captured = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await
            && ev.pty_id == opened.pty_id
        {
            captured.push_str(&ev.data);
            if captured.contains("hello-pty") {
                break;
            }
        }
    }
    assert!(
        captured.contains("hello-pty"),
        "expected 'hello-pty' in PTY output, got: {captured:?}"
    );

    // M9: attach returns live metadata + scrollback; list returns matching workspace session.
    let attached = manager.attach(&opened.pty_id).unwrap();
    assert_eq!(attached.workspace_id, ws_id);
    assert!(!attached.closed);
    assert!(attached.scrollback.contains("hello-pty"));

    let listed = manager.list(Some(&ws_id));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].pty_id, opened.pty_id);

    manager.resize(&opened.pty_id, 120, 40).unwrap();

    assert!(matches!(
        manager.resize(&opened.pty_id, 0, 24),
        Err(PtyError::InvalidDimensions { .. })
    ));
    assert!(matches!(
        manager.resize(&opened.pty_id, 1001, 24),
        Err(PtyError::InvalidDimensions { .. })
    ));

    let close_cmd = CommandId::new("cmd_pty_close_1").unwrap();
    assert!(manager.close(Some(&close_cmd), &opened.pty_id).unwrap());
    assert_eq!(manager.active_count(), 0);

    // Closed PTY remains attachable with closed=true and preserved scrollback.
    let post_close = manager.attach(&opened.pty_id).unwrap();
    assert!(post_close.closed);
    assert!(post_close.scrollback.contains("hello-pty"));

    if let Some(pid) = child_pid {
        let proc_dir = format!("/proc/{pid}");
        let mut gone = false;
        for _ in 0..30 {
            if !Path::new(&proc_dir).exists() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(gone, "child shell process {pid} still alive after close");
    }
}

#[tokio::test]
async fn stalled_pty_never_blocks_sibling_pty_or_its_own_close() {
    let temp = TempDir::new().unwrap();
    let manager = PtyManager::new();
    let mut rx = manager.subscribe();

    // PTY #1 runs a non-reading command (`sleep`) while we flood its stdin queue.
    let stalled = manager
        .open(&PtyOpenRequest {
            command_id: None,
            workspace_id: WorkspaceId::new("ws_stalled").unwrap(),
            thread_id: None,
            cwd: temp.path().to_path_buf(),
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh".to_owned()),
        })
        .unwrap();
    manager.write(&stalled.pty_id, b"exec sleep 30\n").unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Blast large payloads into PTY #1: writes must NEVER block the caller or hold the mutex!
    let start_blast = Instant::now();
    let big_payload = vec![b'x'; 16 * 1024];
    for _ in 0..128 {
        match manager.write(&stalled.pty_id, &big_payload) {
            Ok(()) | Err(PtyError::InputBufferFull) => {}
            Err(other) => panic!("unexpected write error: {other:?}"),
        }
    }
    assert!(
        start_blast.elapsed() < Duration::from_secs(1),
        "writes to stalled PTY must stay non-blocking"
    );

    // PTY #2 must open, echo, and close promptly while PTY #1 is completely stalled.
    let healthy = manager
        .open(&PtyOpenRequest {
            command_id: None,
            workspace_id: WorkspaceId::new("ws_healthy").unwrap(),
            thread_id: None,
            cwd: temp.path().to_path_buf(),
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh".to_owned()),
        })
        .unwrap();
    manager
        .write(&healthy.pty_id, b"echo sibling-unblocked\n")
        .unwrap();

    let mut sibling_out = String::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
            && ev.pty_id == healthy.pty_id
        {
            sibling_out.push_str(&ev.data);
            if sibling_out.contains("sibling-unblocked") {
                break;
            }
        }
    }
    assert!(sibling_out.contains("sibling-unblocked"));
    assert!(manager.close(None, &healthy.pty_id).unwrap());

    // Closing the stalled PTY itself must finish promptly with zero deadlock.
    let close_start = Instant::now();
    assert!(manager.close(None, &stalled.pty_id).unwrap());
    assert!(
        close_start.elapsed() < Duration::from_secs(3),
        "closing stalled PTY must not block"
    );
    assert_eq!(manager.active_count(), 0);
}

#[tokio::test]
async fn command_output_hub_delivers_live_chunks_without_storage() {
    let hub = CommandOutputHub::default();
    let mut rx = hub.subscribe();
    assert_eq!(hub.subscriber_count(), 1);

    let chunk = CommandOutputChunk {
        thread_id: ThreadId::new("thr_hub").unwrap(),
        turn_id: TurnId::new("trn_hub").unwrap(),
        stream: CommandOutputStream::Stdout,
        data: "cargo test ok\n".to_owned(),
    };

    assert_eq!(hub.publish(chunk.clone()), 1);
    let received = rx.recv().await.unwrap();
    assert_eq!(received, chunk);
}

#[tokio::test]
async fn pty_strips_oap_auth_token_from_spawned_shell_environment() {
    const CHILD_MARKER: &str = "OAP_PTY_AUTH_STRIP_SUBTEST";
    const SECRET: &str = "oap-secret-bearer-token-must-not-leak";

    let temp = TempDir::new().unwrap();

    // Pure CommandBuilder check (zero unsafe env mutation).
    let cmd = build_pty_command("/bin/sh", temp.path());
    assert_eq!(cmd.get_env("OAP_AUTH_TOKEN"), None);
    assert_eq!(
        cmd.get_env("TERM").and_then(|v| v.to_str()),
        Some("xterm-256color")
    );

    // End-to-end real OS spawn verification: re-exec this test binary with OAP_AUTH_TOKEN set
    // in the child process environment (safe under `unsafe_code = "forbid"` in Rust 2024).

    if std::env::var_os(CHILD_MARKER).is_none() {
        let exe = std::env::current_exe().unwrap();
        let output = std::process::Command::new(exe)
            .env("OAP_AUTH_TOKEN", SECRET)
            .env(CHILD_MARKER, "1")
            .args([
                "--exact",
                "pty_strips_oap_auth_token_from_spawned_shell_environment",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "subtest failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    assert_eq!(std::env::var("OAP_AUTH_TOKEN").as_deref(), Ok(SECRET));

    let manager = PtyManager::new();
    let mut rx = manager.subscribe();
    let opened = manager
        .open(&PtyOpenRequest {
            command_id: None,
            workspace_id: WorkspaceId::new("ws_auth_strip").unwrap(),
            thread_id: None,
            cwd: temp.path().to_path_buf(),
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh".to_owned()),
        })
        .unwrap();

    manager
        .write(
            &opened.pty_id,
            b"printf '%s%s=%s\\n' 'OAP_' 'TOK' \"${OAP_AUTH_TOKEN:-ABSENT}\"\n",
        )
        .unwrap();

    let mut captured = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await
            && ev.pty_id == opened.pty_id
        {
            captured.push_str(&ev.data);
            if captured.contains("OAP_TOK=") {
                break;
            }
        }
    }
    assert!(
        captured.contains("OAP_TOK=ABSENT"),
        "expected OAP_AUTH_TOKEN to be absent inside PTY shell, got: {captured:?}"
    );
    assert!(
        !captured.contains(SECRET),
        "OAP_AUTH_TOKEN leaked into PTY shell output!"
    );
    manager.close(None, &opened.pty_id).unwrap();
}

#[tokio::test]
async fn pty_output_seq_is_strictly_monotonic_and_attach_and_snapshot_is_consistent() {
    let temp = TempDir::new().unwrap();
    let manager = PtyManager::new();
    let mut global_rx = manager.subscribe();

    let opened = manager
        .open(&PtyOpenRequest {
            command_id: None,
            workspace_id: WorkspaceId::new("ws_seq").unwrap(),
            thread_id: None,
            cwd: temp.path().to_path_buf(),
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh".to_owned()),
        })
        .unwrap();
    assert_eq!(opened.scrollback_seq, 0);

    // Emit initial batch of lines and verify strictly monotonic `seq` on global stream.
    manager
        .write(&opened.pty_id, b"echo PHASE_ONE_A; echo PHASE_ONE_B\n")
        .unwrap();

    let mut prev_seq = 0u64;
    let mut phase1 = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(250), global_rx.recv()).await
            && ev.pty_id == opened.pty_id
        {
            assert!(
                ev.seq > prev_seq,
                "output_seq must be strictly monotonic: prev={prev_seq}, cur={}",
                ev.seq
            );
            prev_seq = ev.seq;
            phase1.push_str(&ev.data);
            if phase1.contains("PHASE_ONE_B") {
                break;
            }
        }
    }
    assert!(phase1.contains("PHASE_ONE_A") && phase1.contains("PHASE_ONE_B"));
    assert!(prev_seq >= 1);

    // Atomically snapshot scrollback + watermark + live receiver.
    let (snap, mut live_rx) = manager.attach_and_snapshot(&opened.pty_id).unwrap();
    assert!(!snap.closed);
    assert!(snap.scrollback_seq >= prev_seq);
    assert!(snap.scrollback.contains("PHASE_ONE_A"));
    assert!(snap.scrollback.contains("PHASE_ONE_B"));

    // Emit phase 2 lines after snapshot and combine `snap.scrollback` + live chunks `seq > snap.scrollback_seq`.
    manager
        .write(&opened.pty_id, b"echo PHASE_TWO_C; echo PHASE_TWO_D\n")
        .unwrap();

    let mut combined = snap.scrollback.clone();
    let mut last_live_seq = snap.scrollback_seq;
    let deadline2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline2 {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(250), live_rx.recv()).await
            && ev.pty_id == opened.pty_id
        {
            assert!(
                ev.seq > snap.scrollback_seq,
                "atomic attach_and_snapshot receiver must only deliver events strictly after scrollback_seq ({}), got {}",
                snap.scrollback_seq,
                ev.seq
            );
            assert!(ev.seq > last_live_seq);
            last_live_seq = ev.seq;
            combined.push_str(&ev.data);
            if combined.contains("PHASE_TWO_D") {
                break;
            }
        }
    }
    assert!(combined.contains("PHASE_ONE_A"));
    assert!(combined.contains("PHASE_ONE_B"));
    assert!(combined.contains("PHASE_TWO_C"));
    assert!(combined.contains("PHASE_TWO_D"));

    // Closing must emit a terminal `closed: true` event with strictly greater `seq`.
    assert!(manager.close(None, &opened.pty_id).unwrap());
    let mut saw_closed = false;
    let deadline3 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline3 {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(250), live_rx.recv()).await
            && ev.pty_id == opened.pty_id
            && ev.closed
        {
            assert!(ev.seq > last_live_seq);
            saw_closed = true;
            break;
        }
    }
    assert!(saw_closed, "expected terminal closed event on live_rx");

    let closed_snap = manager.attach(&opened.pty_id).unwrap();
    assert!(closed_snap.closed);
    assert!(closed_snap.scrollback_seq > last_live_seq);
}

#[cfg(unix)]
#[tokio::test]
async fn open_and_subscribe_captures_immediate_startup_output_without_loss() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let script = temp.path().join("banner-shell.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\necho IMMEDIATE_FIRST_BYTE_BANNER\nexit 0\n",
    )
    .unwrap();
    let mut perms = std::fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&script, perms).unwrap();

    let manager = PtyManager::new();
    let (opened, mut rx) = manager
        .open_and_subscribe(&PtyOpenRequest {
            command_id: None,
            workspace_id: WorkspaceId::new("ws_open_sub").unwrap(),
            thread_id: None,
            cwd: temp.path().to_path_buf(),
            cols: 80,
            rows: 24,
            shell: Some(script.to_string_lossy().into_owned()),
        })
        .unwrap();

    assert_eq!(opened.scrollback, "");
    assert_eq!(opened.scrollback_seq, 0);

    let mut captured = String::new();
    let mut saw_closed = false;
    let mut first_seq = None;
    let mut prev_seq = 0u64;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await
            && ev.pty_id == opened.pty_id
        {
            assert!(ev.seq > prev_seq);
            if first_seq.is_none() {
                first_seq = Some(ev.seq);
            }
            prev_seq = ev.seq;
            captured.push_str(&ev.data);
            if ev.closed {
                saw_closed = true;
                break;
            }
        }
    }
    assert_eq!(first_seq, Some(1));
    assert!(
        captured.contains("IMMEDIATE_FIRST_BYTE_BANNER"),
        "expected immediate startup banner on open_and_subscribe receiver, got: {captured:?}"
    );
    assert!(saw_closed);
}

#[tokio::test]
async fn close_freezes_scrollback_and_blocks_post_close_output_chunks() {
    let temp = TempDir::new().unwrap();
    let manager = PtyManager::new();
    let (opened, mut rx) = manager
        .open_and_subscribe(&PtyOpenRequest {
            command_id: None,
            workspace_id: WorkspaceId::new("ws_close_freeze").unwrap(),
            thread_id: None,
            cwd: temp.path().to_path_buf(),
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh".to_owned()),
        })
        .unwrap();

    // Generate continuous rapid output in the child shell so the reader thread is actively reading.
    manager
        .write(
            &opened.pty_id,
            b"i=0; while [ $i -lt 5000 ]; do echo STREAM_CHUNK_$i; i=$((i+1)); done\n",
        )
        .unwrap();

    // Wait for at least one data chunk before closing.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_data = false;
    while Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await
            && ev.pty_id == opened.pty_id
            && !ev.data.is_empty()
        {
            saw_data = true;
            break;
        }
    }
    assert!(saw_data, "expected live output chunk before close");

    assert!(manager.close(None, &opened.pty_id).unwrap());

    // Drain stream until we see `closed == true`, then verify ZERO events arrive afterward.
    let mut closed_seq = None;
    let drain_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < drain_deadline {
        match tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            Ok(Ok(ev)) if ev.pty_id == opened.pty_id => {
                if ev.closed {
                    assert!(
                        closed_seq.is_none(),
                        "terminal closed event must be emitted at most once"
                    );
                    closed_seq = Some(ev.seq);
                } else if let Some(cseq) = closed_seq {
                    panic!(
                        "received post-close chunk seq={} after terminal closed watermark seq={cseq}",
                        ev.seq
                    );
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
            _ => {
                if closed_seq.is_some() {
                    break;
                }
            }
        }
    }
    let cseq = closed_seq.expect("expected terminal closed event");
    let snap = manager.attach(&opened.pty_id).unwrap();
    assert!(snap.closed);
    assert_eq!(snap.scrollback_seq, cseq);

    // Wait briefly and confirm scrollback_seq and scrollback remain completely frozen.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let snap_later = manager.attach(&opened.pty_id).unwrap();
    assert_eq!(snap_later.scrollback_seq, cseq);
    assert_eq!(snap_later.scrollback, snap.scrollback);
}
