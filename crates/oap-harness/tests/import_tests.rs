//! Integration tests for foreign session importers and handoff synthesis builder (`P2-05`).

use oap_domain::{HarnessKind, MessageRole, TrustMode};
use oap_harness::{
    DEFAULT_HANDOFF_TOKEN_BUDGET, EditableHandoffDraft, ForeignSessionFormat, HandoffRequest,
    ImportError, ImportedMessage, build_handoff_synthesis_prompt, detect_foreign_session_format,
    import_claude_session, import_codex_session, import_pi_session,
};

#[test]
fn imports_claude_jsonl_rollout_preserving_unicode_separators()
-> Result<(), Box<dyn std::error::Error>> {
    let raw = concat!(
        r#"{"type":"summary","summary":"Fix auth token check","sessionId":"claude-1","cwd":"/repo"}"#,
        "\n",
        r#"{"type":"user","isMeta":true,"message":{"role":"user","content":"hidden meta"}}"#,
        "\n",
        "{\"type\":\"user\",\"timestamp\":\"2026-12-28T01:00:00Z\",\"sessionId\":\"claude-1\",\"message\":{\"role\":\"user\",\"content\":\"Check line\u{2028}break\u{2029}here\"}}\n",
        r#"{"type":"assistant","timestamp":"2026-12-28T01:00:05Z","message":{"model":"claude-sonnet-4","content":[{"type":"text","text":"Reading auth file."},{"type":"tool_use","name":"Read","input":{"file_path":"src/auth.rs"}}]}}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok"}]}}"#,
        "\n",
    );

    assert_eq!(
        detect_foreign_session_format(raw.as_bytes()),
        Some(ForeignSessionFormat::Claude)
    );
    let thread = import_claude_session(raw.as_bytes())?;
    assert_eq!(thread.source_format, ForeignSessionFormat::Claude);
    assert_eq!(thread.source_session_id.as_deref(), Some("claude-1"));
    assert_eq!(thread.title, "Fix auth token check");
    assert_eq!(thread.cwd.as_deref(), Some("/repo"));
    assert_eq!(thread.model.as_deref(), Some("claude-sonnet-4"));
    assert_eq!(thread.raw_line_count, 5);
    assert_eq!(thread.messages.len(), 2);
    assert_eq!(thread.messages[0].role, MessageRole::User);
    assert!(thread.messages[0].content.contains('\u{2028}'));
    assert!(thread.messages[0].content.contains('\u{2029}'));
    assert_eq!(thread.messages[1].role, MessageRole::Assistant);
    assert_eq!(thread.messages[1].tool_calls, vec!["Read"]);
    assert_eq!(thread.touched_files, vec!["src/auth.rs"]);
    assert!(thread.dedup_id.starts_with("imp_"));
    assert_eq!(thread.dedup_id.len(), 68);

    // Deterministic dedup ID across CRLF line-ending differences and identical re-imports.
    let crlf = raw.replace('\n', "\r\n");
    let reimported = import_claude_session(crlf.as_bytes())?;
    assert_eq!(reimported.dedup_id, thread.dedup_id);

    // Mutating content changes the content-hash dedup ID.
    let modified = raw.replace("Reading auth file.", "Reading auth file!");
    let modified_thread = import_claude_session(modified.as_bytes())?;
    assert_ne!(modified_thread.dedup_id, thread.dedup_id);
    Ok(())
}

#[test]
fn imports_codex_rollout_without_duplicating_event_msg() -> Result<(), Box<dyn std::error::Error>> {
    let raw = concat!(
        r#"{"type":"session_meta","payload":{"id":"codex-42","cwd":"/work","model":"gpt-5.2-codex"}}"#,
        "\n",
        r#"{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Audit parser"}]}}"#,
        "\n",
        r#"{"type":"event_msg","payload":{"type":"user_message","message":"Audit parser"}}"#,
        "\n",
        r#"{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Checking parser.\u2028done"}]}}"#,
        "\n",
        r#"{"type":"response_item","payload":{"type":"function_call","name":"apply_patch","arguments":"{\"path\":\"src/parser.rs\"}"}}"#,
        "\n",
    );

    assert_eq!(
        detect_foreign_session_format(raw.as_bytes()),
        Some(ForeignSessionFormat::Codex)
    );
    let thread = import_codex_session(raw.as_bytes())?;
    assert_eq!(thread.source_format, ForeignSessionFormat::Codex);
    assert_eq!(thread.source_session_id.as_deref(), Some("codex-42"));
    assert_eq!(thread.cwd.as_deref(), Some("/work"));
    assert_eq!(thread.model.as_deref(), Some("gpt-5.2-codex"));
    assert_eq!(thread.title, "Audit parser");
    assert_eq!(thread.messages.len(), 2);
    assert!(thread.messages[1].content.contains('\u{2028}'));
    assert_eq!(thread.messages[1].tool_calls, vec!["apply_patch"]);
    assert_eq!(thread.touched_files, vec!["src/parser.rs"]);
    Ok(())
}

#[test]
fn imports_pi_jsonl_session_preserving_u2028_and_u2029() -> Result<(), Box<dyn std::error::Error>> {
    let raw = concat!(
        r#"{"type":"session","id":"pi-99","timestamp":"2026-12-28T02:00:00Z","cwd":"/pi-repo"}"#,
        "\n",
        r#"{"type":"model_change","modelId":"claude-opus-4"}"#,
        "\n",
        r#"{"type":"session_info","name":"Refactor framing"}"#,
        "\n",
        "{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"Keep\u{2028}both\u{2029}separators\"}}\n",
        r#"{"type":"message","message":{"role":"assistant","content":[{"type":"text","text":"Kept verbatim."},{"type":"toolCall","name":"edit","arguments":{"path":"src/framing.rs"}}]}}"#,
        "\n",
        r#"{"type":"message","message":{"role":"toolResult","content":"ignored"}}"#,
        "\n",
    );

    assert_eq!(
        detect_foreign_session_format(raw.as_bytes()),
        Some(ForeignSessionFormat::Pi)
    );
    let thread = import_pi_session(raw.as_bytes())?;
    assert_eq!(thread.source_format, ForeignSessionFormat::Pi);
    assert_eq!(thread.source_session_id.as_deref(), Some("pi-99"));
    assert_eq!(thread.title, "Refactor framing");
    assert_eq!(thread.cwd.as_deref(), Some("/pi-repo"));
    assert_eq!(thread.model.as_deref(), Some("claude-opus-4"));
    assert_eq!(thread.messages.len(), 2);
    assert!(thread.messages[0].content.contains('\u{2028}'));
    assert!(thread.messages[0].content.contains('\u{2029}'));
    assert_eq!(thread.messages[1].tool_calls, vec!["edit"]);
    assert_eq!(thread.touched_files, vec!["src/framing.rs"]);
    Ok(())
}

#[test]
fn rejects_empty_and_malformed_sessions_without_echoing_secrets() {
    let empty_err = import_pi_session(b"");
    assert!(matches!(empty_err, Err(ImportError::EmptySession)));

    let malformed = b"not-json sk-super-secret-value\n";
    let err = import_claude_session(malformed);
    assert!(matches!(err, Err(ImportError::MalformedJson { line: 1 })));
    if let Err(e) = err {
        assert!(!e.to_string().contains("sk-super-secret-value"));
    }
}

#[test]
fn handoff_prompt_defaults_to_16k_and_never_truncates_goal() {
    let long_goal = format!("GOAL_START: {} :GOAL_END", "x".repeat(1200));
    let req = HandoffRequest {
        goal: long_goal.clone(),
        messages: vec![
            ImportedMessage {
                role: MessageRole::User,
                content: format!("OLD_MSG {}", "a".repeat(2000)),
                timestamp: None,
                tool_calls: Vec::new(),
            },
            ImportedMessage {
                role: MessageRole::Assistant,
                content: format!("NEW_MSG {}", "b".repeat(2000)),
                timestamp: None,
                tool_calls: Vec::new(),
            },
        ],
        relevant_files: vec!["src/lib.rs".to_owned(), "src/lib.rs".to_owned()],
        target_harness: HarnessKind::Codex,
        target_model: Some("gpt-5.2-codex".to_owned()),
        source_session_id: Some("sess_1".to_owned()),
        max_tokens: None,
    };

    let default_prompt = build_handoff_synthesis_prompt(&req);
    assert_eq!(default_prompt.token_budget, DEFAULT_HANDOFF_TOKEN_BUDGET);
    assert!(default_prompt.user_prompt.contains(&long_goal));
    assert_eq!(default_prompt.included_messages, 2);
    assert_eq!(default_prompt.omitted_messages, 0);
    assert_eq!(default_prompt.included_files, vec!["src/lib.rs"]);
    assert!(!default_prompt.goal_exceeds_budget);

    // Even under a tiny budget smaller than the goal itself, the operator goal stays verbatim.
    let mut tiny = req;
    tiny.max_tokens = Some(100);
    let tight = build_handoff_synthesis_prompt(&tiny);
    assert_eq!(tight.token_budget, 100);
    assert!(tight.goal_exceeds_budget);
    assert!(tight.context_truncated);
    assert_eq!(tight.omitted_messages, 2);
    assert!(tight.user_prompt.contains(&long_goal));
}

#[test]
fn editable_handoff_draft_validates_prompt_paths_and_metadata() {
    let valid = EditableHandoffDraft {
        prompt: "Continue implementing the parser fixes.".to_owned(),
        relevant_files: vec!["crates/oap-harness/src/import.rs".to_owned()],
        target_harness: HarnessKind::Claude,
        target_model: Some("claude-sonnet-4".to_owned()),
        target_trust_mode: TrustMode::NativeLocal,
        source_session_id: Some("imp_abc123".to_owned()),
    };
    assert!(valid.validate().is_ok());

    let mut blank_prompt = valid.clone();
    blank_prompt.prompt = "   ".to_owned();
    assert!(matches!(
        blank_prompt.validate(),
        Err(ImportError::InvalidHandoffDraft(_))
    ));

    let mut traversal = valid.clone();
    traversal.relevant_files = vec!["../etc/passwd".to_owned()];
    assert!(matches!(
        traversal.validate(),
        Err(ImportError::InvalidHandoffDraft(_))
    ));

    let mut absolute = valid.clone();
    absolute.relevant_files = vec!["/etc/passwd".to_owned()];
    assert!(matches!(
        absolute.validate(),
        Err(ImportError::InvalidHandoffDraft(_))
    ));

    let mut bad_model = valid;
    bad_model.target_model = Some("bad\nmodel".to_owned());
    assert!(matches!(
        bad_model.validate(),
        Err(ImportError::InvalidHandoffDraft(_))
    ));
}

#[test]
fn detects_real_claude_sessions_with_leading_metadata_lines() {
    let last_prompt = concat!(
        r#"{"type":"last-prompt","lastPrompt":"fix tests"}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":"hi"}}"#,
        "\n",
    );
    assert_eq!(
        detect_foreign_session_format(last_prompt.as_bytes()),
        Some(ForeignSessionFormat::Claude)
    );

    let session_owner = r#"{"type":"session-owner","owner":"matt"}"#.to_owned() + "\n";
    assert_eq!(
        detect_foreign_session_format(session_owner.as_bytes()),
        Some(ForeignSessionFormat::Claude)
    );

    let leading_unknown = concat!(
        r#"{"type":"future-header","version":9}"#,
        "\n",
        r#"{"type":"assistant","message":{"content":[{"type":"text","text":"ok"}]}}"#,
        "\n",
    );
    assert_eq!(
        detect_foreign_session_format(leading_unknown.as_bytes()),
        Some(ForeignSessionFormat::Claude)
    );
}
