//! Async harness adapters, strict LF-only JSONL framing, `MockHarness`, and protocol framing
//! modules for `claude`, `codex`, `pi`, and `acp` (`agy`, `opencode`, `copilot`, `freehand`).

pub mod acp;
pub mod claude;
pub mod codex;
pub mod framing;
pub mod import;
pub mod mock;
pub mod native;
pub mod pi;
pub mod registry;
mod tools;
pub mod traits;

pub use acp::{
    AcpAgentVariant, AcpAssistantTextTracker, AcpCapabilitiesSummary, AcpHarness, AcpInboundFrame,
    AcpPermissionOption, DEFAULT_ACP_HANDSHAKE_TIMEOUT, encode_acp_initialize,
    encode_acp_permission_response, encode_acp_permission_response_with_options, encode_acp_prompt,
    encode_acp_prompt_with_model, encode_acp_session_open, encode_acp_session_open_with_model,
    encode_acp_set_config_option, encode_acp_set_model, parse_acp_json_line,
    parse_acp_json_line_with_session,
};
pub use claude::{
    ClaudeArgsConfig, ClaudeHarness, ClaudePermissionMode, encode_claude_user_turn,
    parse_claude_ndjson_line,
};
pub use codex::{
    CodexHarness, CodexInboundFrame, codex_app_server_args, codex_app_server_args_for_trust,
    encode_codex_approval_response, encode_codex_initialize, encode_codex_thread_resume,
    encode_codex_thread_start, encode_codex_thread_start_with_model, encode_codex_turn_interrupt,
    encode_codex_turn_start, encode_codex_turn_start_with_model, encode_codex_turn_steer,
    parse_codex_line, parse_codex_line_with_session,
};
pub use framing::{DEFAULT_MAX_LINE_BYTES, FramingError, LfLineReader, split_lf_lines};
pub use import::{
    DEFAULT_HANDOFF_TOKEN_BUDGET, EditableHandoffDraft, ForeignSessionFormat, HandoffPrompt,
    HandoffRequest, ImportError, ImportedMessage, ImportedThread, MAX_HANDOFF_DRAFT_BYTES,
    MAX_IMPORTED_FILES, build_handoff_synthesis_prompt, detect_foreign_session_format,
    import_claude_session, import_codex_session, import_foreign_session, import_pi_session,
};
pub use mock::{MockHarness, MockHarnessConfig};
pub use pi::{
    PiHarness, PiSessionLookup, encode_pi_abort, encode_pi_follow_up, encode_pi_get_state,
    encode_pi_prompt, encode_pi_steer, is_valid_pi_session_id, parse_pi_line, pi_rpc_args,
    pi_rpc_args_for_session, resolve_exact_pi_workspace_session_path,
    resolve_exact_pi_workspace_session_path_for_agent_dir,
    resolve_exact_pi_workspace_session_path_with_dirs,
    resolve_exact_pi_workspace_session_path_with_home,
};
pub use registry::{
    CustomAcpConfig, CustomHarnessesLoadError, HarnessRegistry, MAX_CUSTOM_HARNESSES_BYTES,
    default_custom_harnesses_path, load_custom_acp_configs_checked,
    load_custom_acp_configs_from_path,
};
pub use traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, TurnRequest, WorkspaceConfigFingerprint,
    format_detached_pipe_holder_diagnostic, plan_to_build_reset_instruction, probe_binary,
    scan_untrusted_workspace_configs, scan_workspace_config_fingerprint,
};
