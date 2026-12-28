//! Async harness adapters, strict LF-only JSONL framing, `MockHarness`, and protocol framing
//! modules for `claude`, `codex`, `pi`, and `acp` (`agy`, `opencode`, `copilot`, `freehand`).

pub mod acp;
pub mod claude;
pub mod codex;
pub mod framing;
pub mod mock;
pub mod native;
pub mod pi;
pub mod registry;
mod tools;
pub mod traits;

pub use acp::{
    AcpAgentVariant, AcpAssistantTextTracker, AcpCapabilitiesSummary, AcpHarness, AcpInboundFrame,
    encode_acp_initialize, encode_acp_permission_response, encode_acp_prompt,
    encode_acp_session_open, parse_acp_json_line,
};
pub use claude::{
    ClaudeArgsConfig, ClaudeHarness, ClaudePermissionMode, encode_claude_user_turn,
    parse_claude_ndjson_line,
};
pub use codex::{
    CodexHarness, CodexInboundFrame, codex_app_server_args, encode_codex_approval_response,
    encode_codex_initialize, encode_codex_thread_start, encode_codex_turn_interrupt,
    encode_codex_turn_start, encode_codex_turn_steer, parse_codex_line,
};
pub use framing::{DEFAULT_MAX_LINE_BYTES, FramingError, LfLineReader, split_lf_lines};
pub use mock::{MockHarness, MockHarnessConfig};
pub use pi::{
    PiHarness, encode_pi_abort, encode_pi_follow_up, encode_pi_prompt, encode_pi_steer,
    parse_pi_line, pi_rpc_args,
};
pub use registry::HarnessRegistry;
pub use traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, TurnRequest, format_detached_pipe_holder_diagnostic,
    plan_to_build_reset_instruction, probe_binary, scan_untrusted_workspace_configs,
};
