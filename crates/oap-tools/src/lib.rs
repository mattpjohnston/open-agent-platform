//! Host-side tool execution and review boundaries.

pub mod checks;
pub mod human_prompt;
pub mod mcp_batch;
#[cfg(unix)]
pub mod toolbox;

fn is_mcp_config(path: &std::path::Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(".mcp.json"))
}
