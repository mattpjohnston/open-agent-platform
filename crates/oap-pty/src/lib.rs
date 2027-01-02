//! Interactive `portable-pty` session manager and ephemeral `CommandOutputHub`.
//!
//! Neither interactive PTY output nor live command stdout/stderr ever touches durable SQLite.

pub mod hub;
pub mod manager;

pub use hub::{
    BoundedSpillBuffer, CommandOutputChunk, CommandOutputHub, DEFAULT_HEAD_SPILL_BYTES,
    DEFAULT_TAIL_SPILL_BYTES,
};
pub use manager::{
    PTY_DIM_MAX, PTY_DIM_MIN, PtyAttachInfo, PtyCloseCallback, PtyError, PtyManager,
    PtyOpenRequest, PtyOpenResponse, PtyOutputEvent, PtySessionSummary, build_pty_command,
};
