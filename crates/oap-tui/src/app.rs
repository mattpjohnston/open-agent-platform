//! Pure TUI state machine, key/paste dispatcher, slash commands, and bounded local shell runner.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use oap_domain::{
    ApprovalDecision, ApprovalId, ApprovalRequest, ApprovalStatus, DeliveryMode, DiffScope,
    DomainEvent, EventEnvelope, EventLogId, HarnessKind, InteractionMode, MessageRole, Project,
    ProjectId, Thread, ThreadId, ThreadStatus, ToolStatus, TurnCompletionStatus, TurnDeltaChannel,
    TurnId, Workspace, WorkspaceId,
};
use oap_protocol::{CommandOutputFrame, DiffGetResult, ThreadCreateResult, ThreadGetResult};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use crate::backend::BackendEvent;
use crate::terminal::encode_osc52_clipboard;
use crate::theme::TuiTheme;

/// Default timeout for `!cmd` / `!!cmd` local shell commands.
pub const DEFAULT_SHELL_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum bytes captured per stream from `!cmd` / `!!cmd` local shell commands.
pub const DEFAULT_SHELL_MAX_BYTES: usize = 16_384;

const MAX_COMMAND_OUTPUT_CHARS: usize = 4_096;

/// Selectable harness + model presets cycled via `Ctrl+P`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HarnessProfile {
    /// Target harness backend.
    pub harness: HarnessKind,
    /// Optional model identifier.
    pub model: Option<&'static str>,
    /// Short display label.
    pub label: &'static str,
}

/// Ordered list of harness/model profiles cycled via `Ctrl+P`.
pub const HARNESS_PROFILES: [HarnessProfile; 6] = [
    HarnessProfile {
        harness: HarnessKind::Claude,
        model: Some("claude-sonnet"),
        label: "claude/sonnet",
    },
    HarnessProfile {
        harness: HarnessKind::Codex,
        model: Some("gpt-5-codex"),
        label: "codex/gpt-5",
    },
    HarnessProfile {
        harness: HarnessKind::Pi,
        model: Some("pi-default"),
        label: "pi",
    },
    HarnessProfile {
        harness: HarnessKind::Acp,
        model: None,
        label: "acp",
    },
    HarnessProfile {
        harness: HarnessKind::Native,
        model: None,
        label: "native",
    },
    HarnessProfile {
        harness: HarnessKind::Mock,
        model: None,
        label: "mock",
    },
];

/// Transport connection status displayed in the footer statusline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectionStatus {
    /// Establishing initial WebSocket handshake.
    #[default]
    Connecting,
    /// Connected and streaming events.
    Connected,
    /// Attempting to reconnect after drop.
    Reconnecting,
    /// Disconnected from server.
    Offline,
}

impl ConnectionStatus {
    /// Human-readable label shown in the statusline.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
            Self::Reconnecting => "Reconnecting",
            Self::Offline => "Offline",
        }
    }
}

/// Currently focused interactive region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FocusPane {
    /// Prompt composer input box.
    #[default]
    Composer,
    /// Main streaming transcript viewport.
    Transcript,
    /// Collapsible triage rail sidebar.
    Rail,
    /// Changed files and unified diff viewport.
    Diff,
}

/// Active primary pane content beside the triage rail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MainView {
    /// Live streaming conversation transcript.
    #[default]
    Transcript,
    /// Host-extracted Git diff viewer (`Alt+D`).
    Diff,
}

/// Active modal overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Overlay {
    /// No modal overlay open.
    #[default]
    None,
    /// Keybindings and slash commands reference (`?` / `/hotkeys`).
    Hotkeys,
}

/// Collapsible triage rail visibility (`Ctrl+B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RailState {
    /// Sidebar rail shown on wide viewports (`>= 80` cols).
    #[default]
    Expanded,
    /// Sidebar rail hidden.
    Collapsed,
}

/// Global fold state for tool call arguments and output previews (`Ctrl+O`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolFold {
    /// Compact 1-line tool summary rows.
    #[default]
    Collapsed,
    /// Expanded tool arguments and redacted output previews.
    Expanded,
}

/// Anti-tail-yank transcript scrolling state.
///
/// The type makes it unrepresentable to hold `unseen_output = true` while pinned to the tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScrollMode {
    /// Pinned to the bottom of the transcript; automatically follows incoming output.
    #[default]
    FollowTail,
    /// Reader manually scrolled up; viewport stays anchored at `offset` until scrolled back down.
    Detached {
        /// Vertical scroll offset from top of transcript.
        offset: u16,
        /// `true` once fresh output arrives while detached, showing the `↓ New output` badge.
        unseen_output: bool,
    },
}

/// Triage grouping buckets in the collapsible rail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriageBucket {
    /// Pending approvals, unseen failures, or woken threads.
    NeedsAttention,
    /// Actively working, preparing, waiting, or connecting threads.
    Running,
    /// Idle threads carrying queued follow-up turns.
    Queued,
    /// Remaining non-archived recent threads.
    Recent,
}

impl TriageBucket {
    /// Canonical ordered buckets displayed in the triage rail.
    pub const ALL: [Self; 4] = [
        Self::NeedsAttention,
        Self::Running,
        Self::Queued,
        Self::Recent,
    ];

    /// Section heading text.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NeedsAttention => "Needs Attention",
            Self::Running => "Running",
            Self::Queued => "Queued",
            Self::Recent => "Recent",
        }
    }
}

/// Lifecycle state of a rendered tool invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCallState {
    /// Tool execution in progress.
    Running,
    /// Tool finished with a terminal [`ToolStatus`].
    Completed(ToolStatus),
}

/// Semantic severity for neutral or exceptional system notes (always paired with text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteSeverity {
    /// Routine neutral activity.
    Neutral,
    /// Caution or security redaction notice.
    Warn,
    /// Hard failure or fail-closed security block.
    Danger,
    /// Successful checkpoint or SCM action.
    Success,
}

/// Single rendered item inside a thread's streaming transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptEntry {
    /// Operator prompt captured from `turn.started.prompt`.
    UserPrompt {
        /// Owning turn identifier.
        turn_id: TurnId,
        /// Prompt text submitted by the operator.
        prompt: String,
        /// Active interaction mode at turn start.
        interaction_mode: InteractionMode,
        /// Harness backend executing the turn.
        harness: HarnessKind,
        /// Optional model override.
        model: Option<String>,
        /// Start timestamp in Unix milliseconds.
        started_at_ms: u64,
    },
    /// Streaming or finalized assistant prose/reasoning item.
    AssistantMessage {
        /// Owning turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Output channel (`Text` or `Reasoning`).
        channel: TurnDeltaChannel,
        /// Accumulated UTF-8 text content.
        content: String,
    },
    /// Tool invocation card foldable via `Ctrl+O`.
    ToolCall {
        /// Owning turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Tool name.
        tool_name: String,
        /// Human-readable activity summary.
        summary: String,
        /// Optional redacted arguments preview.
        arguments_redacted: Option<String>,
        /// Execution state.
        status: ToolCallState,
        /// Optional redacted output preview.
        output_preview: Option<String>,
        /// Execution duration in milliseconds.
        duration_ms: Option<u64>,
    },
    /// Neutral or exceptional system/security/checkpoint notice.
    SystemNote {
        /// Short prefix label (e.g. `CHECKPOINT`, `SECURITY`, `TURN`).
        label: String,
        /// Human-readable description.
        text: String,
        /// Semantic severity token.
        severity: NoteSeverity,
    },
    /// Local `!cmd` / `!!cmd` command execution output.
    LocalShell {
        /// Shell command string executed locally.
        command: String,
        /// Bounded captured output.
        output: String,
        /// Exit code when exited cleanly.
        exit_code: Option<i32>,
        /// `true` if terminated by bounded timeout.
        timed_out: bool,
        /// `true` if output exceeded capture cap.
        truncated: bool,
        /// `true` for `!cmd` (attached to prompt context), `false` for `!!cmd`.
        attached_to_context: bool,
    },
}

/// Destination captured before a local command starts, including pre-thread workspaces.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShellOrigin {
    thread_id: Option<ThreadId>,
    workspace_id: Option<WorkspaceId>,
}

/// Result of running a bounded local `!cmd` or `!!cmd` shell command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellOutput {
    /// Original shell command string.
    pub command: String,
    /// Combined bounded stdout/stderr output.
    pub output: String,
    /// Process exit status code when available.
    pub exit_code: Option<i32>,
    /// `true` if execution exceeded the timeout and was killed.
    pub timed_out: bool,
    /// `true` if output was truncated to the byte limit.
    pub truncated: bool,
    /// `true` for `!cmd` (attached to next prompt), `false` for `!!cmd` (local only).
    pub attach_to_context: bool,
}

/// Pure side-effect commands emitted by [`AppState`] for the runtime driver to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAction {
    /// Exit the TUI cleanly.
    Quit,
    /// Subscribe live streaming (`turn.delta`, `command_output`) to `thread_id`.
    SubscribeThread {
        /// Target thread identifier.
        thread_id: ThreadId,
    },
    /// Fetch bounded event history and approvals for `thread_id` (`thread.get`).
    LoadThread {
        /// Target thread identifier.
        thread_id: ThreadId,
    },
    /// Submit a prompt via `thread.send`.
    SendPrompt {
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Prompt text (including any `!cmd` attached context).
        prompt: String,
        /// Delivery mode (`Steer` or `Queue`).
        delivery_mode: DeliveryMode,
        /// Interaction mode (`Build` or `Plan`).
        interaction_mode: InteractionMode,
        /// Target harness backend.
        harness: HarnessKind,
        /// Optional model identifier.
        model: Option<String>,
    },
    /// Create a new thread in `workspace_id` with an initial prompt (`thread.create`).
    CreateThreadWithPrompt {
        /// Owning workspace identifier.
        workspace_id: WorkspaceId,
        /// Initial prompt text.
        prompt: String,
        /// Interaction mode (`Build` or `Plan`).
        interaction_mode: InteractionMode,
        /// Target harness backend.
        harness: HarnessKind,
        /// Optional model identifier.
        model: Option<String>,
    },
    /// Fork the active thread via baseline `thread.create` with `parent_thread_id`.
    ForkThread {
        /// Owning workspace identifier.
        workspace_id: WorkspaceId,
        /// Parent thread identifier.
        parent_thread_id: ThreadId,
        /// Optional fork title.
        title: Option<String>,
        /// Target harness backend.
        harness: HarnessKind,
        /// Optional model identifier.
        model: Option<String>,
        /// Active interaction mode.
        interaction_mode: InteractionMode,
    },
    /// Interrupt an active turn (`thread.interrupt`).
    InterruptThread {
        /// Target thread identifier.
        thread_id: ThreadId,
    },
    /// Persist `Build`/`Plan` mode change (`thread.set_triage`).
    SetInteractionMode {
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Updated interaction mode.
        mode: InteractionMode,
    },
    /// Mark a selected thread as visited (`thread.set_triage`).
    MarkVisited {
        /// Target thread identifier.
        thread_id: ThreadId,
    },
    /// Resolve a pending approval (`approval.resolve`).
    ResolveApproval {
        /// Pending approval identifier.
        approval_id: ApprovalId,
        /// Operator decision (`AllowOnce`, `AllowAlways`, `Reject`).
        decision: ApprovalDecision,
    },
    /// Load host-extracted Git diff (`diff.get`).
    LoadDiff {
        /// Monotonic generation assigned when this request was issued.
        request_gen: u64,
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Requested diff scope.
        scope: DiffScope,
    },
    /// Execute a bounded local shell command (`!cmd` or `!!cmd`).
    RunLocalShell {
        /// Thread and workspace selected at submission.
        origin: ShellOrigin,
        /// Shell command text.
        command: String,
        /// Optional workspace working directory.
        cwd: Option<PathBuf>,
        /// `true` for `!cmd` (attaches to next prompt context), `false` for `!!cmd`.
        attach_to_context: bool,
    },
    /// Emit an `OSC 52` clipboard write escape sequence (`/copy`).
    CopyOsc52 {
        /// Pre-encoded `OSC 52` escape sequence.
        osc52_sequence: String,
        /// Original UTF-8 byte count copied.
        byte_len: usize,
    },
    /// Export the active thread transcript as Markdown (`/export`).
    ExportThread {
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Optional output file path.
        path: Option<PathBuf>,
        /// Formatted Markdown content.
        markdown: String,
    },
}

/// Asynchronous RPC or local action results fed back into [`AppState`].
#[derive(Debug, Clone)]
pub enum ActionOutcome {
    /// Hydration result from `thread.get`.
    ThreadLoaded(Box<ThreadGetResult>),
    /// Newly created/forked thread from `thread.create`.
    ThreadCreated(Box<ThreadCreateResult>),
    /// Diff result from `diff.get`.
    DiffLoaded {
        /// Generation copied from the request, even on failure.
        request_gen: u64,
        /// Server response or transport error.
        result: Result<Box<DiffGetResult>, String>,
    },
    /// Resolved approval confirmation from `approval.resolve`.
    ApprovalResolved(Box<ApprovalRequest>),
    /// Informational status banner message.
    Notice(String),
    /// Error status banner message.
    Error(String),
}

/// Complete deterministic UI state for `oap-tui`.
#[derive(Debug, Clone)]
pub struct AppState {
    theme: TuiTheme,
    connection: ConnectionStatus,
    server_version: Option<String>,
    event_log_id: Option<EventLogId>,
    latest_seq: u64,

    projects: BTreeMap<ProjectId, Project>,
    workspaces: BTreeMap<WorkspaceId, Workspace>,
    threads: BTreeMap<ThreadId, Thread>,
    approvals: BTreeMap<ApprovalId, ApprovalRequest>,
    transcripts: HashMap<ThreadId, Vec<TranscriptEntry>>,
    scratch_transcripts: HashMap<Option<WorkspaceId>, Vec<TranscriptEntry>>,
    live_command_output: HashMap<ThreadId, String>,

    selected_thread: Option<ThreadId>,
    rail_cursor: usize,
    rail_state: RailState,
    tool_fold: ToolFold,
    scroll_mode: ScrollMode,
    focus: FocusPane,
    main_view: MainView,
    overlay: Overlay,

    interaction_mode: InteractionMode,
    delivery_mode: DeliveryMode,
    harness_profile_idx: usize,
    active_harness: HarnessKind,
    active_model: Option<String>,

    composer: String,
    composer_cursor: usize,
    pending_shell_context: HashMap<ShellOrigin, Vec<ShellOutput>>,

    diff_request_gen: u64,
    diff_state: Option<DiffGetResult>,
    diff_scope: DiffScope,
    diff_selected_file: usize,
    diff_scroll: u16,

    viewport_width: u16,
    viewport_height: u16,
    status_notice: Option<String>,
    quit: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new(TuiTheme::Dark)
    }
}

impl AppState {
    /// Creates a new [`AppState`] initialized with `theme`.
    pub fn new(theme: TuiTheme) -> Self {
        let default_profile = HARNESS_PROFILES[0];
        Self {
            theme,
            connection: ConnectionStatus::Connecting,
            server_version: None,
            event_log_id: None,
            latest_seq: 0,
            projects: BTreeMap::new(),
            workspaces: BTreeMap::new(),
            threads: BTreeMap::new(),
            approvals: BTreeMap::new(),
            transcripts: HashMap::new(),
            scratch_transcripts: HashMap::new(),
            live_command_output: HashMap::new(),
            selected_thread: None,
            rail_cursor: 0,
            rail_state: RailState::Expanded,
            tool_fold: ToolFold::Collapsed,
            scroll_mode: ScrollMode::FollowTail,
            focus: FocusPane::Composer,
            main_view: MainView::Transcript,
            overlay: Overlay::None,
            interaction_mode: InteractionMode::Build,
            delivery_mode: DeliveryMode::Steer,
            harness_profile_idx: 0,
            active_harness: default_profile.harness,
            active_model: default_profile.model.map(str::to_owned),
            composer: String::new(),
            composer_cursor: 0,
            pending_shell_context: HashMap::new(),
            diff_request_gen: 0,
            diff_state: None,
            diff_scope: DiffScope::Turn,
            diff_selected_file: 0,
            diff_scroll: 0,
            viewport_width: 120,
            viewport_height: 36,
            status_notice: None,
            quit: false,
        }
    }

    /// Updates cached terminal viewport dimensions (used for scroll clamping).
    pub fn set_viewport_size(&mut self, width: u16, height: u16) {
        self.viewport_width = width;
        self.viewport_height = height;
    }

    /// Returns the cached terminal viewport size `(width, height)`.
    pub const fn viewport_size(&self) -> (u16, u16) {
        (self.viewport_width, self.viewport_height)
    }

    /// Returns the active event log epoch identifier observed from the server, if any.
    pub fn event_log_id(&self) -> Option<&EventLogId> {
        self.event_log_id.as_ref()
    }

    /// Returns the currently active [`TuiTheme`].
    pub const fn theme(&self) -> TuiTheme {
        self.theme
    }

    /// Updates the active [`TuiTheme`].
    pub fn set_theme(&mut self, theme: TuiTheme) {
        self.theme = theme;
    }

    /// Returns the transport [`ConnectionStatus`].
    pub const fn connection(&self) -> ConnectionStatus {
        self.connection
    }

    /// Returns the server version reported by handshake, if connected.
    pub fn server_version(&self) -> Option<&str> {
        self.server_version.as_deref()
    }

    /// Returns the latest observed durable sequence number.
    pub const fn latest_seq(&self) -> u64 {
        self.latest_seq
    }

    /// Returns `true` when the user requested a clean exit.
    pub const fn should_quit(&self) -> bool {
        self.quit
    }

    /// Returns whether the collapsible triage rail is expanded.
    pub const fn is_rail_visible(&self) -> bool {
        matches!(self.rail_state, RailState::Expanded)
    }

    /// Returns whether tool call arguments and output previews are expanded (`Ctrl+O`).
    pub const fn are_tools_expanded(&self) -> bool {
        matches!(self.tool_fold, ToolFold::Expanded)
    }

    /// Returns the current [`ScrollMode`].
    pub const fn scroll_mode(&self) -> ScrollMode {
        self.scroll_mode
    }

    /// Returns `true` when scrolled up with new unseen output at the bottom (`↓ New output`).
    pub const fn show_new_output_badge(&self) -> bool {
        matches!(
            self.scroll_mode,
            ScrollMode::Detached {
                unseen_output: true,
                ..
            }
        )
    }

    /// Returns the currently focused pane.
    pub const fn focus(&self) -> FocusPane {
        self.focus
    }

    /// Explicitly sets focus to `pane`.
    pub fn set_focus(&mut self, pane: FocusPane) {
        self.focus = pane;
    }

    /// Returns the active primary view (`Transcript` or `Diff`).
    pub const fn main_view(&self) -> MainView {
        self.main_view
    }

    /// Returns the active modal [`Overlay`].
    pub const fn overlay(&self) -> Overlay {
        self.overlay
    }

    /// Returns the active interaction mode (`Build` or `Plan`).
    pub const fn interaction_mode(&self) -> InteractionMode {
        self.interaction_mode
    }

    /// Returns the active delivery mode (`Steer` or `Queue`).
    pub const fn delivery_mode(&self) -> DeliveryMode {
        self.delivery_mode
    }

    /// Returns the active harness backend.
    pub const fn active_harness(&self) -> HarnessKind {
        self.active_harness
    }

    /// Returns the active optional model identifier.
    pub fn active_model(&self) -> Option<&str> {
        self.active_model.as_deref()
    }

    /// Returns the composer input buffer.
    pub fn composer_text(&self) -> &str {
        &self.composer
    }

    /// Returns the composer cursor position in characters.
    pub const fn composer_cursor(&self) -> usize {
        self.composer_cursor
    }

    /// Returns the current destination for a local shell command.
    pub fn shell_origin(&self) -> ShellOrigin {
        ShellOrigin {
            thread_id: self.selected_thread.clone(),
            workspace_id: self
                .active_thread()
                .map(|thread| thread.workspace_id.clone())
                .or_else(|| self.active_workspace().map(|ws| ws.id.clone())),
        }
    }

    /// Returns locally captured `!cmd` outputs queued to attach to the next prompt.
    pub fn pending_shell_context(&self) -> &[ShellOutput] {
        self.pending_shell_context
            .get(&self.shell_origin())
            .map_or(&[], Vec::as_slice)
    }

    /// Returns the transient status banner message, if any.
    pub fn status_notice(&self) -> Option<&str> {
        self.status_notice.as_deref()
    }

    /// Returns the selected thread identifier, if any.
    pub fn selected_thread_id(&self) -> Option<&ThreadId> {
        self.selected_thread.as_ref()
    }

    /// Returns the selected [`Thread`] projection, if any.
    pub fn active_thread(&self) -> Option<&Thread> {
        self.selected_thread
            .as_ref()
            .and_then(|id| self.threads.get(id))
    }

    /// Returns the owning [`Workspace`] for the active thread (or first workspace if none selected).
    pub fn active_workspace(&self) -> Option<&Workspace> {
        if self.selected_thread.is_some() {
            return self.workspaces.get(&self.active_thread()?.workspace_id);
        }
        self.workspaces.values().next()
    }

    /// Returns the owning [`Project`] for the active workspace, if any.
    pub fn active_project(&self) -> Option<&Project> {
        self.active_workspace()
            .and_then(|ws| self.projects.get(&ws.project_id))
    }

    /// Returns transcript entries for the active thread (or scratch entries before selection).
    pub fn active_transcript(&self) -> &[TranscriptEntry] {
        match &self.selected_thread {
            Some(id) => self.transcripts.get(id),
            None => self
                .scratch_transcripts
                .get(&self.shell_origin().workspace_id),
        }
        .map_or(&[], Vec::as_slice)
    }

    /// Returns ephemeral live command output captured for the active thread, if non-empty.
    pub fn active_command_output(&self) -> Option<&str> {
        self.selected_thread
            .as_ref()
            .and_then(|id| self.live_command_output.get(id))
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    /// Returns pending approvals scoped to the active thread, ordered oldest first.
    pub fn active_pending_approvals(&self) -> Vec<&ApprovalRequest> {
        let Some(ref tid) = self.selected_thread else {
            return Vec::new();
        };
        let mut items: Vec<&ApprovalRequest> = self
            .approvals
            .values()
            .filter(|a| &a.thread_id == tid && a.status == ApprovalStatus::Pending)
            .collect();
        items.sort_by_key(|a| (a.created_at_ms, a.id.as_str()));
        items
    }

    /// Returns total pending approvals across all threads.
    pub fn total_pending_approvals(&self) -> usize {
        self.approvals
            .values()
            .filter(|a| a.status == ApprovalStatus::Pending)
            .count()
    }

    /// Returns total queued follow-up turns across all non-archived threads.
    pub fn total_queued_count(&self) -> usize {
        self.threads
            .values()
            .filter(|t| !t.archived)
            .map(|t| t.queue.len())
            .sum()
    }

    /// Returns the current diff payload, if loaded.
    pub const fn diff_state(&self) -> Option<&DiffGetResult> {
        self.diff_state.as_ref()
    }

    /// Returns the active [`DiffScope`].
    pub const fn diff_scope(&self) -> DiffScope {
        self.diff_scope
    }

    /// Returns the selected file index in the diff view.
    pub const fn diff_selected_file(&self) -> usize {
        self.diff_selected_file
    }

    /// Returns the vertical scroll offset in the diff view.
    pub const fn diff_scroll(&self) -> u16 {
        self.diff_scroll
    }

    /// Returns the currently highlighted index in the triage rail.
    pub const fn rail_cursor(&self) -> usize {
        self.rail_cursor
    }

    /// Groups non-archived threads into deterministic triage buckets (`Needs Attention`, `Running`,
    /// `Queued`, `Recent`).
    pub fn triage_sections(&self) -> Vec<(TriageBucket, Vec<&Thread>)> {
        let mut needs_attention = Vec::new();
        let mut running = Vec::new();
        let mut queued = Vec::new();
        let mut recent = Vec::new();

        for thread in self.threads.values() {
            if thread.archived {
                continue;
            }
            match classify_triage_bucket(thread, &self.approvals) {
                TriageBucket::NeedsAttention => needs_attention.push(thread),
                TriageBucket::Running => running.push(thread),
                TriageBucket::Queued => queued.push(thread),
                TriageBucket::Recent => recent.push(thread),
            }
        }

        let sort_threads = |list: &mut Vec<&Thread>| {
            list.sort_by(|a, b| {
                b.pinned
                    .cmp(&a.pinned)
                    .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
                    .then_with(|| a.id.as_str().cmp(b.id.as_str()))
            });
        };
        sort_threads(&mut needs_attention);
        sort_threads(&mut running);
        sort_threads(&mut queued);
        sort_threads(&mut recent);

        vec![
            (TriageBucket::NeedsAttention, needs_attention),
            (TriageBucket::Running, running),
            (TriageBucket::Queued, queued),
            (TriageBucket::Recent, recent),
        ]
    }

    /// Returns thread IDs in the exact top-to-bottom navigation order rendered in the rail.
    pub fn rail_thread_ids(&self) -> Vec<ThreadId> {
        self.triage_sections()
            .into_iter()
            .flat_map(|(_, items)| items.into_iter().map(|t| t.id.clone()))
            .collect()
    }

    /// Selects `thread_id`, synchronizes composer mode/harness defaults, resets scroll to bottom,
    /// and returns backend actions to subscribe, hydrate history, and mark visited.
    pub fn select_thread(&mut self, thread_id: ThreadId) -> Vec<AppAction> {
        self.selected_thread = Some(thread_id.clone());
        self.scroll_mode = ScrollMode::FollowTail;
        if self.main_view != MainView::Diff {
            self.diff_state = None;
            self.diff_selected_file = 0;
            self.diff_scroll = 0;
        }

        if let Some(thread) = self.threads.get(&thread_id) {
            self.interaction_mode = thread.interaction_mode;
            self.active_harness = thread.harness;
            self.active_model.clone_from(&thread.model);
        }

        let rail_ids = self.rail_thread_ids();
        if let Some(pos) = rail_ids.iter().position(|id| id == &thread_id) {
            self.rail_cursor = pos;
        }

        let mut actions = vec![
            AppAction::SubscribeThread {
                thread_id: thread_id.clone(),
            },
            AppAction::LoadThread {
                thread_id: thread_id.clone(),
            },
            AppAction::MarkVisited { thread_id },
        ];
        if self.main_view == MainView::Diff {
            actions.extend(self.request_diff());
        }
        actions
    }

    /// Applies an inbound [`BackendEvent`] to state and returns any follow-up actions (for example,
    /// auto-selecting and hydrating the first available thread after an initial snapshot).
    pub fn apply_backend_event(&mut self, event: BackendEvent) -> Vec<AppAction> {
        match event {
            BackendEvent::Connected {
                version,
                event_log_id,
                latest_seq,
            } => {
                self.connection = ConnectionStatus::Connected;
                self.server_version = Some(version);
                self.event_log_id = Some(event_log_id);
                self.latest_seq = latest_seq;
                Vec::new()
            }
            BackendEvent::Snapshot {
                event_log_id,
                latest_seq,
                projects,
                workspaces,
                threads,
                approvals,
            } => {
                self.connection = ConnectionStatus::Connected;
                self.event_log_id = Some(event_log_id);
                self.latest_seq = latest_seq;
                self.projects = projects.into_iter().map(|p| (p.id.clone(), p)).collect();
                self.workspaces = workspaces.into_iter().map(|w| (w.id.clone(), w)).collect();
                self.threads = threads.into_iter().map(|t| (t.id.clone(), t)).collect();
                self.approvals = approvals.into_iter().map(|a| (a.id.clone(), a)).collect();

                if self
                    .selected_thread
                    .as_ref()
                    .is_none_or(|id| !self.threads.contains_key(id))
                    && let Some(first_id) = self.rail_thread_ids().into_iter().next()
                {
                    return self.select_thread(first_id);
                }
                Vec::new()
            }
            BackendEvent::Event(envelope) => {
                self.apply_envelope(&envelope);
                Vec::new()
            }
            BackendEvent::CommandOutput(frame) => {
                self.apply_command_output(&frame);
                Vec::new()
            }
            BackendEvent::ServerError { code, message } => {
                self.status_notice = Some(format!("Server error ({code:?}): {message}"));
                Vec::new()
            }
            BackendEvent::Disconnected { reason } => {
                self.connection = ConnectionStatus::Offline;
                self.status_notice = Some(format!("Disconnected: {reason}"));
                Vec::new()
            }
        }
    }

    /// Applies an [`ActionOutcome`] produced by an asynchronous backend or local command task.
    pub fn apply_action_outcome(&mut self, outcome: ActionOutcome) {
        match outcome {
            ActionOutcome::ThreadLoaded(result) => {
                self.event_log_id = Some(result.event_log_id);
                self.latest_seq = self.latest_seq.max(result.latest_seq);
                let tid = result.thread.id.clone();
                self.projects
                    .insert(result.project.id.clone(), result.project);
                self.workspaces
                    .insert(result.workspace.id.clone(), result.workspace);
                self.threads.insert(tid.clone(), result.thread);
                for approval in result.approvals {
                    self.approvals.insert(approval.id.clone(), approval);
                }
                // Rebuild transcript cleanly from durable event page while preserving local shell
                // cards already appended in this session.
                let preserved_local: Vec<TranscriptEntry> = self
                    .transcripts
                    .remove(&tid)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| matches!(e, TranscriptEntry::LocalShell { .. }))
                    .collect();
                for env in &result.events {
                    self.apply_domain_event(&env.event, false);
                }
                if !preserved_local.is_empty() {
                    self.transcripts
                        .entry(tid)
                        .or_default()
                        .extend(preserved_local);
                }
            }
            ActionOutcome::ThreadCreated(created) => {
                let tid = created.thread.id.clone();
                let title = created.thread.title.clone();
                self.threads.insert(tid.clone(), created.thread);
                let _ = self.select_thread(tid);
                self.status_notice = Some(format!("Switched to thread: {title}"));
            }
            ActionOutcome::DiffLoaded {
                request_gen,
                result,
            } => {
                if self.main_view != MainView::Diff || request_gen != self.diff_request_gen {
                    return;
                }
                match result {
                    Ok(diff)
                        if diff.scope == self.diff_scope
                            && self.active_thread().is_some_and(|thread| {
                                thread.id == diff.thread_id
                                    && thread.workspace_id == diff.workspace_id
                            }) =>
                    {
                        self.diff_state = Some(*diff);
                    }
                    Ok(_) => {}
                    Err(message) => self.status_notice = Some(format!("Error: {message}")),
                }
            }
            ActionOutcome::ApprovalResolved(approval) => {
                self.approvals.insert(approval.id.clone(), *approval);
                self.status_notice = Some("Approval resolved".to_owned());
            }
            ActionOutcome::Notice(msg) => {
                self.status_notice = Some(msg);
            }
            ActionOutcome::Error(msg) => {
                self.status_notice = Some(format!("Error: {msg}"));
            }
        }
    }

    /// Records the output of a local `!cmd` or `!!cmd` command execution.
    pub fn apply_shell_output(&mut self, origin: ShellOrigin, output: ShellOutput) {
        if let Some(tid) = &origin.thread_id
            && self
                .threads
                .get(tid)
                .is_none_or(|thread| Some(&thread.workspace_id) != origin.workspace_id.as_ref())
        {
            return;
        }
        let is_active = self.shell_origin() == origin;
        let entry = TranscriptEntry::LocalShell {
            command: output.command.clone(),
            output: output.output.clone(),
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            truncated: output.truncated,
            attached_to_context: output.attach_to_context,
        };
        if let Some(tid) = &origin.thread_id {
            self.transcripts.entry(tid.clone()).or_default().push(entry);
        } else {
            self.scratch_transcripts
                .entry(origin.workspace_id.clone())
                .or_default()
                .push(entry);
        }

        if is_active {
            self.status_notice = Some(if output.attach_to_context {
                format!(
                    "Attached `!{}` output to next prompt context",
                    output.command
                )
            } else {
                format!(
                    "Ran local `!!{}` (excluded from agent context)",
                    output.command
                )
            });
            self.mark_active_transcript_output();
        }
        if output.attach_to_context {
            self.pending_shell_context
                .entry(origin)
                .or_default()
                .push(output);
        }
    }

    /// Handles a bracketed paste event into the composer.
    pub fn handle_paste(&mut self, text: &str) {
        if self.overlay != Overlay::None {
            return;
        }
        self.focus = FocusPane::Composer;
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        self.insert_composer_str(&normalized);
    }

    /// Processes a terminal key event and returns zero or more [`AppAction`]s to execute.
    pub fn handle_key(&mut self, key: KeyEvent) -> Vec<AppAction> {
        if key.kind == KeyEventKind::Release {
            return Vec::new();
        }

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('q' | 'Q'))
        {
            self.quit = true;
            return vec![AppAction::Quit];
        }

        if self.overlay != Overlay::None {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?' | 'q') | KeyCode::F(1)
            ) {
                self.overlay = Overlay::None;
            }
            return Vec::new();
        }

        // Explicitly never trap `Shift+Tab` (`BackTab`).
        if key.code == KeyCode::BackTab {
            return Vec::new();
        }

        if let Some(actions) = self.handle_global_shortcut(key) {
            return actions;
        }

        match self.focus {
            FocusPane::Composer => self.handle_composer_key(key),
            FocusPane::Transcript => self.handle_transcript_key(key),
            FocusPane::Rail => self.handle_rail_key(key),
            FocusPane::Diff => self.handle_diff_key(key),
        }
    }

    /// Formats the active thread's transcript into clean Markdown (used by `/copy` and `/export`).
    pub fn format_active_thread_markdown(&self) -> String {
        let mut out = String::new();
        if let Some(thread) = self.active_thread() {
            let _ = writeln!(out, "# {}\n", thread.title);
            let _ = writeln!(
                out,
                "- Thread: `{}`\n- Harness: `{:?}`\n- Mode: `{:?}`\n- Status: `{:?}`\n",
                thread.id, thread.harness, thread.interaction_mode, thread.status
            );
        } else {
            out.push_str("# OAP Session Transcript\n\n");
        }

        for entry in self.active_transcript() {
            match entry {
                TranscriptEntry::UserPrompt {
                    turn_id, prompt, ..
                } => {
                    let _ = writeln!(out, "## User (`{turn_id}`)\n\n{prompt}\n");
                }
                TranscriptEntry::AssistantMessage {
                    channel, content, ..
                } => {
                    let heading = match channel {
                        TurnDeltaChannel::Text => "Assistant",
                        TurnDeltaChannel::Reasoning => "Reasoning",
                    };
                    let _ = writeln!(out, "## {heading}\n\n{content}\n");
                }
                TranscriptEntry::ToolCall {
                    tool_name,
                    summary,
                    status,
                    output_preview,
                    ..
                } => {
                    let _ = writeln!(out, "### Tool `{tool_name}` ({status:?})\n\n{summary}\n");
                    if let Some(preview) = output_preview {
                        let _ = writeln!(out, "```text\n{preview}\n```\n");
                    }
                }
                TranscriptEntry::SystemNote { label, text, .. } => {
                    let _ = writeln!(out, "> **{label}**: {text}\n");
                }
                TranscriptEntry::LocalShell {
                    command,
                    output,
                    attached_to_context,
                    ..
                } => {
                    let prefix = if *attached_to_context { "!" } else { "!!" };
                    let _ = writeln!(
                        out,
                        "### Local `{prefix}{command}`\n\n```text\n{output}\n```\n"
                    );
                }
            }
        }
        out
    }

    fn handle_global_shortcut(&mut self, key: KeyEvent) -> Option<Vec<AppAction>> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);

        if key.code == KeyCode::F(1) {
            self.overlay = Overlay::Hotkeys;
            return Some(Vec::new());
        }

        if ctrl && !alt {
            return match key.code {
                KeyCode::Char('b' | 'B') => {
                    self.rail_state = match self.rail_state {
                        RailState::Expanded => {
                            if self.focus == FocusPane::Rail {
                                self.focus = FocusPane::Transcript;
                            }
                            RailState::Collapsed
                        }
                        RailState::Collapsed => RailState::Expanded,
                    };
                    Some(Vec::new())
                }
                KeyCode::Char('o' | 'O') => {
                    self.tool_fold = match self.tool_fold {
                        ToolFold::Collapsed => ToolFold::Expanded,
                        ToolFold::Expanded => ToolFold::Collapsed,
                    };
                    let label = if self.are_tools_expanded() {
                        "Expanded all tool outputs"
                    } else {
                        "Collapsed all tool outputs"
                    };
                    self.status_notice = Some(label.to_owned());
                    Some(Vec::new())
                }
                KeyCode::Char('p' | 'P') => {
                    self.cycle_harness_profile();
                    Some(Vec::new())
                }
                KeyCode::Char('c' | 'C') => Some(self.handle_ctrl_c()),
                _ => None,
            };
        }

        if alt && !ctrl {
            return match key.code {
                KeyCode::Char('m' | 'M') => Some(self.toggle_interaction_mode()),
                KeyCode::Char('d' | 'D') => Some(self.toggle_diff_view()),
                KeyCode::Char('q' | 'Q') => {
                    self.delivery_mode = match self.delivery_mode {
                        DeliveryMode::Steer => DeliveryMode::Queue,
                        DeliveryMode::Queue => DeliveryMode::Steer,
                    };
                    self.status_notice = Some(format!("Delivery mode: {:?}", self.delivery_mode));
                    Some(Vec::new())
                }
                KeyCode::Char('1') => {
                    Some(self.resolve_first_approval(ApprovalDecision::AllowOnce))
                }
                KeyCode::Char('2') => {
                    Some(self.resolve_first_approval(ApprovalDecision::AllowAlways))
                }
                KeyCode::Char('3') => Some(self.resolve_first_approval(ApprovalDecision::Reject)),
                _ => None,
            };
        }

        if key.code == KeyCode::Tab && key.modifiers == KeyModifiers::NONE {
            self.cycle_focus();
            return Some(Vec::new());
        }

        None
    }

    fn handle_ctrl_c(&mut self) -> Vec<AppAction> {
        if !self.composer.is_empty() {
            self.composer.clear();
            self.composer_cursor = 0;
            self.status_notice = Some("Cleared composer".to_owned());
            return Vec::new();
        }
        if let Some(thread) = self.active_thread()
            && matches!(
                thread.status,
                ThreadStatus::Working | ThreadStatus::Preparing | ThreadStatus::Waiting
            )
        {
            let thread_id = thread.id.clone();
            self.status_notice = Some("Interrupt requested".to_owned());
            return vec![AppAction::InterruptThread { thread_id }];
        }
        self.quit = true;
        vec![AppAction::Quit]
    }

    fn toggle_interaction_mode(&mut self) -> Vec<AppAction> {
        let next = match self.interaction_mode {
            InteractionMode::Build => InteractionMode::Plan,
            InteractionMode::Plan => InteractionMode::Build,
        };
        self.interaction_mode = next;
        if let Some(ref tid) = self.selected_thread
            && let Some(thread) = self.threads.get_mut(tid)
        {
            thread.interaction_mode = next;
        }
        self.status_notice = Some(format!("Mode: {next:?}"));
        self.selected_thread
            .clone()
            .map(|thread_id| {
                vec![AppAction::SetInteractionMode {
                    thread_id,
                    mode: next,
                }]
            })
            .unwrap_or_default()
    }

    fn toggle_diff_view(&mut self) -> Vec<AppAction> {
        self.main_view = match self.main_view {
            MainView::Transcript => {
                self.focus = FocusPane::Diff;
                MainView::Diff
            }
            MainView::Diff => {
                if self.focus == FocusPane::Diff {
                    self.focus = FocusPane::Transcript;
                }
                MainView::Transcript
            }
        };
        if self.main_view == MainView::Diff {
            return self.request_diff();
        }
        Vec::new()
    }

    fn request_diff(&mut self) -> Vec<AppAction> {
        self.diff_state = None;
        self.diff_selected_file = 0;
        self.diff_scroll = 0;
        let Some(thread_id) = self.selected_thread.clone() else {
            return Vec::new();
        };
        self.diff_request_gen = self.diff_request_gen.saturating_add(1);
        vec![AppAction::LoadDiff {
            thread_id,
            scope: self.diff_scope,
            request_gen: self.diff_request_gen,
        }]
    }

    fn cycle_harness_profile(&mut self) {
        self.harness_profile_idx = (self.harness_profile_idx + 1) % HARNESS_PROFILES.len();
        if let Some(profile) = HARNESS_PROFILES.get(self.harness_profile_idx) {
            self.active_harness = profile.harness;
            self.active_model = profile.model.map(str::to_owned);
            self.status_notice = Some(format!("Harness profile: {}", profile.label));
        }
    }

    fn cycle_focus(&mut self) {
        let content_pane = match self.main_view {
            MainView::Transcript => FocusPane::Transcript,
            MainView::Diff => FocusPane::Diff,
        };
        self.focus = match self.focus {
            FocusPane::Composer => content_pane,
            FocusPane::Transcript | FocusPane::Diff => {
                if self.is_rail_visible() {
                    FocusPane::Rail
                } else {
                    FocusPane::Composer
                }
            }
            FocusPane::Rail => FocusPane::Composer,
        };
    }

    fn resolve_first_approval(&mut self, decision: ApprovalDecision) -> Vec<AppAction> {
        let Some(approval_id) = self
            .active_pending_approvals()
            .first()
            .map(|a| a.id.clone())
        else {
            return Vec::new();
        };
        if let Some(record) = self.approvals.get_mut(&approval_id) {
            record.status = match decision {
                ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => {
                    ApprovalStatus::Approved
                }
                ApprovalDecision::Reject => ApprovalStatus::Rejected,
            };
            record.decision = Some(decision);
        }
        if let Some(ref tid) = self.selected_thread {
            let still_pending = self
                .approvals
                .values()
                .any(|a| &a.thread_id == tid && a.status == ApprovalStatus::Pending);
            if let Some(thread) = self.threads.get_mut(tid) {
                thread.has_pending_approval = still_pending;
            }
        }
        self.status_notice = Some(format!("Submitted approval decision: {decision:?}"));
        vec![AppAction::ResolveApproval {
            approval_id,
            decision,
        }]
    }

    fn handle_composer_key(&mut self, key: KeyEvent) -> Vec<AppAction> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);

        match key.code {
            KeyCode::Esc => {
                self.focus = match self.main_view {
                    MainView::Transcript => FocusPane::Transcript,
                    MainView::Diff => FocusPane::Diff,
                };
                Vec::new()
            }
            KeyCode::Enter => {
                if shift || alt {
                    self.insert_composer_char('\n');
                    Vec::new()
                } else {
                    self.submit_composer()
                }
            }
            KeyCode::Backspace => {
                self.delete_char_before_cursor();
                Vec::new()
            }
            KeyCode::Delete => {
                self.delete_char_at_cursor();
                Vec::new()
            }
            KeyCode::Left => {
                self.composer_cursor = self.composer_cursor.saturating_sub(1);
                Vec::new()
            }
            KeyCode::Right => {
                let len = self.composer.chars().count();
                self.composer_cursor = (self.composer_cursor + 1).min(len);
                Vec::new()
            }
            KeyCode::Home => {
                self.composer_cursor = 0;
                Vec::new()
            }
            KeyCode::End => {
                self.composer_cursor = self.composer.chars().count();
                Vec::new()
            }
            KeyCode::PageUp => {
                self.scroll_transcript_up(10);
                Vec::new()
            }
            KeyCode::PageDown => {
                self.scroll_transcript_down(10);
                Vec::new()
            }
            KeyCode::Char('a') if ctrl => {
                self.composer_cursor = 0;
                Vec::new()
            }
            KeyCode::Char('e') if ctrl => {
                self.composer_cursor = self.composer.chars().count();
                Vec::new()
            }
            KeyCode::Char('u') if ctrl => {
                self.composer.clear();
                self.composer_cursor = 0;
                Vec::new()
            }
            KeyCode::Char('w') if ctrl => {
                self.delete_word_before_cursor();
                Vec::new()
            }
            KeyCode::Char(ch) if !ctrl && !alt => {
                self.insert_composer_char(ch);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn handle_transcript_key(&mut self, key: KeyEvent) -> Vec<AppAction> {
        if let Some(actions) = self.handle_non_composer_common_key(key) {
            return actions;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.scroll_transcript_up(1),
            KeyCode::Down | KeyCode::Char('j') => self.scroll_transcript_down(1),
            KeyCode::PageUp => self.scroll_transcript_up(10),
            KeyCode::PageDown => self.scroll_transcript_down(10),
            KeyCode::Char('u') if ctrl => self.scroll_transcript_up(10),
            KeyCode::Char('d') if ctrl => self.scroll_transcript_down(10),
            KeyCode::Home | KeyCode::Char('g') => {
                self.scroll_mode = ScrollMode::Detached {
                    offset: 0,
                    unseen_output: false,
                };
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.scroll_mode = ScrollMode::FollowTail;
            }
            _ => {}
        }
        Vec::new()
    }

    fn handle_rail_key(&mut self, key: KeyEvent) -> Vec<AppAction> {
        if let Some(actions) = self.handle_non_composer_common_key(key) {
            return actions;
        }
        let ids = self.rail_thread_ids();
        if ids.is_empty() {
            return Vec::new();
        }
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.rail_cursor = self.rail_cursor.saturating_sub(1);
                Vec::new()
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.rail_cursor = (self.rail_cursor + 1).min(ids.len().saturating_sub(1));
                Vec::new()
            }
            KeyCode::Enter => {
                let idx = self.rail_cursor.min(ids.len().saturating_sub(1));
                if let Some(tid) = ids.get(idx).cloned() {
                    self.focus = FocusPane::Transcript;
                    return self.select_thread(tid);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn handle_diff_key(&mut self, key: KeyEvent) -> Vec<AppAction> {
        if key.code == KeyCode::Esc {
            self.main_view = MainView::Transcript;
            self.focus = FocusPane::Transcript;
            return Vec::new();
        }
        if let Some(actions) = self.handle_non_composer_common_key(key) {
            return actions;
        }
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.diff_scroll = self.diff_scroll.saturating_sub(1);
                Vec::new()
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.diff_scroll = self.diff_scroll.saturating_add(1);
                Vec::new()
            }
            KeyCode::PageUp => {
                self.diff_scroll = self.diff_scroll.saturating_sub(10);
                Vec::new()
            }
            KeyCode::PageDown => {
                self.diff_scroll = self.diff_scroll.saturating_add(10);
                Vec::new()
            }
            KeyCode::Char('[') => {
                self.diff_selected_file = self.diff_selected_file.saturating_sub(1);
                self.diff_scroll = 0;
                Vec::new()
            }
            KeyCode::Char(']') => {
                let count = self.diff_state.as_ref().map_or(0, |d| d.files.len());
                if count > 0 {
                    self.diff_selected_file = (self.diff_selected_file + 1).min(count - 1);
                    self.diff_scroll = 0;
                }
                Vec::new()
            }
            KeyCode::Char('s') => {
                self.diff_scope = match self.diff_scope {
                    DiffScope::Turn => DiffScope::Uncommitted,
                    DiffScope::Uncommitted => DiffScope::Branch,
                    DiffScope::Branch => DiffScope::Turn,
                };
                self.request_diff()
            }
            _ => Vec::new(),
        }
    }

    fn handle_non_composer_common_key(&mut self, key: KeyEvent) -> Option<Vec<AppAction>> {
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return None;
        }
        match key.code {
            KeyCode::Char('?') => {
                self.overlay = Overlay::Hotkeys;
                Some(Vec::new())
            }
            KeyCode::Char('1') if !self.active_pending_approvals().is_empty() => {
                Some(self.resolve_first_approval(ApprovalDecision::AllowOnce))
            }
            KeyCode::Char('2') if !self.active_pending_approvals().is_empty() => {
                Some(self.resolve_first_approval(ApprovalDecision::AllowAlways))
            }
            KeyCode::Char('3') if !self.active_pending_approvals().is_empty() => {
                Some(self.resolve_first_approval(ApprovalDecision::Reject))
            }
            KeyCode::Char('i') => {
                self.focus = FocusPane::Composer;
                Some(Vec::new())
            }
            KeyCode::Char('q') => {
                self.quit = true;
                Some(vec![AppAction::Quit])
            }
            _ => None,
        }
    }

    fn submit_composer(&mut self) -> Vec<AppAction> {
        let raw = std::mem::take(&mut self.composer);
        self.composer_cursor = 0;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }

        if let Some(cmd) = trimmed.strip_prefix('!') {
            let (command, attach_to_context) = cmd
                .strip_prefix('!')
                .map_or((cmd.trim(), true), |local| (local.trim(), false));
            if command.is_empty() {
                let prefix = if attach_to_context { "!" } else { "!!" };
                self.status_notice = Some(format!("Usage: {prefix}<shell command>"));
                return Vec::new();
            }
            let Some(workspace) = self.active_workspace() else {
                self.status_notice = Some("No active workspace for local command".to_owned());
                return Vec::new();
            };
            return vec![AppAction::RunLocalShell {
                origin: self.shell_origin(),
                command: command.to_owned(),
                cwd: Some(PathBuf::from(&workspace.path)),
                attach_to_context,
            }];
        }

        if let Some(slash) = trimmed.strip_prefix('/') {
            return self.handle_slash_command(slash);
        }

        let prompt = self.compose_prompt_with_shell_context(trimmed);
        if let Some(thread_id) = self.selected_thread.clone() {
            vec![AppAction::SendPrompt {
                thread_id,
                prompt,
                delivery_mode: self.delivery_mode,
                interaction_mode: self.interaction_mode,
                harness: self.active_harness,
                model: self.active_model.clone(),
            }]
        } else if let Some(workspace_id) = self.active_workspace().map(|w| w.id.clone()) {
            vec![AppAction::CreateThreadWithPrompt {
                workspace_id,
                prompt,
                interaction_mode: self.interaction_mode,
                harness: self.active_harness,
                model: self.active_model.clone(),
            }]
        } else {
            self.status_notice = Some("No active thread or workspace available".to_owned());
            Vec::new()
        }
    }

    fn compose_prompt_with_shell_context(&mut self, prompt: &str) -> String {
        let Some(attached) = self.pending_shell_context.remove(&self.shell_origin()) else {
            return prompt.to_owned();
        };
        let mut out = String::new();
        for item in attached {
            let _ = writeln!(
                out,
                "[Local command context: `!{}`]\n```text\n{}\n```\n",
                item.command, item.output
            );
        }
        out.push_str(prompt);
        out
    }

    fn handle_slash_command(&mut self, raw: &str) -> Vec<AppAction> {
        let (head, rest) = raw.split_once(char::is_whitespace).unwrap_or((raw, ""));
        let name = head.to_ascii_lowercase();
        let trimmed_rest = rest.trim();
        let arg = (!trimmed_rest.is_empty()).then_some(trimmed_rest);

        match name.as_str() {
            "copy" => {
                let text = self.latest_copyable_text();
                let osc = encode_osc52_clipboard(&text);
                let byte_len = text.len();
                self.status_notice = Some(format!("Copied {byte_len} bytes via OSC 52"));
                vec![AppAction::CopyOsc52 {
                    osc52_sequence: osc,
                    byte_len,
                }]
            }
            "export" => {
                let Some(thread_id) = self.selected_thread.clone() else {
                    self.status_notice = Some("Select a thread before running /export".to_owned());
                    return Vec::new();
                };
                let markdown = self.format_active_thread_markdown();
                let path = arg.map(PathBuf::from);
                vec![AppAction::ExportThread {
                    thread_id,
                    path,
                    markdown,
                }]
            }
            "tree" => {
                let Some(thread) = self.active_thread().cloned() else {
                    self.status_notice = Some("Select a thread before running /tree".to_owned());
                    return Vec::new();
                };
                let title =
                    Some(arg.map_or_else(|| format!("{} (branch)", thread.title), str::to_owned));
                self.status_notice = Some("Forking thread branch via thread.create...".to_owned());
                vec![AppAction::ForkThread {
                    workspace_id: thread.workspace_id,
                    parent_thread_id: thread.id,
                    title,
                    harness: self.active_harness,
                    model: self.active_model.clone(),
                    interaction_mode: self.interaction_mode,
                }]
            }
            "hotkeys" | "help" => {
                self.overlay = Overlay::Hotkeys;
                Vec::new()
            }
            "clear" => {
                self.composer.clear();
                self.composer_cursor = 0;
                self.pending_shell_context.remove(&self.shell_origin());
                self.status_notice = Some("Cleared composer and attached shell context".to_owned());
                Vec::new()
            }
            "steer" => {
                self.delivery_mode = DeliveryMode::Steer;
                self.status_notice = Some("Delivery mode: Steer".to_owned());
                Vec::new()
            }
            "queue" => {
                self.delivery_mode = DeliveryMode::Queue;
                self.status_notice = Some("Delivery mode: Queue".to_owned());
                Vec::new()
            }
            "diff" => self.toggle_diff_view(),
            "theme" => {
                let next = match arg {
                    Some(raw_theme) => raw_theme.parse::<TuiTheme>().unwrap_or(self.theme),
                    None => self.theme.toggle(),
                };
                self.theme = next;
                self.status_notice = Some(format!("Theme: {next}"));
                Vec::new()
            }
            _ => {
                self.status_notice =
                    Some(format!("Unknown slash command `/{name}` (try /hotkeys)"));
                Vec::new()
            }
        }
    }

    fn latest_copyable_text(&self) -> String {
        for entry in self.active_transcript().iter().rev() {
            if let TranscriptEntry::AssistantMessage {
                channel: TurnDeltaChannel::Text,
                content,
                ..
            } = entry
                && !content.is_empty()
            {
                return content.clone();
            }
        }
        self.format_active_thread_markdown()
    }

    fn apply_envelope(&mut self, envelope: &EventEnvelope) {
        self.event_log_id = Some(envelope.event_log_id.clone());
        self.latest_seq = self.latest_seq.max(envelope.seq);
        self.apply_domain_event(&envelope.event, true);
    }

    fn apply_command_output(&mut self, frame: &CommandOutputFrame) {
        let buf = self
            .live_command_output
            .entry(frame.thread_id.clone())
            .or_default();
        buf.push_str(&frame.data);
        if buf.len() > MAX_COMMAND_OUTPUT_CHARS {
            let mut cut = buf.len() - MAX_COMMAND_OUTPUT_CHARS;
            while cut < buf.len() && !buf.is_char_boundary(cut) {
                cut += 1;
            }
            buf.drain(..cut);
        }
        if self.selected_thread.as_ref() == Some(&frame.thread_id) {
            self.mark_active_transcript_output();
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_domain_event(&mut self, event: &DomainEvent, live: bool) {
        let active_match = event
            .thread_id()
            .is_some_and(|tid| self.selected_thread.as_ref() == Some(tid));

        match event {
            DomainEvent::ProjectRegistered { project } => {
                self.projects.insert(project.id.clone(), project.clone());
            }
            DomainEvent::WorkspaceCreated { workspace }
            | DomainEvent::WorkspaceUpdated { workspace } => {
                self.workspaces
                    .insert(workspace.id.clone(), workspace.clone());
            }
            DomainEvent::ThreadCreated { thread } | DomainEvent::ThreadUpdated { thread } => {
                let is_selected = self.selected_thread.as_ref() == Some(&thread.id);
                self.threads.insert(thread.id.clone(), thread.clone());
                if is_selected {
                    self.interaction_mode = thread.interaction_mode;
                }
            }
            DomainEvent::TurnStarted {
                thread_id,
                turn_id,
                prompt,
                interaction_mode,
                harness,
                model,
                started_at_ms,
                ..
            } => {
                let entries = self.transcripts.entry(thread_id.clone()).or_default();
                let already_present = entries.iter().any(|e| {
                    matches!(e, TranscriptEntry::UserPrompt { turn_id: tid, .. } if tid == turn_id)
                });
                if !already_present {
                    entries.push(TranscriptEntry::UserPrompt {
                        turn_id: turn_id.clone(),
                        prompt: prompt.clone(),
                        interaction_mode: *interaction_mode,
                        harness: *harness,
                        model: model.clone(),
                        started_at_ms: *started_at_ms,
                    });
                }
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::TurnDelta {
                thread_id,
                turn_id,
                item_id,
                channel,
                delta,
            } => {
                let entries = self.transcripts.entry(thread_id.clone()).or_default();
                if let Some(TranscriptEntry::AssistantMessage { content, .. }) =
                    entries.iter_mut().rev().find(|e| {
                        matches!(
                            e,
                            TranscriptEntry::AssistantMessage {
                                turn_id: t,
                                item_id: i,
                                channel: c,
                                ..
                            } if t == turn_id && i == item_id && c == channel
                        )
                    })
                {
                    content.push_str(delta);
                } else {
                    entries.push(TranscriptEntry::AssistantMessage {
                        turn_id: turn_id.clone(),
                        item_id: item_id.clone(),
                        channel: *channel,
                        content: delta.clone(),
                    });
                }
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::TurnMessage {
                thread_id,
                turn_id,
                item_id,
                role,
                content,
                ..
            } => {
                let entries = self.transcripts.entry(thread_id.clone()).or_default();
                match role {
                    MessageRole::Assistant => {
                        if let Some(TranscriptEntry::AssistantMessage {
                            content: existing, ..
                        }) = entries.iter_mut().rev().find(|e| {
                            matches!(
                                e,
                                TranscriptEntry::AssistantMessage {
                                    turn_id: t,
                                    item_id: i,
                                    channel: TurnDeltaChannel::Text,
                                    ..
                                } if t == turn_id && i == item_id
                            )
                        }) {
                            existing.clone_from(content);
                        } else {
                            entries.push(TranscriptEntry::AssistantMessage {
                                turn_id: turn_id.clone(),
                                item_id: item_id.clone(),
                                channel: TurnDeltaChannel::Text,
                                content: content.clone(),
                            });
                        }
                    }
                    MessageRole::User => {
                        let dup = entries.iter().any(|e| {
                            matches!(
                                e,
                                TranscriptEntry::UserPrompt {
                                    turn_id: t,
                                    prompt,
                                    ..
                                } if t == turn_id && prompt == content
                            )
                        });
                        if !dup {
                            entries.push(TranscriptEntry::UserPrompt {
                                turn_id: turn_id.clone(),
                                prompt: content.clone(),
                                interaction_mode: self.interaction_mode,
                                harness: self.active_harness,
                                model: self.active_model.clone(),
                                started_at_ms: 0,
                            });
                        }
                    }
                    MessageRole::System => {
                        entries.push(TranscriptEntry::SystemNote {
                            label: "SYSTEM".to_owned(),
                            text: content.clone(),
                            severity: NoteSeverity::Neutral,
                        });
                    }
                }
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::ToolStarted {
                thread_id,
                turn_id,
                item_id,
                tool_name,
                summary,
                arguments_redacted,
                ..
            } => {
                let entries = self.transcripts.entry(thread_id.clone()).or_default();
                entries.push(TranscriptEntry::ToolCall {
                    turn_id: turn_id.clone(),
                    item_id: item_id.clone(),
                    tool_name: tool_name.clone(),
                    summary: summary.clone(),
                    arguments_redacted: arguments_redacted.clone(),
                    status: ToolCallState::Running,
                    output_preview: None,
                    duration_ms: None,
                });
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::ToolCompleted {
                thread_id,
                turn_id,
                item_id,
                tool_name,
                status,
                summary,
                output_preview,
                duration_ms,
                ..
            } => {
                let entries = self.transcripts.entry(thread_id.clone()).or_default();
                if let Some(TranscriptEntry::ToolCall {
                    summary: existing_summary,
                    status: existing_status,
                    output_preview: existing_output,
                    duration_ms: existing_duration,
                    ..
                }) = entries.iter_mut().rev().find(|e| {
                    matches!(
                        e,
                        TranscriptEntry::ToolCall {
                            turn_id: t,
                            item_id: i,
                            ..
                        } if t == turn_id && i == item_id
                    )
                }) {
                    existing_summary.clone_from(summary);
                    *existing_status = ToolCallState::Completed(*status);
                    existing_output.clone_from(output_preview);
                    *existing_duration = Some(*duration_ms);
                } else {
                    entries.push(TranscriptEntry::ToolCall {
                        turn_id: turn_id.clone(),
                        item_id: item_id.clone(),
                        tool_name: tool_name.clone(),
                        summary: summary.clone(),
                        arguments_redacted: None,
                        status: ToolCallState::Completed(*status),
                        output_preview: output_preview.clone(),
                        duration_ms: Some(*duration_ms),
                    });
                }
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::TurnQueueUpdated { thread_id, queue } => {
                if let Some(thread) = self.threads.get_mut(thread_id) {
                    thread.queue.clone_from(queue);
                }
            }
            DomainEvent::TurnCompleted {
                thread_id,
                status,
                summary,
                error_code,
                duration_ms,
                ..
            } => {
                self.live_command_output.remove(thread_id);
                let is_exception = !matches!(status, TurnCompletionStatus::Succeeded);
                if is_exception || summary.as_ref().is_some_and(|s| !s.is_empty()) {
                    let severity = match status {
                        TurnCompletionStatus::Succeeded => NoteSeverity::Neutral,
                        TurnCompletionStatus::Interrupted | TurnCompletionStatus::Limited => {
                            NoteSeverity::Warn
                        }
                        TurnCompletionStatus::Failed | TurnCompletionStatus::Blocked => {
                            NoteSeverity::Danger
                        }
                    };
                    let mut text = format!("Turn {status:?} ({duration_ms}ms)");
                    if let Some(code) = error_code {
                        let _ = write!(text, " [{code:?}]");
                    }
                    if let Some(detail) = summary
                        && !detail.is_empty()
                    {
                        let _ = write!(text, ": {detail}");
                    }
                    self.transcripts.entry(thread_id.clone()).or_default().push(
                        TranscriptEntry::SystemNote {
                            label: "TURN".to_owned(),
                            text,
                            severity,
                        },
                    );
                    if live && active_match {
                        self.mark_active_transcript_output();
                    }
                }
            }
            DomainEvent::ApprovalRequested { approval } => {
                self.approvals.insert(approval.id.clone(), approval.clone());
                if let Some(thread) = self.threads.get_mut(&approval.thread_id) {
                    thread.has_pending_approval = true;
                }
            }
            DomainEvent::ApprovalResolved {
                approval_id,
                thread_id,
                decision,
                feedback,
                resolved_at_ms,
                ..
            } => {
                if let Some(record) = self.approvals.get_mut(approval_id) {
                    record.status = match decision {
                        ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => {
                            ApprovalStatus::Approved
                        }
                        ApprovalDecision::Reject => ApprovalStatus::Rejected,
                    };
                    record.decision = Some(*decision);
                    record.feedback.clone_from(feedback);
                    record.resolved_at_ms = Some(*resolved_at_ms);
                }
                let still_pending = self
                    .approvals
                    .values()
                    .any(|a| &a.thread_id == thread_id && a.status == ApprovalStatus::Pending);
                if let Some(thread) = self.threads.get_mut(thread_id) {
                    thread.has_pending_approval = still_pending;
                }
            }
            DomainEvent::CheckpointCaptured {
                thread_id,
                files_changed,
                insertions,
                deletions,
                skipped_non_git,
                ..
            } => {
                if !skipped_non_git.unwrap_or(false) {
                    self.transcripts.entry(thread_id.clone()).or_default().push(
                        TranscriptEntry::SystemNote {
                            label: "CHECKPOINT".to_owned(),
                            text: format!(
                                "{files_changed} files changed (+{insertions} -{deletions})"
                            ),
                            severity: NoteSeverity::Success,
                        },
                    );
                    if live && active_match {
                        self.mark_active_transcript_output();
                    }
                }
            }
            DomainEvent::CheckpointFailed {
                thread_id, message, ..
            } => {
                self.transcripts.entry(thread_id.clone()).or_default().push(
                    TranscriptEntry::SystemNote {
                        label: "CHECKPOINT FAILED".to_owned(),
                        text: message.clone(),
                        severity: NoteSeverity::Danger,
                    },
                );
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::SecurityRedacted {
                thread_id,
                reason_code,
                detail_summary,
                ..
            } => {
                self.transcripts.entry(thread_id.clone()).or_default().push(
                    TranscriptEntry::SystemNote {
                        label: "SECURITY REDACTED".to_owned(),
                        text: format!("[{reason_code}] {detail_summary}"),
                        severity: NoteSeverity::Warn,
                    },
                );
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::SecurityBlocked {
                thread_id,
                reason_code,
                detail_summary,
                ..
            } => {
                self.transcripts.entry(thread_id.clone()).or_default().push(
                    TranscriptEntry::SystemNote {
                        label: "SECURITY BLOCKED".to_owned(),
                        text: format!("[{reason_code}] {detail_summary}"),
                        severity: NoteSeverity::Danger,
                    },
                );
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::GitCommitted {
                thread_id: Some(tid),
                commit_sha,
                branch,
                summary,
                ..
            } => {
                let short_sha: String = commit_sha.chars().take(8).collect();
                self.transcripts.entry(tid.clone()).or_default().push(
                    TranscriptEntry::SystemNote {
                        label: "GIT COMMIT".to_owned(),
                        text: format!("{branch}@{short_sha} — {summary}"),
                        severity: NoteSeverity::Success,
                    },
                );
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::GitPrOpened {
                thread_id: Some(tid),
                pr_number,
                pr_url,
                ..
            } => {
                self.transcripts.entry(tid.clone()).or_default().push(
                    TranscriptEntry::SystemNote {
                        label: "PULL REQUEST".to_owned(),
                        text: format!("#{pr_number} {pr_url}"),
                        severity: NoteSeverity::Success,
                    },
                );
                if live && active_match {
                    self.mark_active_transcript_output();
                }
            }
            DomainEvent::TurnQueued { .. }
            | DomainEvent::ContextEditAppended { .. }
            | DomainEvent::GitCommitted {
                thread_id: None, ..
            }
            | DomainEvent::GitPrOpened {
                thread_id: None, ..
            } => {}
        }
    }

    fn mark_active_transcript_output(&mut self) {
        if let ScrollMode::Detached {
            ref mut unseen_output,
            ..
        } = self.scroll_mode
        {
            *unseen_output = true;
        }
    }

    fn estimated_transcript_lines(&self) -> usize {
        let wrap_cols = usize::from(self.viewport_width.saturating_sub(6).max(20));
        let wrapped = |text: &str| -> usize {
            text.lines()
                .map(|line| line.chars().count().div_ceil(wrap_cols).max(1))
                .sum::<usize>()
                .max(1)
        };
        let mut count = 0usize;
        for entry in self.active_transcript() {
            match entry {
                TranscriptEntry::UserPrompt { prompt, .. } => {
                    count += 2 + wrapped(prompt);
                }
                TranscriptEntry::AssistantMessage { content, .. } => {
                    count += 2 + wrapped(content);
                }
                TranscriptEntry::ToolCall {
                    arguments_redacted,
                    output_preview,
                    ..
                } => {
                    count += 1;
                    if self.are_tools_expanded() {
                        if let Some(args) = arguments_redacted {
                            count += 1 + wrapped(args);
                        }
                        if let Some(out) = output_preview {
                            count += 1 + wrapped(out);
                        }
                    }
                }
                TranscriptEntry::SystemNote { text, .. } => {
                    count += wrapped(text);
                }
                TranscriptEntry::LocalShell { output, .. } => {
                    count += 2 + wrapped(output);
                }
            }
        }
        if let Some(cmd_out) = self.active_command_output() {
            count += 1 + wrapped(cmd_out);
        }
        count
    }

    fn max_transcript_scroll(&self) -> u16 {
        let visible_rows = usize::from(self.viewport_height.saturating_sub(8).max(4));
        let total = self.estimated_transcript_lines();
        let max_off = total.saturating_sub(visible_rows);
        u16::try_from(max_off).unwrap_or(u16::MAX)
    }

    fn scroll_transcript_up(&mut self, lines: u16) {
        let max_scroll = self.max_transcript_scroll();
        let current = match self.scroll_mode {
            ScrollMode::FollowTail => max_scroll,
            ScrollMode::Detached { offset, .. } => offset,
        };
        self.scroll_mode = ScrollMode::Detached {
            offset: current.saturating_sub(lines),
            unseen_output: false,
        };
    }

    fn scroll_transcript_down(&mut self, lines: u16) {
        let max_scroll = self.max_transcript_scroll();
        if let ScrollMode::Detached {
            offset,
            unseen_output,
        } = self.scroll_mode
        {
            let next = offset.saturating_add(lines);
            if next >= max_scroll {
                self.scroll_mode = ScrollMode::FollowTail;
            } else {
                self.scroll_mode = ScrollMode::Detached {
                    offset: next,
                    unseen_output,
                };
            }
        }
    }

    fn composer_byte_index(&self, char_idx: usize) -> usize {
        self.composer
            .char_indices()
            .nth(char_idx)
            .map_or(self.composer.len(), |(idx, _)| idx)
    }

    fn insert_composer_char(&mut self, ch: char) {
        let byte_idx = self.composer_byte_index(self.composer_cursor);
        self.composer.insert(byte_idx, ch);
        self.composer_cursor += 1;
    }

    fn insert_composer_str(&mut self, text: &str) {
        let byte_idx = self.composer_byte_index(self.composer_cursor);
        self.composer.insert_str(byte_idx, text);
        self.composer_cursor += text.chars().count();
    }

    fn delete_char_before_cursor(&mut self) {
        if self.composer_cursor == 0 {
            return;
        }
        let end = self.composer_byte_index(self.composer_cursor);
        let start = self.composer_byte_index(self.composer_cursor - 1);
        self.composer.replace_range(start..end, "");
        self.composer_cursor -= 1;
    }

    fn delete_char_at_cursor(&mut self) {
        let len = self.composer.chars().count();
        if self.composer_cursor >= len {
            return;
        }
        let start = self.composer_byte_index(self.composer_cursor);
        let end = self.composer_byte_index(self.composer_cursor + 1);
        self.composer.replace_range(start..end, "");
    }

    fn delete_word_before_cursor(&mut self) {
        while self.composer_cursor > 0 {
            let start = self.composer_byte_index(self.composer_cursor - 1);
            let ch = self.composer[start..].chars().next();
            if ch.is_some_and(char::is_whitespace) {
                self.delete_char_before_cursor();
            } else {
                break;
            }
        }
        while self.composer_cursor > 0 {
            let start = self.composer_byte_index(self.composer_cursor - 1);
            let ch = self.composer[start..].chars().next();
            if ch.is_some_and(|c| !c.is_whitespace()) {
                self.delete_char_before_cursor();
            } else {
                break;
            }
        }
    }
}

fn classify_triage_bucket(
    thread: &Thread,
    approvals: &BTreeMap<ApprovalId, ApprovalRequest>,
) -> TriageBucket {
    let has_pending = thread.has_pending_approval
        || approvals
            .values()
            .any(|a| a.thread_id == thread.id && a.status == ApprovalStatus::Pending);
    if has_pending
        || matches!(
            thread.status,
            ThreadStatus::Approval
                | ThreadStatus::Input
                | ThreadStatus::Action
                | ThreadStatus::Request
                | ThreadStatus::Failed
        )
        || thread.has_unseen_failure
        || thread.woke
    {
        return TriageBucket::NeedsAttention;
    }
    if matches!(
        thread.status,
        ThreadStatus::Working
            | ThreadStatus::Waiting
            | ThreadStatus::Preparing
            | ThreadStatus::Connecting
            | ThreadStatus::Reconnecting
    ) {
        return TriageBucket::Running;
    }
    if !thread.queue.is_empty() {
        return TriageBucket::Queued;
    }
    TriageBucket::Recent
}

/// Runs a local shell command safely with bounded execution timeout, bounded memory capture,
/// stripped `OAP_AUTH_TOKEN`, and `kill_on_drop(true)`.
pub async fn run_bounded_shell(
    command: &str,
    cwd: Option<&Path>,
    timeout: Duration,
    max_bytes: usize,
    attach_to_context: bool,
) -> ShellOutput {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(command)
        .env_remove("OAP_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return ShellOutput {
                command: command.to_owned(),
                output: format!("failed to spawn command: {err}"),
                exit_code: None,
                timed_out: false,
                truncated: false,
                attach_to_context,
            };
        }
    };

    // The shell may exit while a descendant still owns either output pipe.
    #[cfg(unix)]
    let process_group = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let work = async {
        tokio::join!(
            read_bounded(stdout, max_bytes),
            read_bounded(stderr, max_bytes),
            child.wait()
        )
    };

    if let Ok(((out_bytes, out_trunc), (err_bytes, err_trunc), status_res)) =
        tokio::time::timeout(timeout, work).await
    {
        let mut combined = String::from_utf8_lossy(&out_bytes).into_owned();
        let err_text = String::from_utf8_lossy(&err_bytes);
        if !err_text.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&err_text);
        }
        let truncated = out_trunc || err_trunc;
        if truncated {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str("[output truncated]");
        }
        let exit_code = status_res.ok().and_then(|s| s.code());
        ShellOutput {
            command: command.to_owned(),
            output: combined.trim_end().to_owned(),
            exit_code,
            timed_out: false,
            truncated,
            attach_to_context,
        }
    } else {
        #[cfg(unix)]
        if let Some(group) = process_group {
            let _ = Command::new("/bin/kill")
                .args(["-KILL", "--", &format!("-{group}")])
                .stderr(Stdio::null())
                .status()
                .await;
        }
        let _ = child.start_kill();
        let _ = child.wait().await;
        ShellOutput {
            command: command.to_owned(),
            output: format!("command timed out after {}ms", timeout.as_millis()),
            exit_code: None,
            timed_out: true,
            truncated: false,
            attach_to_context,
        }
    }
}

async fn read_bounded<R>(reader: Option<R>, max_bytes: usize) -> (Vec<u8>, bool)
where
    R: AsyncRead + Unpin,
{
    let Some(mut reader) = reader else {
        return (Vec::new(), false);
    };
    let mut collected = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 4096];

    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(collected.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    collected.extend_from_slice(&buf[..take]);
                    if n > take {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }

    (collected, truncated)
}
