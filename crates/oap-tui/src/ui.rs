//! Pure Ratatui layout and rendering for `oap-tui`.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, Paragraph, Wrap};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use oap_domain::{
    DiffFileStatus, HarnessKind, InteractionMode, ThreadStatus, ToolStatus, TurnDeltaChannel,
};

use crate::app::{
    AppState, FocusPane, MainView, NoteSeverity, Overlay, ScrollMode, ToolCallState,
    TranscriptEntry,
};
use crate::theme::Palette;

const COMPACT_WIDTH_THRESHOLD: u16 = 80;

/// Renders the entire `oap-tui` frame deterministically with zero clipping and responsive
/// compact layout for narrow viewports (`< 80` columns).
pub fn render(frame: &mut Frame<'_>, state: &AppState, palette: &Palette) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let root_bg = Block::new().style(Style::new().bg(palette.surface).fg(palette.ink));
    frame.render_widget(root_bg, area);

    if area.width < 12 || area.height < 5 {
        let msg = Paragraph::new(truncate_to_width("OAP TUI", usize::from(area.width)))
            .style(Style::new().fg(palette.ink).bg(palette.surface));
        frame.render_widget(msg, area);
        return;
    }

    let [body_area, footer_area] = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(1)])
        .areas(area);

    let compact = area.width < COMPACT_WIDTH_THRESHOLD;
    if !compact && state.is_rail_visible() {
        let rail_width = (area.width / 4).clamp(24, 34);
        let [rail_area, main_area] = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(rail_width), Constraint::Min(32)])
            .areas(body_area);
        render_rail(frame, rail_area, state, palette);
        render_main_column(frame, main_area, state, palette, false);
    } else {
        render_main_column(frame, body_area, state, palette, compact);
    }

    render_footer(frame, footer_area, state, palette, compact);

    if state.overlay() == Overlay::Hotkeys {
        render_hotkeys_overlay(frame, area, palette);
    }
}

/// Sanitizes single-line untrusted text (stripping control chars) and truncates safely to
/// `max_width` terminal columns using `unicode-width`.
pub fn truncate_to_width(text: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    let clean = sanitize_inline(text);
    if clean.width() <= max_width {
        return clean;
    }
    if max_width == 1 {
        return "…".to_owned();
    }
    let budget = max_width - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in clean.chars() {
        let w = ch.width().unwrap_or(0);
        if used.saturating_add(w) > budget {
            break;
        }
        out.push(ch);
        used = used.saturating_add(w);
    }
    out.push('…');
    out
}

fn sanitize_inline(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == '\t' {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn render_rail(frame: &mut Frame<'_>, area: Rect, state: &AppState, palette: &Palette) {
    let focused = state.focus() == FocusPane::Rail;
    let border_color = if focused {
        palette.border_focused
    } else {
        palette.border
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border_color))
        .style(Style::new().bg(palette.panel).fg(palette.ink))
        .title_top(Line::from(" Triage [Ctrl+B] ").style(Style::new().fg(palette.accent)));

    let inner = block.inner(area);
    let inner_width = usize::from(inner.width);

    let mut items: Vec<ListItem<'static>> = Vec::new();
    let mut nav_index = 0usize;
    let selected_tid = state.selected_thread_id();

    for (bucket, threads) in state.triage_sections() {
        let heading = format!("{} ({})", bucket.label(), threads.len());
        items.push(ListItem::new(Line::from(Span::styled(
            truncate_to_width(&heading, inner_width),
            Style::new().fg(palette.muted).add_modifier(Modifier::BOLD),
        ))));
        for thread in threads {
            let is_active = selected_tid == Some(&thread.id);
            let is_cursor = focused && nav_index == state.rail_cursor();
            let marker = if is_active { "▸" } else { " " };
            let badge = if thread.has_pending_approval || thread.status == ThreadStatus::Approval {
                "! "
            } else if thread.is_unread() {
                "● "
            } else {
                "  "
            };
            let label = format!("{marker} {badge}{}", thread.title);
            let truncated = truncate_to_width(&label, inner_width);

            let mut row_style = Style::new().fg(palette.ink);
            if thread.has_pending_approval || thread.status == ThreadStatus::Approval {
                row_style = row_style.fg(palette.warn);
            } else if thread.status == ThreadStatus::Failed && thread.has_unseen_failure {
                row_style = row_style.fg(palette.danger);
            } else if thread.should_recede_row(is_active) {
                row_style = row_style.fg(palette.muted);
            }
            if is_active || is_cursor {
                row_style = row_style
                    .bg(palette.selection_bg)
                    .add_modifier(Modifier::BOLD);
            }

            items.push(ListItem::new(Line::from(Span::styled(
                truncated, row_style,
            ))));
            nav_index += 1;
        }
    }

    if nav_index == 0 {
        items.push(ListItem::new(Line::from(Span::styled(
            truncate_to_width("No active threads", inner_width),
            Style::new().fg(palette.muted),
        ))));
    }

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}

fn render_main_column(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &Palette,
    compact: bool,
) {
    let pending_approvals = state.active_pending_approvals();
    let approval_height = if pending_approvals.is_empty() {
        0
    } else if area.height >= 16 {
        5
    } else {
        3
    };
    let composer_height = if area.height >= 14 { 4 } else { 3 };

    let [header_area, content_area, approval_area, composer_area] = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(approval_height),
            Constraint::Length(composer_height),
        ])
        .areas(area);

    render_header_bar(frame, header_area, state, palette, compact);

    match state.main_view() {
        MainView::Transcript => render_transcript(frame, content_area, state, palette),
        MainView::Diff => render_diff_view(frame, content_area, state, palette, compact),
    }

    if let Some(approval) = pending_approvals.first()
        && approval_area.height > 0
    {
        render_approval_card(
            frame,
            approval_area,
            approval,
            pending_approvals.len(),
            palette,
        );
    }

    render_composer(frame, composer_area, state, palette);
}

fn render_header_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &Palette,
    compact: bool,
) {
    let title = state
        .active_thread()
        .map_or("No thread selected", |t| t.title.as_str());
    let view_tag = match state.main_view() {
        MainView::Transcript => "Transcript",
        MainView::Diff => "Diff",
    };
    let tools_tag = if state.are_tools_expanded() {
        "Tools:Open"
    } else {
        "Tools:Folded"
    };
    let compact_tag = if compact {
        let attn = state.total_pending_approvals();
        format!("[compact · attn:{attn}] ")
    } else {
        String::new()
    };
    let base_text = format!("{compact_tag}{title} · {view_tag} · {tools_tag}");
    let width = usize::from(area.width);
    let line = if state.show_new_output_badge() {
        let badge = " ↓ New output";
        let prefix_budget = width.saturating_sub(badge.width());
        let prefix = truncate_to_width(&base_text, prefix_budget);
        Line::from(vec![
            Span::styled(
                prefix,
                Style::new().fg(palette.ink).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                badge,
                Style::new()
                    .fg(palette.surface)
                    .bg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(Span::styled(
            truncate_to_width(&base_text, width),
            Style::new().fg(palette.ink).add_modifier(Modifier::BOLD),
        ))
    };

    let bar = Paragraph::new(line).style(Style::new().bg(palette.panel).fg(palette.ink));
    frame.render_widget(bar, area);
}

fn render_transcript(frame: &mut Frame<'_>, area: Rect, state: &AppState, palette: &Palette) {
    let focused = state.focus() == FocusPane::Transcript;
    let border_color = if focused {
        palette.border_focused
    } else {
        palette.border
    };
    let mut block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border_color))
        .style(Style::new().bg(palette.surface).fg(palette.ink))
        .title_top(Line::from(" Transcript ").style(Style::new().fg(palette.muted)));

    if state.show_new_output_badge() {
        block = block.title_bottom(
            Line::from(" ↓ New output (End) ").right_aligned().style(
                Style::new()
                    .fg(palette.surface)
                    .bg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        );
    }

    let inner = block.inner(area);
    let lines = build_transcript_lines(state, palette);

    let inner_width = usize::from(inner.width.max(1));
    let total_visual_lines: usize = lines
        .iter()
        .map(|l| line_display_width(l).div_ceil(inner_width).max(1))
        .sum();
    let max_scroll = total_visual_lines.saturating_sub(usize::from(inner.height));
    let max_scroll_u16 = u16::try_from(max_scroll).unwrap_or(u16::MAX);

    let scroll_y = match state.scroll_mode() {
        ScrollMode::FollowTail => max_scroll_u16,
        ScrollMode::Detached { offset, .. } => offset.min(max_scroll_u16),
    };

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0));
    frame.render_widget(paragraph, area);
}

fn build_transcript_lines(state: &AppState, palette: &Palette) -> Vec<Line<'static>> {
    let entries = state.active_transcript();
    let mut lines: Vec<Line<'static>> = Vec::new();

    if entries.is_empty() && state.active_command_output().is_none() {
        lines.push(Line::from(Span::styled(
            "Type a prompt below, `!cmd` to attach shell output, `!!cmd` for local shell, or `/hotkeys`.",
            Style::new().fg(palette.muted),
        )));
        return lines;
    }

    for entry in entries {
        append_transcript_entry(&mut lines, entry, state.are_tools_expanded(), palette);
    }

    if let Some(cmd_out) = state.active_command_output() {
        lines.push(Line::from(Span::styled(
            "│ Live command output:",
            Style::new().fg(palette.muted).add_modifier(Modifier::BOLD),
        )));
        for row in cmd_out.lines() {
            lines.push(Line::from(Span::styled(
                format!("│ {}", sanitize_inline(row)),
                Style::new().fg(palette.muted),
            )));
        }
    }

    lines
}

fn append_transcript_entry(
    lines: &mut Vec<Line<'static>>,
    entry: &TranscriptEntry,
    tools_expanded: bool,
    palette: &Palette,
) {
    match entry {
        TranscriptEntry::UserPrompt {
            prompt,
            interaction_mode,
            harness,
            ..
        } => append_user_prompt(lines, prompt, *interaction_mode, *harness, palette),
        TranscriptEntry::AssistantMessage {
            channel, content, ..
        } => append_assistant_message(lines, *channel, content, palette),
        TranscriptEntry::ToolCall {
            tool_name,
            summary,
            arguments_redacted,
            status,
            output_preview,
            duration_ms,
            ..
        } => append_tool_call(
            lines,
            tool_name,
            summary,
            arguments_redacted.as_deref(),
            *status,
            output_preview.as_deref(),
            *duration_ms,
            tools_expanded,
            palette,
        ),
        TranscriptEntry::SystemNote {
            label,
            text,
            severity,
        } => append_system_note(lines, label, text, *severity, palette),
        TranscriptEntry::LocalShell {
            command,
            output,
            exit_code,
            timed_out,
            attached_to_context,
            ..
        } => append_local_shell(
            lines,
            command,
            output,
            *exit_code,
            *timed_out,
            *attached_to_context,
            palette,
        ),
    }
}

fn append_user_prompt(
    lines: &mut Vec<Line<'static>>,
    prompt: &str,
    interaction_mode: InteractionMode,
    harness: HarnessKind,
    palette: &Palette,
) {
    lines.push(Line::from(vec![
        Span::styled(
            "▶ You ",
            Style::new().fg(palette.accent).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "[{} · {}]",
                harness_label(harness),
                mode_label(interaction_mode)
            ),
            Style::new().fg(palette.muted),
        ),
    ]));
    for row in prompt.lines() {
        lines.push(Line::from(Span::styled(
            format!("  {row}"),
            Style::new().fg(palette.ink),
        )));
    }
    lines.push(Line::raw(""));
}

fn append_assistant_message(
    lines: &mut Vec<Line<'static>>,
    channel: TurnDeltaChannel,
    content: &str,
    palette: &Palette,
) {
    let (tag, style, body_style) = match channel {
        TurnDeltaChannel::Text => (
            "◆ Assistant",
            Style::new().fg(palette.ink).add_modifier(Modifier::BOLD),
            Style::new().fg(palette.ink),
        ),
        TurnDeltaChannel::Reasoning => (
            "◇ Reasoning",
            Style::new()
                .fg(palette.muted)
                .add_modifier(Modifier::ITALIC),
            Style::new().fg(palette.muted),
        ),
    };
    lines.push(Line::from(Span::styled(tag, style)));
    for row in content.lines() {
        lines.push(Line::from(Span::styled(format!("  {row}"), body_style)));
    }
    lines.push(Line::raw(""));
}

#[allow(clippy::too_many_arguments)]
fn append_tool_call(
    lines: &mut Vec<Line<'static>>,
    tool_name: &str,
    summary: &str,
    arguments_redacted: Option<&str>,
    status: ToolCallState,
    output_preview: Option<&str>,
    duration_ms: Option<u64>,
    tools_expanded: bool,
    palette: &Palette,
) {
    let (badge, badge_color) = match status {
        ToolCallState::Running => ("RUN", palette.accent),
        ToolCallState::Completed(ToolStatus::Succeeded) => ("OK", palette.added),
        ToolCallState::Completed(ToolStatus::Failed) => ("ERR", palette.danger),
        ToolCallState::Completed(ToolStatus::Blocked) => ("BLK", palette.warn),
    };
    let fold_icon = if tools_expanded { "▾" } else { "▸" };
    let dur = duration_ms.map_or_else(String::new, |ms| format!(" ({ms}ms)"));
    lines.push(Line::from(vec![
        Span::styled(
            format!("{fold_icon} [{badge}] "),
            Style::new().fg(badge_color),
        ),
        Span::styled(
            sanitize_inline(tool_name),
            Style::new().fg(palette.ink).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" — {}{dur}", sanitize_inline(summary)),
            Style::new().fg(palette.muted),
        ),
    ]));
    if tools_expanded {
        if let Some(args) = arguments_redacted {
            lines.push(Line::from(Span::styled(
                format!("    args: {}", sanitize_inline(args)),
                Style::new().fg(palette.muted),
            )));
        }
        if let Some(out) = output_preview {
            for row in out.lines() {
                lines.push(Line::from(Span::styled(
                    format!("    │ {}", sanitize_inline(row)),
                    Style::new().fg(palette.ink),
                )));
            }
        }
    }
}

fn append_system_note(
    lines: &mut Vec<Line<'static>>,
    label: &str,
    text: &str,
    severity: NoteSeverity,
    palette: &Palette,
) {
    let color = match severity {
        NoteSeverity::Neutral => palette.muted,
        NoteSeverity::Warn => palette.warn,
        NoteSeverity::Danger => palette.danger,
        NoteSeverity::Success => palette.added,
    };
    lines.push(Line::from(vec![
        Span::styled(
            format!("[{}] ", sanitize_inline(label)),
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(sanitize_inline(text), Style::new().fg(color)),
    ]));
}

fn append_local_shell(
    lines: &mut Vec<Line<'static>>,
    command: &str,
    output: &str,
    exit_code: Option<i32>,
    timed_out: bool,
    attached_to_context: bool,
    palette: &Palette,
) {
    let prefix = if attached_to_context { "!" } else { "!!" };
    let scope = if attached_to_context {
        "attached"
    } else {
        "local-only"
    };
    let status_txt = if timed_out {
        "timeout".to_owned()
    } else {
        exit_code.map_or_else(|| "done".to_owned(), |c| format!("exit {c}"))
    };
    lines.push(Line::from(vec![
        Span::styled(
            format!("$ {prefix}{} ", sanitize_inline(command)),
            Style::new().fg(palette.accent).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("[{scope} · {status_txt}]"),
            Style::new().fg(palette.muted),
        ),
    ]));
    for row in output.lines() {
        lines.push(Line::from(Span::styled(
            format!("  │ {}", sanitize_inline(row)),
            Style::new().fg(palette.ink),
        )));
    }
    lines.push(Line::raw(""));
}

fn render_diff_view(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &Palette,
    compact: bool,
) {
    let focused = state.focus() == FocusPane::Diff;
    let border_color = if focused {
        palette.border_focused
    } else {
        palette.border
    };
    let scope_label = format!(
        " Diff ({:?}) [s:scope  [ / ]:file  Alt+D:back] ",
        state.diff_scope()
    );

    let Some(diff) = state.diff_state() else {
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(border_color))
            .title_top(Line::from(scope_label).style(Style::new().fg(palette.accent)));
        let loading = Paragraph::new("Loading diff... (press Alt+D to return to transcript)")
            .style(Style::new().fg(palette.muted))
            .block(block);
        frame.render_widget(loading, area);
        return;
    };

    if diff.files.is_empty() {
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(border_color))
            .title_top(Line::from(scope_label).style(Style::new().fg(palette.accent)));
        let empty = Paragraph::new(format!(
            "No changed files for {:?} ({}..{}).",
            diff.scope, diff.base_ref, diff.head_ref
        ))
        .style(Style::new().fg(palette.muted))
        .block(block);
        frame.render_widget(empty, area);
        return;
    }

    let (files_area, patch_area) = if compact {
        let [top, bottom] = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(6), Constraint::Min(4)])
            .areas(area);
        (top, bottom)
    } else {
        let [left, right] = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(30), Constraint::Min(30)])
            .areas(area);
        (left, right)
    };

    let selected_idx = state
        .diff_selected_file()
        .min(diff.files.len().saturating_sub(1));
    render_diff_file_list(
        frame,
        files_area,
        &diff.files,
        selected_idx,
        border_color,
        palette,
    );
    render_diff_patch(
        frame,
        patch_area,
        diff.files.get(selected_idx),
        &scope_label,
        state.diff_scroll(),
        border_color,
        palette,
    );
}

fn render_diff_file_list(
    frame: &mut Frame<'_>,
    area: Rect,
    files: &[oap_domain::DiffFile],
    selected_idx: usize,
    border_color: ratatui::style::Color,
    palette: &Palette,
) {
    let files_block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border_color))
        .title_top(
            Line::from(format!(" Files ({}) ", files.len())).style(Style::new().fg(palette.accent)),
        );
    let inner_width = usize::from(files_block.inner(area).width);

    let file_items: Vec<ListItem<'static>> = files
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let status_ch = match f.status {
                DiffFileStatus::Added => "+",
                DiffFileStatus::Modified => "~",
                DiffFileStatus::Deleted => "-",
                DiffFileStatus::Renamed => "R",
                DiffFileStatus::Binary => "B",
            };
            let label = format!(
                "{status_ch} {} (+{} -{})",
                f.path, f.insertions, f.deletions
            );
            let style = if idx == selected_idx {
                Style::new()
                    .fg(palette.ink)
                    .bg(palette.selection_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::new().fg(palette.ink)
            };
            ListItem::new(Line::from(Span::styled(
                truncate_to_width(&label, inner_width),
                style,
            )))
        })
        .collect();
    frame.render_widget(List::new(file_items).block(files_block), area);
}

fn render_diff_patch(
    frame: &mut Frame<'_>,
    area: Rect,
    file: Option<&oap_domain::DiffFile>,
    scope_label: &str,
    scroll: u16,
    border_color: ratatui::style::Color,
    palette: &Palette,
) {
    let patch_block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border_color))
        .title_top(Line::from(scope_label.to_owned()).style(Style::new().fg(palette.accent)));

    let mut patch_lines: Vec<Line<'static>> = Vec::new();
    if let Some(diff_file) = file {
        patch_lines.push(Line::from(Span::styled(
            format!(
                "{} (+{} -{})",
                sanitize_inline(&diff_file.path),
                diff_file.insertions,
                diff_file.deletions
            ),
            Style::new().fg(palette.ink).add_modifier(Modifier::BOLD),
        )));
        if let Some(ref patch) = diff_file.patch {
            for raw_line in patch.lines() {
                let style = if raw_line.starts_with("@@") {
                    Style::new().fg(palette.accent).add_modifier(Modifier::BOLD)
                } else if raw_line.starts_with('+') && !raw_line.starts_with("+++") {
                    Style::new().fg(palette.added)
                } else if raw_line.starts_with('-') && !raw_line.starts_with("---") {
                    Style::new().fg(palette.removed)
                } else {
                    Style::new().fg(palette.ink)
                };
                patch_lines.push(Line::from(Span::styled(sanitize_inline(raw_line), style)));
            }
        } else {
            for hunk in &diff_file.hunks {
                patch_lines.push(Line::from(Span::styled(
                    sanitize_inline(&hunk.header),
                    Style::new().fg(palette.accent),
                )));
            }
        }
    }

    let patch_widget = Paragraph::new(patch_lines)
        .block(patch_block)
        .scroll((scroll, 0));
    frame.render_widget(patch_widget, area);
}

fn render_approval_card(
    frame: &mut Frame<'_>,
    area: Rect,
    approval: &oap_domain::ApprovalRequest,
    total_pending: usize,
    palette: &Palette,
) {
    let title = if total_pending > 1 {
        format!(
            " APPROVAL ({total_pending} pending): {} ",
            sanitize_inline(&approval.title)
        )
    } else {
        format!(" APPROVAL: {} ", sanitize_inline(&approval.title))
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(palette.warn))
        .style(Style::new().bg(palette.panel).fg(palette.ink))
        .title_top(
            Line::from(title).style(Style::new().fg(palette.warn).add_modifier(Modifier::BOLD)),
        );

    let mut lines = vec![Line::from(Span::styled(
        sanitize_inline(&approval.summary),
        Style::new().fg(palette.ink),
    ))];
    if area.height >= 5
        && let Some(ref args) = approval.arguments_redacted
    {
        lines.push(Line::from(Span::styled(
            format!("args: {}", sanitize_inline(args)),
            Style::new().fg(palette.muted),
        )));
    }
    lines.push(Line::from(vec![
        Span::styled(
            "[1] Allow Once  ",
            Style::new().fg(palette.added).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "[2] Allow Always  ",
            Style::new().fg(palette.accent).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "[3] Deny",
            Style::new().fg(palette.danger).add_modifier(Modifier::BOLD),
        ),
    ]));

    let card = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(card, area);
}

fn render_composer(frame: &mut Frame<'_>, area: Rect, state: &AppState, palette: &Palette) {
    let focused = state.focus() == FocusPane::Composer;
    let border_color = if focused {
        palette.border_focused
    } else {
        palette.border
    };
    let shell_ctx_tag = if state.pending_shell_context().is_empty() {
        String::new()
    } else {
        format!(" · !ctx:{}", state.pending_shell_context().len())
    };
    let title = format!(
        " Composer [{} · {}]{shell_ctx_tag} ",
        mode_label(state.interaction_mode()),
        delivery_label(state.delivery_mode())
    );

    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border_color))
        .style(Style::new().bg(palette.surface).fg(palette.ink))
        .title_top(Line::from(title).style(Style::new().fg(border_color)));

    let inner = block.inner(area);
    let content = if state.composer_text().is_empty() {
        Text::from(Line::from(Span::styled(
            "Ask, steer, !cmd, !!cmd, or /hotkeys (Alt+M mode, Ctrl+P harness)",
            Style::new().fg(palette.muted),
        )))
    } else {
        let rows: Vec<Line<'static>> = state
            .composer_text()
            .split('\n')
            .map(|row| Line::from(Span::styled(row.to_owned(), Style::new().fg(palette.ink))))
            .collect();
        Text::from(rows)
    };

    let paragraph = Paragraph::new(content)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, area);

    if focused && state.overlay() == Overlay::None && inner.width > 0 && inner.height > 0 {
        let prefix: String = state
            .composer_text()
            .chars()
            .take(state.composer_cursor())
            .collect();
        let last_line = prefix.rsplit('\n').next().unwrap_or("");
        let line_count = prefix.matches('\n').count();
        let cursor_col = u16::try_from(last_line.width()).unwrap_or(u16::MAX);
        let cursor_row = u16::try_from(line_count).unwrap_or(u16::MAX);
        let x = inner
            .x
            .saturating_add(cursor_col.min(inner.width.saturating_sub(1)));
        let y = inner
            .y
            .saturating_add(cursor_row.min(inner.height.saturating_sub(1)));
        frame.set_cursor_position(Position::new(x, y));
    }
}

fn render_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &Palette,
    compact: bool,
) {
    let ws_label = state.active_workspace().map_or_else(
        || "no-workspace".to_owned(),
        |ws| match ws.branch.as_deref() {
            Some(branch) if !branch.is_empty() => format!("{}@{branch}", ws.name),
            _ => ws.name.clone(),
        },
    );
    let harness_txt = state.active_model().map_or_else(
        || harness_label(state.active_harness()).to_owned(),
        |model| format!("{}/{model}", harness_label(state.active_harness())),
    );
    let status_txt = state
        .active_thread()
        .map_or("Idle", |t| thread_status_label(t.status));
    let queued = state.total_queued_count();
    let conn = state.connection().label();
    let notice = state
        .status_notice()
        .map_or_else(String::new, |msg| format!(" │ {}", sanitize_inline(msg)));

    let right_hint = if compact {
        " │ ? Keys"
    } else {
        " │ ? Hotkeys"
    };
    let left = if compact {
        format!(
            "{} · {} · {status_txt} · Q:{queued} · {conn}{notice}",
            harness_label(state.active_harness()),
            mode_label(state.interaction_mode()),
        )
    } else {
        format!(
            " {} │ {} · {} · {} │ {status_txt} │ Q:{queued} │ {conn}{notice}",
            sanitize_inline(&ws_label),
            sanitize_inline(&harness_txt),
            mode_label(state.interaction_mode()),
            delivery_label(state.delivery_mode()),
        )
    };
    let total_w = usize::from(area.width);
    let hint_w = right_hint.width();
    let line_text = if total_w > hint_w.saturating_add(4) {
        format!("{}{right_hint}", truncate_to_width(&left, total_w - hint_w))
    } else {
        truncate_to_width(&left, total_w)
    };

    let line = Line::from(Span::styled(
        line_text,
        Style::new().fg(palette.ink).bg(palette.panel),
    ));
    let bar = Paragraph::new(line).style(Style::new().bg(palette.panel).fg(palette.ink));
    frame.render_widget(bar, area);
}

fn render_hotkeys_overlay(frame: &mut Frame<'_>, area: Rect, palette: &Palette) {
    let raw_w = area.width.saturating_sub(4).min(66);
    let popup_w = if raw_w < 20 { area.width } else { raw_w };
    let raw_h = area.height.saturating_sub(2).min(20);
    let popup_h = if raw_h < 8 { area.height } else { raw_h };
    let x = area
        .x
        .saturating_add(area.width.saturating_sub(popup_w) / 2);
    let y = area
        .y
        .saturating_add(area.height.saturating_sub(popup_h) / 2);
    let popup_area = Rect::new(x, y, popup_w, popup_h);

    frame.render_widget(Clear, popup_area);

    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(palette.accent))
        .style(Style::new().bg(palette.panel).fg(palette.ink))
        .title_top(
            Line::from(" OAP TUI Hotkeys & Commands ")
                .alignment(Alignment::Center)
                .style(Style::new().fg(palette.accent).add_modifier(Modifier::BOLD)),
        )
        .title_bottom(
            Line::from(" Esc / ? to close ")
                .right_aligned()
                .style(Style::new().fg(palette.muted)),
        );

    let rows = vec![
        hotkey_line("Ctrl+B", "Toggle triage rail", palette),
        hotkey_line("Ctrl+O", "Expand / collapse all tool outputs", palette),
        hotkey_line("Ctrl+P", "Cycle harness & model profile", palette),
        hotkey_line("Alt+M", "Toggle Build / Plan mode", palette),
        hotkey_line("Alt+D", "Toggle Diff view", palette),
        hotkey_line("Alt+Q", "Toggle Steer / Queue dispatch", palette),
        hotkey_line(
            "1 / 2 / 3",
            "Approval: AllowOnce / AllowAlways / Deny",
            palette,
        ),
        hotkey_line("Alt+1/2/3", "Approval shortcuts from composer", palette),
        hotkey_line(
            "Tab / Esc / i",
            "Switch focus pane / enter composer",
            palette,
        ),
        hotkey_line(
            "PgUp / End",
            "Scroll transcript / jump to live tail",
            palette,
        ),
        hotkey_line("!cmd / !!cmd", "Local shell (attach / local-only)", palette),
        hotkey_line("/copy /export", "OSC 52 copy / Markdown export", palette),
        hotkey_line("/tree /clear", "Fork branch / clear composer", palette),
        hotkey_line("Ctrl+C / Ctrl+Q", "Interrupt turn / Quit", palette),
    ];

    let widget = Paragraph::new(rows).block(block).wrap(Wrap { trim: false });
    frame.render_widget(widget, popup_area);
}

fn hotkey_line(keys: &'static str, desc: &'static str, palette: &Palette) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{keys:<16}"),
            Style::new().fg(palette.accent).add_modifier(Modifier::BOLD),
        ),
        Span::styled(desc, Style::new().fg(palette.ink)),
    ])
}

fn line_display_width(line: &Line<'_>) -> usize {
    line.spans.iter().map(|s| s.content.width()).sum()
}

const fn harness_label(harness: HarnessKind) -> &'static str {
    match harness {
        HarnessKind::Mock => "mock",
        HarnessKind::Claude => "claude",
        HarnessKind::Codex => "codex",
        HarnessKind::Pi => "pi",
        HarnessKind::Acp => "acp",
        HarnessKind::Native => "native",
    }
}

const fn mode_label(mode: InteractionMode) -> &'static str {
    match mode {
        InteractionMode::Build => "Build",
        InteractionMode::Plan => "Plan",
    }
}

const fn delivery_label(mode: oap_domain::DeliveryMode) -> &'static str {
    match mode {
        oap_domain::DeliveryMode::Steer => "Steer",
        oap_domain::DeliveryMode::Queue => "Queue",
    }
}

const fn thread_status_label(status: ThreadStatus) -> &'static str {
    match status {
        ThreadStatus::Approval => "Approval",
        ThreadStatus::Input => "Input",
        ThreadStatus::Action => "Action",
        ThreadStatus::Request => "Request",
        ThreadStatus::Connecting => "Connecting",
        ThreadStatus::Reconnecting => "Reconnecting",
        ThreadStatus::Offline => "Offline",
        ThreadStatus::Waiting => "Waiting",
        ThreadStatus::Preparing => "Preparing",
        ThreadStatus::Working => "Working",
        ThreadStatus::Failed => "Failed",
        ThreadStatus::Limited => "Limited",
        ThreadStatus::Ready => "Ready",
    }
}
