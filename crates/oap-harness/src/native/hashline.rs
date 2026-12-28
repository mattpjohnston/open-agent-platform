//! Line-anchored patches whose file tag proves which version of the file the anchors refer to.
//!
//! A read shows `[PATH#TAG]` and numbered lines. A patch repeats that header and addresses lines by
//! those numbers:
//!
//! ```text
//! [src/lib.rs#1A2B]
//! PUT 4.=6:          replace lines 4 to 6 with the + rows below
//! +fn renamed() {}
//! PUT 9*:            replace the block that starts on line 9
//! PUT <4:  PUT >4:   insert before or after line 4 (PUT >$: appends to the file)
//! CUT 12.=14 @helper delete lines and keep them in a register (CUT 12* cuts a block)
//! PUT >30 @helper    paste a register
//! ```

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

use super::edit::{BOM, FileMutationQueues, write_files};

/// Consecutive identical patches without effect before the patch is refused.
pub const NOOP_HARD_LIMIT: u32 = 3;
/// File versions remembered per path.
const MAX_SNAPSHOTS: usize = 8;
/// Edit distance past which two versions are treated as unrelated.
const MAX_DIFF_EDITS: usize = 1_000;
/// Lines echoed in one reply.
const MAX_ECHO_LINES: usize = 80;
const ECHO_CONTEXT: usize = 2;

/// Patch failure, worded for the model that sent the patch.
#[derive(Debug, Error)]
pub enum HashlineError {
    /// The patch does not parse.
    #[error("patch row {row}: {reason}")]
    Syntax {
        /// Row, counted from 1.
        row: usize,
        /// What is wrong.
        reason: String,
    },
    /// An operation cannot apply to the file.
    #[error("[{path}] {op}: {reason}")]
    Invalid {
        /// File.
        path: String,
        /// Operation as written.
        op: String,
        /// What is wrong.
        reason: String,
    },
    /// The anchors belong to a version that cannot be mapped onto the current file.
    #[error("[{path}#{tag}] is stale: {reason}. Read the file again; its current tag is {current}")]
    Stale {
        /// File.
        path: String,
        /// Tag in the patch.
        tag: String,
        /// Tag of the current content.
        current: String,
        /// Why the lines could not be relocated.
        reason: String,
    },
    /// The patch addresses lines that no read or reply has displayed.
    #[error(
        "[{path}] nothing was changed: these lines were never displayed. Check them, then resend the patch if it is still right:\n{lines}"
    )]
    Unseen {
        /// File.
        path: String,
        /// The lines, now displayed.
        lines: String,
    },
    /// The same patch had no effect `NOOP_HARD_LIMIT` times in a row.
    #[error(
        "[{path}] this exact patch has had no effect {count} times in a row. Stop resending it: read the file and reconsider the change"
    )]
    NoopLimit {
        /// File.
        path: String,
        /// Consecutive attempts.
        count: u32,
    },
    /// The file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// File.
        path: String,
        /// Cause.
        source: io::Error,
    },
}

/// Outcome for one file of a patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSection {
    /// File, as written in the patch.
    pub path: String,
    /// Tag of the new content.
    pub tag: String,
    /// Whether the file changed.
    pub changed: bool,
    /// Whether stale anchors had to be moved to where their lines are now.
    pub relocated: bool,
    /// Header and changed lines, for the model.
    pub display: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Lines(usize, usize),
    Block(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gap {
    Before(usize),
    After(usize),
    AfterBlock(usize),
    End,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Action {
    Replace(Target, Vec<String>),
    Insert(Gap, Vec<String>),
    Cut(Target, String),
    PasteOver(Target, String),
    PasteAt(Gap, String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Operation {
    source: String,
    action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Section {
    path: String,
    tag: String,
    ops: Vec<Operation>,
    /// Text of the section, which identifies a repeated patch.
    source: String,
}

fn parse_patch(patch: &str) -> Result<Vec<Section>, HashlineError> {
    let mut sections: Vec<Section> = Vec::new();
    // Whether the last operation takes + rows, and whether a blank row followed them.
    let mut body_open = false;
    let mut blank_seen = false;
    let mut header_rows = Vec::new();
    for (index, raw) in patch.lines().enumerate() {
        let row = index + 1;
        let fail = |reason: &str| HashlineError::Syntax {
            row,
            reason: reason.to_owned(),
        };
        let line = raw.trim();
        if line.is_empty() {
            blank_seen = true;
            continue;
        }
        if matches!(line, "*** Begin Patch" | "*** End Patch") {
            continue;
        }
        if let Some(text) = raw.strip_prefix('+') {
            let op = sections.last_mut().and_then(|section| {
                let _ = write!(section.source, "\n{raw}");
                section.ops.last_mut()
            });
            let Some(Action::Replace(_, body) | Action::Insert(_, body)) =
                op.filter(|_| body_open).map(|op| &mut op.action)
            else {
                return Err(fail("a + row must follow a PUT line that ends in ':'"));
            };
            if blank_seen && !body.is_empty() {
                return Err(fail("write a blank body line as a lone '+'"));
            }
            body.push(text.to_owned());
            blank_seen = false;
            continue;
        }
        blank_seen = false;
        if let Some((path, tag)) = parse_header(line) {
            if sections.iter().any(|section| section.path == path) {
                return Err(fail("this file already has a section; merge them"));
            }
            body_open = false;
            header_rows.push(row);
            sections.push(Section {
                path: path.to_owned(),
                tag,
                ops: Vec::new(),
                source: line.to_owned(),
            });
            continue;
        }
        let Some(section) = sections.last_mut() else {
            return Err(fail("a patch starts with the [PATH#TAG] header of a read"));
        };
        let action = parse_operation(line).map_err(|reason| fail(&reason))?;
        body_open = matches!(action, Action::Replace(..) | Action::Insert(..));
        let _ = write!(section.source, "\n{line}");
        section.ops.push(Operation {
            source: line.to_owned(),
            action,
        });
    }
    if sections.is_empty() {
        return Err(HashlineError::Syntax {
            row: 1,
            reason: "the patch is empty".to_owned(),
        });
    }
    for (section, row) in sections.iter().zip(header_rows) {
        let fail = |reason: String| HashlineError::Syntax { row, reason };
        if section.ops.is_empty() {
            return Err(fail("this section has no operations".to_owned()));
        }
        for op in &section.ops {
            if matches!(&op.action, Action::Replace(_, body) | Action::Insert(_, body) if body.is_empty())
            {
                return Err(fail(format!(
                    "{} needs + rows below it; use CUT to delete lines",
                    op.source
                )));
            }
        }
    }
    Ok(sections)
}

fn parse_header(line: &str) -> Option<(&str, String)> {
    let (path, tag) = line
        .strip_prefix('[')?
        .strip_suffix(']')?
        .rsplit_once('#')?;
    let valid = tag.len() == 4 && tag.bytes().all(|b| b.is_ascii_hexdigit()) && !path.is_empty();
    valid.then(|| (path, tag.to_ascii_uppercase()))
}

fn parse_operation(line: &str) -> Result<Action, String> {
    let (verb, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let rest = rest.trim();
    let (rest, takes_body) = match rest.strip_suffix(':') {
        Some(rest) => (rest.trim_end(), true),
        None => (rest, false),
    };
    let (place, register) = match rest.split_once('@') {
        Some((place, name)) => (place.trim_end(), Some(name)),
        None => (rest, None),
    };
    let valid_name = |name: &str| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    };
    if register.is_some_and(|name| !valid_name(name)) {
        return Err("a register name uses letters, digits, '_' and '-'".to_owned());
    }
    // The unnamed register is the empty name.
    let name = register.unwrap_or_default().to_owned();
    match (verb, takes_body, register.is_some()) {
        ("CUT", false, _) => Ok(Action::Cut(parse_target(place)?, name)),
        ("PUT", true, true) => Err("a register paste takes no ':' and no + rows".to_owned()),
        ("PUT", _, _) if place.starts_with(['<', '>']) => {
            let gap = parse_gap(place)?;
            Ok(if takes_body {
                Action::Insert(gap, Vec::new())
            } else {
                Action::PasteAt(gap, name)
            })
        }
        ("PUT", true, false) => Ok(Action::Replace(parse_target(place)?, Vec::new())),
        ("PUT", false, true) => Ok(Action::PasteOver(parse_target(place)?, name)),
        ("PUT", false, false) => {
            Err("end the line with ':' and add + rows, or name a register with @".to_owned())
        }
        ("CUT", true, _) => Err("CUT takes no ':' and no + rows".to_owned()),
        _ => Err(
            "expected PUT, CUT or a + row (removed lines are never repeated in a patch)".to_owned(),
        ),
    }
}

fn parse_line_number(text: &str) -> Result<usize, String> {
    text.parse()
        .ok()
        .filter(|number| *number > 0)
        .ok_or_else(|| format!("'{text}' is not a line number"))
}

fn parse_target(place: &str) -> Result<Target, String> {
    if let Some(start) = place.strip_suffix('*') {
        return Ok(Target::Block(parse_line_number(start)?));
    }
    let (first, last) = place.split_once(".=").unwrap_or((place, place));
    let (first, last) = (parse_line_number(first)?, parse_line_number(last)?);
    if first > last {
        return Err(format!("the range {place} ends before it starts"));
    }
    Ok(Target::Lines(first, last))
}

fn parse_gap(place: &str) -> Result<Gap, String> {
    if place == ">$" {
        return Ok(Gap::End);
    }
    if let Some(line) = place.strip_prefix('<') {
        return Ok(Gap::Before(parse_line_number(line)?));
    }
    let line = place.trim_start_matches('>');
    match line.strip_suffix('*') {
        Some(start) => Ok(Gap::AfterBlock(parse_line_number(start)?)),
        None => Ok(Gap::After(parse_line_number(line)?)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    text: String,
    /// Line ending as found; empty only on an unterminated last line.
    ending: &'static str,
    seen: bool,
}

/// File content split into lines that remember their own endings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Document {
    bom: bool,
    lines: Vec<Line>,
}

impl Document {
    fn parse(content: &str) -> Self {
        let body = content.strip_prefix(BOM).unwrap_or(content);
        let lines = body
            .split_inclusive('\n')
            .map(|raw| {
                let (text, ending) = if let Some(text) = raw.strip_suffix("\r\n") {
                    (text, "\r\n")
                } else if let Some(text) = raw.strip_suffix('\n') {
                    (text, "\n")
                } else {
                    (raw, "")
                };
                Line {
                    text: text.to_owned(),
                    ending,
                    seen: false,
                }
            })
            .collect();
        Self {
            bom: body.len() < content.len(),
            lines,
        }
    }

    fn render(&self) -> String {
        let mut content = String::new();
        if self.bom {
            content.push(BOM);
        }
        for line in &self.lines {
            content.push_str(&line.text);
            content.push_str(line.ending);
        }
        content
    }

    /// Line texts without the trailing whitespace that the tag ignores.
    fn keys(&self) -> Vec<&str> {
        self.lines.iter().map(|line| line.text.trim_end()).collect()
    }

    fn tag(&self) -> String {
        content_tag(&self.render())
    }

    /// Shows the lines in `range` (0-based, end exclusive) and marks them as seen.
    fn show(&mut self, start: usize, end: usize) -> String {
        let mut shown = String::new();
        let end = end.min(self.lines.len());
        for (index, line) in self.lines.iter_mut().enumerate().take(end).skip(start) {
            line.seen = true;
            let _ = write!(shown, "\n{}:{}", index + 1, line.text);
        }
        shown
    }
}

/// Four-digit tag of a file version. Line endings, trailing whitespace and a byte order mark do not
/// affect it, so a formatter that only touches those leaves anchors valid.
pub fn content_tag(content: &str) -> String {
    let body = content.strip_prefix(BOM).unwrap_or(content);
    let mut normalized = String::with_capacity(body.len());
    for (index, line) in body.split('\n').enumerate() {
        if index > 0 {
            normalized.push('\n');
        }
        normalized.push_str(line.trim_end_matches([' ', '\t', '\r']));
    }
    format!("{:04X}", xxh32(normalized.as_bytes(), 0) & 0xffff)
}

/// 32-bit xxHash.
pub fn xxh32(input: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    let (stripes, tail) = input.as_chunks::<16>();
    let mut hash = if stripes.is_empty() {
        seed.wrapping_add(P5)
    } else {
        let mut lanes = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        for stripe in stripes {
            for (lane, word) in lanes.iter_mut().zip(stripe.as_chunks::<4>().0) {
                *lane = lane
                    .wrapping_add(u32::from_le_bytes(*word).wrapping_mul(P2))
                    .rotate_left(13)
                    .wrapping_mul(P1);
            }
        }
        lanes
            .iter()
            .zip([1, 7, 12, 18])
            .fold(0, |sum: u32, (lane, bits)| {
                sum.wrapping_add(lane.rotate_left(bits))
            })
    };
    // The algorithm adds the length modulo 2^32.
    let [a, b, c, d, ..] = (input.len() as u64).to_le_bytes();
    hash = hash.wrapping_add(u32::from_le_bytes([a, b, c, d]));
    let (words, bytes) = tail.as_chunks::<4>();
    for word in words {
        hash = hash
            .wrapping_add(u32::from_le_bytes(*word).wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
    }
    for byte in bytes {
        hash = hash
            .wrapping_add(u32::from(*byte).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
    }
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(P3);
    hash ^ (hash >> 16)
}

/// Repeated patches without effect on one file.
#[derive(Debug)]
struct Noop {
    source: String,
    count: u32,
}

#[derive(Debug, Default)]
struct FileHistory {
    /// Displayed versions, oldest first. Their `seen` flags say which lines were displayed.
    versions: VecDeque<(String, Document)>,
    noop: Option<Noop>,
}

impl FileHistory {
    fn version(&self, tag: &str) -> Option<&Document> {
        let mut versions = self.versions.iter().rev();
        versions.find(|(known, _)| known == tag).map(|(_, doc)| doc)
    }

    fn remember(&mut self, tag: String, doc: Document) {
        self.versions
            .retain(|(_, known)| known.keys() != doc.keys());
        self.versions.push_back((tag, doc));
        if self.versions.len() > MAX_SNAPSHOTS {
            self.versions.pop_front();
        }
    }

    /// Copies what is known to have been displayed onto freshly read content.
    fn restore_seen(&self, doc: &mut Document) {
        let known = self
            .versions
            .iter()
            .rev()
            .find(|(_, known)| known.keys() == doc.keys());
        if let Some((_, known)) = known {
            for (line, known) in doc.lines.iter_mut().zip(&known.lines) {
                line.seen = known.seen;
            }
        }
    }
}

/// A file being patched.
struct Plan<'p> {
    section: &'p Section,
    target: PathBuf,
    before: String,
    after: Document,
    relocated: bool,
    /// Changed line ranges in `after`, 0-based and end exclusive.
    changes: Vec<(usize, usize)>,
}

/// One session's view of the workspace: versions it was shown, registers and repeated no-ops.
#[derive(Debug)]
pub struct HashlineEditor {
    root: PathBuf,
    queues: FileMutationQueues,
    files: HashMap<PathBuf, FileHistory>,
    registers: HashMap<String, Vec<String>>,
}

impl HashlineEditor {
    /// Creates an editor that resolves relative paths against `root`. Sessions editing the same
    /// files must share `queues`.
    pub fn new(root: impl Into<PathBuf>, queues: FileMutationQueues) -> Self {
        Self {
            root: root.into(),
            queues,
            files: HashMap::new(),
            registers: HashMap::new(),
        }
    }

    /// Displays a file, or its lines `first..=last`, with the header a patch needs.
    pub async fn read(
        &mut self,
        path: &str,
        range: Option<(usize, usize)>,
    ) -> Result<String, HashlineError> {
        let target = self.resolve(path).await?;
        let mut doc = Document::parse(&read_text(path, &target).await?);
        let history = self.files.entry(target).or_default();
        history.restore_seen(&mut doc);
        let (first, last) = range.unwrap_or((1, usize::MAX));
        let tag = doc.tag();
        let shown = doc.show(first.saturating_sub(1), last);
        history.remember(tag.clone(), doc);
        Ok(format!("[{path}#{tag}]{shown}"))
    }

    /// Applies a patch. Every section is checked before the first file is written.
    pub async fn apply(&mut self, patch: &str) -> Result<Vec<AppliedSection>, HashlineError> {
        let sections = parse_patch(patch)?;
        let mut targets = Vec::with_capacity(sections.len());
        for section in &sections {
            targets.push(self.resolve(&section.path).await?);
        }
        let mut order = targets.clone();
        order.sort();
        if order.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(HashlineError::Syntax {
                row: 1,
                reason: "two sections name the same file; merge them".to_owned(),
            });
        }
        // A fixed locking order keeps patches that share files from deadlocking.
        let mut guards = Vec::with_capacity(order.len());
        for target in &order {
            guards.push(self.queues.lock(target).await);
        }

        let mut registers = self.registers.clone();
        let mut plans = Vec::with_capacity(sections.len());
        for (section, target) in sections.iter().zip(targets) {
            let before = read_text(&section.path, &target).await?;
            plans.push(self.plan(section, target, before, &mut registers)?);
        }
        let mut writes = Vec::new();
        for plan in &plans {
            let after = plan.after.render();
            let history = self.files.entry(plan.target.clone()).or_default();
            if after != plan.before {
                writes.push((plan.target.clone(), after));
                continue;
            }
            let repeats = history
                .noop
                .take()
                .filter(|noop| noop.source == plan.section.source)
                .map_or(0, |noop| noop.count);
            let count = repeats + 1;
            history.noop = Some(Noop {
                source: plan.section.source.clone(),
                count,
            });
            if count >= NOOP_HARD_LIMIT {
                return Err(HashlineError::NoopLimit {
                    path: plan.section.path.clone(),
                    count,
                });
            }
        }
        write_files(writes, guards)
            .await
            .map_err(|(path, source)| HashlineError::Io {
                path: path.display().to_string(),
                source,
            })?;
        self.registers = registers;
        Ok(plans.into_iter().map(|plan| self.commit(plan)).collect())
    }

    async fn resolve(&self, path: &str) -> Result<PathBuf, HashlineError> {
        tokio::fs::canonicalize(self.root.join(path))
            .await
            .map_err(|source| HashlineError::Io {
                path: path.to_owned(),
                source,
            })
    }

    fn plan<'p>(
        &mut self,
        section: &'p Section,
        target: PathBuf,
        before: String,
        registers: &mut HashMap<String, Vec<String>>,
    ) -> Result<Plan<'p>, HashlineError> {
        let mut doc = Document::parse(&before);
        let history = self.files.entry(target.clone()).or_default();
        history.restore_seen(&mut doc);
        let current = doc.tag();
        let base = history.version(&section.tag);
        // A 16-bit tag can collide, so a known version must match line for line.
        let fresh = current == section.tag && base.is_none_or(|base| base.keys() == doc.keys());
        let stale = |reason: &str| HashlineError::Stale {
            path: section.path.clone(),
            tag: section.tag.clone(),
            current: current.clone(),
            reason: reason.to_owned(),
        };
        let relocation = if fresh {
            None
        } else {
            let base = base.ok_or_else(|| stale("this session never displayed that version"))?;
            let map = unchanged_lines(&base.keys(), &doc.keys())
                .ok_or_else(|| stale("the file has changed too much"))?;
            for (line, now) in base.lines.iter().zip(&map) {
                if let Some(now) = now {
                    doc.lines[*now].seen |= line.seen;
                }
            }
            Some((base.clone(), map))
        };
        let anchors = Anchors {
            section,
            // Without a record of what was displayed, a matching tag is the only evidence there is.
            check_seen: base.is_some(),
            base: relocation.as_ref().map_or(&doc, |(base, _)| base),
            current: &doc,
            map: relocation.as_ref().map(|(_, map)| map.as_slice()),
        };

        let mut splices = Vec::with_capacity(section.ops.len());
        let mut unseen = Vec::new();
        for op in &section.ops {
            let invalid = |reason: String| HashlineError::Invalid {
                path: section.path.clone(),
                op: op.source.clone(),
                reason,
            };
            let range = anchors.place(&op.action, &mut unseen).map_err(invalid)?;
            let Some((start, end)) = range else {
                return Err(stale(&format!(
                    "the lines of '{}' changed or could now mean another place",
                    op.source
                )));
            };
            let insert = match &op.action {
                Action::Replace(_, body) | Action::Insert(_, body) => body.clone(),
                Action::Cut(_, name) => {
                    let cut = doc.lines[start..end].iter().map(|line| line.text.clone());
                    registers.insert(name.clone(), cut.collect());
                    Vec::new()
                }
                Action::PasteOver(_, name) | Action::PasteAt(_, name) => {
                    registers.get(name).cloned().ok_or_else(|| {
                        invalid("that register is empty; CUT something into it first".to_owned())
                    })?
                }
            };
            splices.push(Splice {
                start,
                end,
                removes: !matches!(op.action, Action::Insert(..) | Action::PasteAt(..)),
                insert,
                source: &op.source,
            });
        }
        if !unseen.is_empty() {
            unseen.sort_unstable();
            unseen.dedup();
            let mut lines = String::new();
            for line in unseen.iter().take(MAX_ECHO_LINES) {
                let shown = doc.show(*line, line + 1);
                lines.push_str(shown.trim_start_matches('\n'));
                lines.push('\n');
            }
            history.remember(current.clone(), doc);
            return Err(HashlineError::Unseen {
                path: format!("{}#{current}", section.path),
                lines,
            });
        }
        let relocated = relocation.is_some();
        let (after, changes) =
            splice(doc, splices).map_err(|(op, other)| HashlineError::Invalid {
                path: section.path.clone(),
                op,
                reason: format!("overlaps '{other}'"),
            })?;
        Ok(Plan {
            section,
            target,
            before,
            after,
            relocated,
            changes,
        })
    }

    fn commit(&mut self, plan: Plan<'_>) -> AppliedSection {
        let Plan {
            section,
            target,
            before,
            mut after,
            relocated,
            changes,
        } = plan;
        let tag = after.tag();
        let changed = after.render() != before;
        let mut display = format!("[{}#{tag}]", section.path);
        if changed {
            let mut from = 0;
            let mut budget = MAX_ECHO_LINES;
            for (start, end) in changes {
                let start = start.saturating_sub(ECHO_CONTEXT).max(from);
                let end = (end + ECHO_CONTEXT)
                    .min(after.lines.len())
                    .min(start + budget);
                if start > from && start < end {
                    display.push_str("\n...");
                }
                display.push_str(&after.show(start, end));
                budget -= end.saturating_sub(start);
                from = from.max(end);
            }
        } else {
            display.push_str("\nNo change: the file already has this content.");
        }
        let history = self.files.entry(target).or_default();
        if changed {
            history.noop = None;
        }
        history.remember(tag.clone(), after);
        AppliedSection {
            path: section.path.clone(),
            tag,
            changed,
            relocated,
            display,
        }
    }
}

async fn read_text(path: &str, target: &Path) -> Result<String, HashlineError> {
    tokio::fs::read_to_string(target)
        .await
        .map_err(|source| HashlineError::Io {
            path: path.to_owned(),
            source,
        })
}

/// Turns line numbers of the tagged version into positions in the current file.
struct Anchors<'a> {
    section: &'a Section,
    check_seen: bool,
    base: &'a Document,
    current: &'a Document,
    /// Current position of each unchanged base line, if the versions differ.
    map: Option<&'a [Option<usize>]>,
}

impl Anchors<'_> {
    /// Current range an operation replaces, empty for insertions.
    fn place(
        &self,
        action: &Action,
        unseen: &mut Vec<usize>,
    ) -> Result<Option<(usize, usize)>, String> {
        let (target, after) = match action {
            Action::Replace(target, _) | Action::Cut(target, _) | Action::PasteOver(target, _) => {
                return self.span(*target, unseen);
            }
            Action::Insert(gap, _) | Action::PasteAt(gap, _) => match *gap {
                // The top of the file needs no anchor line, and an empty file has none.
                Gap::Before(1) => return Ok(Some((0, 0))),
                Gap::End => {
                    let end = self.current.lines.len();
                    return Ok(Some((end, end)));
                }
                Gap::Before(line) => (Target::Lines(line, line), false),
                Gap::After(line) => (Target::Lines(line, line), true),
                Gap::AfterBlock(line) => (Target::Block(line), true),
            },
        };
        let span = self.span(target, unseen)?;
        Ok(span.map(|(start, end)| if after { (end, end) } else { (start, start) }))
    }

    /// Current range of a target, 0-based and end exclusive. `None` if it cannot be relocated.
    fn span(
        &self,
        target: Target,
        unseen: &mut Vec<usize>,
    ) -> Result<Option<(usize, usize)>, String> {
        let len = self.base.lines.len();
        let (first, last, shown) = match target {
            Target::Lines(first, last) => (first, last, last),
            Target::Block(first) if first <= len => {
                let keys = self.base.keys();
                let markdown = Path::new(&self.section.path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
                let end = block_end(&keys, first - 1, markdown).ok_or_else(|| {
                    format!("line {first} does not start a block with a clear end; use N.=M")
                })?;
                // The point of a block target is not having to display all of it.
                (first, end + 1, first)
            }
            Target::Block(first) => (first, first, first),
        };
        if last > len {
            return Err(format!("the file has {len} lines"));
        }
        let (start, end) = (first - 1, last - 1);
        let Some(at) = self.relocate(start, end) else {
            return Ok(None);
        };
        if self.check_seen {
            let hidden = (start..shown).filter(|line| !self.base.lines[*line].seen);
            unseen.extend(hidden.map(|line| at + line - start));
        }
        Ok(Some((at, at + end - start + 1)))
    }

    /// Current position of the base lines `start..=end`, if they are unchanged and unmistakable.
    ///
    /// A diff can match a repeated line, such as a lone brace, to the wrong copy. So the neighbours
    /// must have moved along: one of them for a run with a unique line, all of them otherwise.
    fn relocate(&self, start: usize, end: usize) -> Option<usize> {
        let Some(map) = self.map else {
            return Some(start);
        };
        let at = map[start]?;
        if (start..=end).any(|line| map[line] != Some(at + line - start)) {
            return None;
        }
        let before = start
            .checked_sub(1)
            .map(|line| map[line].is_some_and(|now| now + 1 == at));
        let after = map
            .get(end + 1)
            .map(|now| *now == Some(at + end + 1 - start));
        let mut neighbours = before.into_iter().chain(after);
        let (base, current) = (self.base.keys(), self.current.keys());
        let once = |keys: &[&str], key: &str| keys.iter().filter(|k| **k == key).count() == 1;
        let unique = base[start..=end]
            .iter()
            .any(|key| !key.is_empty() && once(&base, key) && once(&current, key));
        let safe = if unique {
            (before.is_none() && after.is_none()) || neighbours.any(|moved| moved)
        } else {
            (before.is_some() || after.is_some()) && neighbours.all(|moved| moved)
        };
        safe.then_some(at)
    }
}

struct Splice<'p> {
    start: usize,
    end: usize,
    removes: bool,
    insert: Vec<String>,
    source: &'p str,
}

/// New document plus its changed ranges, or the two operations that collide.
type Spliced = Result<(Document, Vec<(usize, usize)>), (String, String)>;

fn splice(doc: Document, mut splices: Vec<Splice<'_>>) -> Spliced {
    // Stable, so insertions at one place keep the order of the patch and precede a removal there.
    splices.sort_by_key(|splice| (splice.start, splice.removes));
    let mut last_removal: Option<&Splice<'_>> = None;
    for splice in &splices {
        if let Some(removal) = last_removal.filter(|removal| splice.start < removal.end) {
            return Err((splice.source.to_owned(), removal.source.to_owned()));
        }
        if splice.removes {
            last_removal = Some(splice);
        }
    }

    let unterminated = doc.lines.last().is_some_and(|line| line.ending.is_empty());
    let ending = doc
        .lines
        .first()
        .map(|line| line.ending)
        .filter(|ending| !ending.is_empty())
        .unwrap_or("\n");
    let mut rest = doc.lines.into_iter();
    let mut taken = 0;
    let mut lines = Vec::new();
    let mut changes = Vec::with_capacity(splices.len());
    for splice in splices {
        lines.extend(rest.by_ref().take(splice.start - taken));
        let removed: Vec<Line> = rest.by_ref().take(splice.end - splice.start).collect();
        taken = splice.end;
        let from = lines.len();
        // Mixed endings stay mixed: new lines follow the lines they replace.
        let local = removed
            .first()
            .map(|line| line.ending)
            .filter(|ending| !ending.is_empty())
            .unwrap_or(ending);
        lines.extend(splice.insert.into_iter().map(|text| Line {
            text,
            ending: local,
            seen: true,
        }));
        changes.push((from, lines.len()));
    }
    lines.extend(rest);
    let last = lines.len().saturating_sub(1);
    for (index, line) in lines.iter_mut().enumerate() {
        if index == last && unterminated {
            line.ending = "";
        } else if line.ending.is_empty() {
            line.ending = ending;
        }
    }
    let bom = doc.bom;
    Ok((Document { bom, lines }, changes))
}

/// Last line of the block that starts on `start` (0-based), or `None` when that is not clear.
///
/// There is no parser here, so two independent signs have to agree: brackets close, and they do so
/// at the indentation the block started with. Blocks without brackets end with their indentation.
fn block_end(lines: &[&str], start: usize, markdown: bool) -> Option<usize> {
    let head = lines[start];
    if markdown {
        let level = heading_level(head)?;
        let mut fenced = false;
        let next = lines.iter().skip(start + 1).position(|line| {
            fenced ^= line.trim_start().starts_with("```");
            !fenced && heading_level(line).is_some_and(|other| other <= level)
        });
        let end = next.map_or(lines.len(), |offset| start + 1 + offset);
        return (start..end).rev().find(|line| !lines[*line].is_empty());
    }
    let indent = |line: &str| line.len() - line.trim_start().len();
    if head.trim().is_empty() {
        return None;
    }
    let mut depth = bracket_balance(head);
    let mut end = start;
    if depth > 0 {
        while depth > 0 {
            end += 1;
            depth += bracket_balance(lines.get(end)?);
        }
        if depth < 0 || indent(lines[end]) != indent(head) {
            return None;
        }
    }
    if lines[end].ends_with(':') {
        let body = lines
            .iter()
            .enumerate()
            .skip(end + 1)
            .take_while(|(_, line)| line.is_empty() || indent(line) > indent(head));
        end = body
            .filter(|(_, line)| !line.is_empty())
            .last()
            .map(|(line, _)| line)?;
    }
    (end > start).then_some(end)
}

fn heading_level(line: &str) -> Option<usize> {
    let level = line.bytes().take_while(|byte| *byte == b'#').count();
    ((1..=6).contains(&level) && line[level..].starts_with(' ')).then_some(level)
}

/// Opening minus closing brackets, skipping double-quoted strings, character literals and `//`
/// comments.
fn bracket_balance(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut balance = 0;
    let mut at = 0;
    let mut quoted = false;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 1,
            b'"' => quoted = !quoted,
            _ if quoted => {}
            b'\'' if bytes.get(at + 2) == Some(&b'\'') => at += 2,
            b'/' if bytes.get(at + 1) == Some(&b'/') => break,
            b'(' | b'[' | b'{' => balance += 1,
            b')' | b']' | b'}' => balance -= 1,
            _ => {}
        }
        at += 1;
    }
    balance
}

/// Position in `new` of every line of `old` that a shortest edit script keeps, by Myers' greedy
/// algorithm. `None` when the versions are too far apart.
fn unchanged_lines(old: &[&str], new: &[&str]) -> Option<Vec<Option<usize>>> {
    let mut map = vec![None; old.len()];
    let same = |(a, b): &(&&str, &&str)| a == b;
    let prefix = old.iter().zip(new).take_while(same).count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(same)
        .count();
    for (line, slot) in map.iter_mut().enumerate().take(prefix) {
        *slot = Some(line);
    }
    for back in 1..=suffix {
        map[old.len() - back] = Some(new.len() - back);
    }
    let gone = &old[prefix..old.len() - suffix];
    let come = &new[prefix..new.len() - suffix];

    // Diagonal k = x - y is stored at index k + max, which keeps every index unsigned.
    let max = (gone.len() + come.len()).min(MAX_DIFF_EDITS);
    let mut furthest = vec![0_usize; 2 * max + 2];
    let mut trace = Vec::new();
    let goes_down = |furthest: &[usize], k: usize, edits: usize| {
        k == max - edits || (k != max + edits && furthest[k - 1] < furthest[k + 1])
    };
    let reached = (0..=max).find(|edits| {
        trace.push(furthest.clone());
        (max - edits..=max + edits).step_by(2).any(|k| {
            let mut x = if goes_down(&furthest, k, *edits) {
                furthest[k + 1]
            } else {
                furthest[k - 1] + 1
            };
            let mut y = x + max - k;
            while x < gone.len() && y < come.len() && gone[x] == come[y] {
                x += 1;
                y += 1;
            }
            furthest[k] = x;
            x >= gone.len() && y >= come.len()
        })
    })?;

    let (mut x, mut y) = (gone.len(), come.len());
    for edits in (0..=reached).rev() {
        let before = &trace[edits];
        let (from_x, from_y, snake_x) = if edits == 0 {
            (0, 0, 0)
        } else {
            let k = x + max - y;
            if goes_down(before, k, edits) {
                let from = before[k + 1];
                (from, from + max - (k + 1), from)
            } else {
                let from = before[k - 1];
                (from, from + max - (k - 1), from + 1)
            }
        };
        while x > snake_x {
            x -= 1;
            y -= 1;
            map[prefix + x] = Some(prefix + y);
        }
        (x, y) = (from_x, from_y);
    }
    Some(map)
}
