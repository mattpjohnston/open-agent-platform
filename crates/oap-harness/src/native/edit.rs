//! Fuzzy multi-edit fallback and the serialized, atomic file writes behind every edit tool.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio_util::sync::CancellationToken;

pub(super) const BOM: char = '\u{feff}';
const HINT_LINES: usize = 12;
/// Least similarity, in thousandths, worth pointing the model at.
const HINT_MIN_SIMILARITY: usize = 500;

/// Replaces one unique occurrence of `old_text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    /// Text to find.
    pub old_text: String,
    /// Text to put in its place.
    pub new_text: String,
}

/// How loosely an edit had to be matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchTier {
    /// Identical apart from line endings.
    Exact,
    /// Identical once typographic quotes, dashes and spaces are plain ASCII.
    Unicode,
    /// Also ignoring whitespace at line ends.
    TrailingWhitespace,
}

/// Text to put in place of a byte range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextReplacement {
    /// Range in the original text.
    pub range: Range<usize>,
    /// New text.
    pub text: String,
}

/// Result of [`apply_edits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedEdit {
    /// Whole new text.
    pub content: String,
    /// Changed regions as whole lines, for display.
    pub hunks: Vec<TextReplacement>,
    /// Loosest tier any edit needed.
    pub tier: MatchTier,
}

/// Edit failure, worded for the model that sent the edit. `index` counts from 1.
#[derive(Debug, Error)]
pub enum EditError {
    /// Nothing to apply.
    #[error("no edits were given")]
    NoEdits,
    /// `old_text` is empty.
    #[error("edit {index}: old_text is empty")]
    EmptyOldText {
        /// Edit number.
        index: usize,
    },
    /// `old_text` equals `new_text`.
    #[error("edit {index}: old_text and new_text are the same")]
    NoChange {
        /// Edit number.
        index: usize,
    },
    /// `old_text` does not occur.
    #[error("edit {index}: old_text was not found. {hint}")]
    NotFound {
        /// Edit number.
        index: usize,
        /// What the file has instead.
        hint: String,
    },
    /// `old_text` occurs more than once.
    #[error("edit {index}: old_text occurs {count} times; add surrounding lines to make it unique")]
    Ambiguous {
        /// Edit number.
        index: usize,
        /// Occurrences.
        count: usize,
    },
    /// Two edits touch the same text.
    #[error("edits {first} and {second} overlap; merge them into one")]
    Overlap {
        /// Earlier edit number.
        first: usize,
        /// Later edit number.
        second: usize,
    },
    /// The caller was cancelled before the write began.
    #[error("[oap] The operator interrupted the turn.")]
    Cancelled,
    /// The file could not be read or written.
    #[error("{}: {source}", path.display())]
    Io {
        /// File.
        path: PathBuf,
        /// Cause, including text that is not UTF-8.
        source: io::Error,
    },
}

impl EditError {
    fn io(path: &Path, source: io::Error) -> Self {
        Self::Io {
            path: path.to_owned(),
            source,
        }
    }
}

/// Normalized text plus the original byte offset of each of its bytes and of its end.
struct View {
    text: String,
    offsets: Vec<usize>,
    end_offsets: Vec<usize>,
}

impl View {
    fn new(source: &str, tier: MatchTier) -> Self {
        let body = source.strip_prefix(BOM).unwrap_or(source);
        let mut start = source.len() - body.len();
        let mut text = String::with_capacity(body.len());
        let mut offsets = Vec::with_capacity(body.len() + 1);
        let mut end_offsets = Vec::with_capacity(body.len());
        for line in body.split_inclusive('\n') {
            let content = line_content(line);
            let kept = if tier == MatchTier::TrailingWhitespace {
                content.trim_end()
            } else {
                content
            };
            for (at, original) in kept.char_indices() {
                let c = if tier == MatchTier::Exact {
                    original
                } else {
                    plain_ascii(original)
                };
                text.push(c);
                offsets.resize(text.len(), start + at);
                end_offsets.resize(text.len(), start + at + original.len_utf8());
            }
            if line.ends_with('\n') {
                text.push('\n');
                offsets.push(start + kept.len());
                end_offsets.push(start + line.len());
            }
            start += line.len();
        }
        offsets.push(source.len());
        Self {
            text,
            offsets,
            end_offsets,
        }
    }

    /// Start of every occurrence, overlapping ones included.
    fn find_all(&self, needle: &str, at_line_end: bool) -> Vec<usize> {
        let step = needle.chars().next().map_or(1, char::len_utf8);
        let mut hits = Vec::new();
        let mut from = 0;
        while let Some(at) = self.text[from..].find(needle) {
            let start = from + at;
            let rest = &self.text[start + needle.len()..];
            if !at_line_end || rest.is_empty() || rest.starts_with('\n') {
                hits.push(start);
            }
            from = start + step;
        }
        hits
    }
}

fn line_content(line: &str) -> &str {
    line.strip_suffix('\n')
        .map_or(line, |line| line.strip_suffix('\r').unwrap_or(line))
}

fn plain_ascii(c: char) -> char {
    match c {
        '\u{2018}'..='\u{201b}' => '\'',
        '\u{201c}'..='\u{201f}' => '"',
        '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
        '\u{a0}' | '\u{2002}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => ' ',
        other => other,
    }
}

/// Applies every edit against the original text, or none of them.
///
/// Matching tries each [`MatchTier`] in turn. Text outside the changed lines keeps its exact bytes,
/// including its byte order mark, line endings and typography.
pub fn apply_edits(original: &str, edits: &[Replacement]) -> Result<AppliedEdit, EditError> {
    if edits.is_empty() {
        return Err(EditError::NoEdits);
    }
    let mut found: Vec<Option<(Range<usize>, TextReplacement)>> = vec![None; edits.len()];
    let mut loosest = MatchTier::Exact;
    for tier in [
        MatchTier::Exact,
        MatchTier::Unicode,
        MatchTier::TrailingWhitespace,
    ] {
        if found.iter().all(Option::is_some) {
            break;
        }
        let view = View::new(original, tier);
        for (index, edit) in edits.iter().enumerate() {
            if found[index].is_none()
                && let Some(hit) = locate(original, &view, tier, index + 1, edit)?
            {
                found[index] = Some(hit);
                loosest = tier;
            }
        }
    }

    let mut spans = Vec::with_capacity(edits.len());
    for (index, (hit, edit)) in found.into_iter().zip(edits).enumerate() {
        let Some((matched, replacement)) = hit else {
            return Err(EditError::NotFound {
                index: index + 1,
                hint: miss_hint(original, &edit.old_text, &edit.new_text),
            });
        };
        spans.push((matched, index + 1, replacement));
    }
    spans.sort_by_key(|(matched, ..)| matched.start);
    for pair in spans.windows(2) {
        if let [(before, first, _), (after, second, _)] = pair
            && after.start < before.end
        {
            return Err(EditError::Overlap {
                first: *first.min(second),
                second: *first.max(second),
            });
        }
    }
    let replacements: Vec<TextReplacement> = spans.into_iter().map(|(.., r)| r).collect();
    let hunks = widen_replacements_to_lines(original, &replacements);
    let mut content = String::with_capacity(original.len());
    let mut copied = 0;
    for hunk in &hunks {
        content.push_str(&original[copied..hunk.range.start]);
        content.push_str(&hunk.text);
        copied = hunk.range.end;
    }
    content.push_str(&original[copied..]);
    Ok(AppliedEdit {
        content,
        hunks,
        tier: loosest,
    })
}

/// Finds one edit at one tier: the whole matched range, and the smaller replacement inside it.
fn locate(
    original: &str,
    view: &View,
    tier: MatchTier,
    index: usize,
    edit: &Replacement,
) -> Result<Option<(Range<usize>, TextReplacement)>, EditError> {
    let old = to_lf(&edit.old_text);
    let new = to_lf(&edit.new_text);
    if old.is_empty() {
        return Err(EditError::EmptyOldText { index });
    }
    if old == new {
        return Err(EditError::NoChange { index });
    }
    let needle = View::new(&old, tier).text;
    if tier != MatchTier::Exact && needle.trim().is_empty() {
        return Ok(None);
    }
    // Trimming the last line of old_text must not turn it into a prefix match of a longer line.
    let trimmed_tail = tier == MatchTier::TrailingWhitespace
        && !old.ends_with('\n')
        && old.trim_end_matches([' ', '\t']).len() < old.len();
    let start = match view.find_all(&needle, trimmed_tail)[..] {
        [] => return Ok(None),
        [start] => start,
        ref hits => {
            return Err(EditError::Ambiguous {
                index,
                count: hits.len(),
            });
        }
    };
    let end = start + needle.len();

    // Lines repeated in new_text as context are left alone, so a loose match cannot rewrite them.
    // Measure each old line's exact normalized byte width in `needle` so a trailing line trimmed
    // to empty (0 bytes) can never subtract bytes from an earlier line.
    let old_lines: Vec<&str> = old.split_inclusive('\n').collect();
    let new_lines: Vec<&str> = new.split_inclusive('\n').collect();
    let old_needle_lens: Vec<usize> = old_lines
        .iter()
        .map(|line| View::new(line, tier).text.len())
        .collect();
    let shared = |pairs: &mut dyn Iterator<Item = (&&str, &&str)>| {
        pairs.take_while(|(old, new)| old == new).count()
    };
    let head = shared(&mut old_lines.iter().zip(&new_lines));
    let tail = shared(
        &mut old_lines[head..]
            .iter()
            .rev()
            .zip(new_lines[head..].iter().rev()),
    );
    let head_bytes: usize = old_needle_lens[..head].iter().sum();
    let tail_bytes: usize = old_needle_lens[old_lines.len() - tail..].iter().sum();
    let changed_start = start + head_bytes;
    let changed_end = end - tail_bytes;
    let start_offset =
        if changed_start > start && view.text.as_bytes().get(changed_start - 1) == Some(&b'\n') {
            view.end_offsets[changed_start - 1]
        } else {
            view.offsets[changed_start]
        };
    let advance_hws = |mut pos: usize| {
        let bytes = original.as_bytes();
        while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        pos
    };
    let end_offset = if changed_end <= changed_start {
        if tail == 0 && trimmed_tail {
            advance_hws(start_offset)
        } else {
            start_offset
        }
    } else {
        let raw_end = view.end_offsets[changed_end - 1];
        if tail == 0 && trimmed_tail {
            advance_hws(raw_end)
        } else {
            raw_end
        }
    };
    let range = start_offset..end_offset;
    let text = new_lines[head..new_lines.len() - tail].concat();
    let text = if line_ending(original, &range) == "\r\n" {
        text.replace('\n', "\r\n")
    } else {
        text
    };
    let matched_start = view.offsets[start];
    let matched_end = if end <= start {
        matched_start
    } else {
        let raw_end = view.end_offsets[end - 1];
        if trimmed_tail {
            advance_hws(raw_end)
        } else {
            raw_end
        }
    };
    let matched = matched_start..matched_end;
    Ok(Some((matched, TextReplacement { range, text })))
}

fn to_lf(text: &str) -> String {
    text.strip_prefix(BOM).unwrap_or(text).replace("\r\n", "\n")
}

/// Line ending of the replaced region, else of the file.
fn line_ending(original: &str, range: &Range<usize>) -> &'static str {
    let first_ending = |text: &str| {
        let at = text.find('\n')?;
        Some(if text[..at].ends_with('\r') {
            "\r\n"
        } else {
            "\n"
        })
    };
    first_ending(&original[range.clone()])
        .or_else(|| first_ending(original))
        .unwrap_or("\n")
}

/// Extends replacements to whole lines, merging those that end up sharing one.
///
/// `replacements` must be sorted and must not overlap.
pub fn widen_replacements_to_lines(
    original: &str,
    replacements: &[TextReplacement],
) -> Vec<TextReplacement> {
    let at_line_start = |at: usize| at == 0 || original[..at].ends_with('\n');
    let line_start = |at: usize| original[..at].rfind('\n').map_or(0, |newline| newline + 1);
    let line_end = |at: usize| {
        original[at..]
            .find('\n')
            .map_or(original.len(), |newline| at + newline + 1)
    };
    let mut lines: Vec<TextReplacement> = Vec::with_capacity(replacements.len());
    // Original offset up to which the last hunk's text is final.
    let mut settled = 0;
    for TextReplacement { range, text } in replacements {
        match lines.last_mut() {
            Some(last) if range.start < last.range.end => {
                // The hunk already carries the original tail of its line: redo that part.
                let tail = last.range.end - settled;
                last.text.truncate(last.text.len() - tail);
                last.text.push_str(&original[settled..range.start]);
                last.text.push_str(text);
            }
            _ => {
                let start = line_start(range.start);
                lines.push(TextReplacement {
                    range: start..range.end,
                    text: format!("{}{text}", &original[start..range.start]),
                });
            }
        }
        if let Some(last) = lines.last_mut() {
            let whole = at_line_start(range.end)
                && (last.text.is_empty() || last.text.ends_with('\n'))
                && at_line_start(last.range.start);
            let end = if whole {
                range.end
            } else {
                line_end(range.end)
            };
            last.text.push_str(&original[range.end..end]);
            last.range.end = end;
            settled = range.end;
        }
    }
    lines
}

/// Explains a failed match: the edit is already in place, or these are the closest lines.
pub fn miss_hint(content: &str, old_text: &str, new_text: &str) -> String {
    let tier = MatchTier::TrailingWhitespace;
    let view = View::new(content, tier).text;
    let wanted = View::new(new_text, tier).text;
    if !wanted.trim().is_empty()
        && let Some(at) = view.find(&wanted)
    {
        let line = view[..at].matches('\n').count() + 1;
        return format!(
            "new_text is already present at line {line}, so this edit may already be applied. Read the file again before retrying."
        );
    }

    let old = View::new(old_text, tier).text;
    let old: Vec<&str> = old
        .lines()
        .skip_while(|line| line.trim().is_empty())
        .take(HINT_LINES)
        .collect();
    let lines: Vec<&str> = view.lines().collect();
    let best = (0..lines.len())
        .map(|start| {
            let score: usize = old
                .iter()
                .zip(&lines[start..])
                .map(|(old, line)| similarity(old.trim(), line.trim()))
                .sum();
            (score / old.len().max(1), start)
        })
        .max_by_key(|(score, start)| (*score, std::cmp::Reverse(*start)));
    let Some((_, start)) = best.filter(|(score, _)| *score >= HINT_MIN_SIMILARITY) else {
        return "No similar lines exist. Read the file again before retrying.".to_owned();
    };
    let mut hint = "Closest lines:".to_owned();
    for (number, line) in content
        .lines()
        .enumerate()
        .skip(start)
        .take(old.len().max(1))
    {
        let _ = write!(hint, "\n{}:{line}", number + 1);
    }
    hint
}

/// Shared prefix and suffix as thousandths of the longer line.
fn similarity(a: &str, b: &str) -> usize {
    if a == b {
        return 1_000;
    }
    let (long, short) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    let prefix = long
        .bytes()
        .zip(short.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let suffix = long
        .bytes()
        .rev()
        .zip(short.bytes().rev())
        .take(short.len() - prefix)
        .take_while(|(a, b)| a == b)
        .count();
    (prefix + suffix) * 1_000 / long.len()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FileKey {
    Path(PathBuf),
    #[cfg(unix)]
    Inode {
        dev: u64,
        ino: u64,
    },
}

/// Per-file queues that make read-modify-write edits from parallel tools take turns, in call order.
#[derive(Debug, Clone, Default)]
pub struct FileMutationQueues {
    files: Arc<Mutex<HashMap<FileKey, Weak<AsyncMutex<()>>>>>,
}

impl FileMutationQueues {
    async fn lock_key_cancellable(
        &self,
        key: FileKey,
        cancel: &CancellationToken,
    ) -> Result<OwnedMutexGuard<()>, EditError> {
        let queue = {
            let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
            files.retain(|_, queue| queue.strong_count() > 0);
            let existing = files.get(&key).and_then(Weak::upgrade);
            existing.unwrap_or_else(|| {
                let queue = Arc::new(AsyncMutex::new(()));
                files.insert(key, Arc::downgrade(&queue));
                queue
            })
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(EditError::Cancelled),
            guard = queue.lock_owned() => Ok(guard),
        }
    }

    async fn lock_file_queues(
        &self,
        target: &Path,
        display_path: &Path,
        cancel: &CancellationToken,
    ) -> Result<Vec<OwnedMutexGuard<()>>, EditError> {
        let path_guard = self
            .lock_key_cancellable(FileKey::Path(target.to_owned()), cancel)
            .await?;
        let mut guards = vec![path_guard];
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            loop {
                let meta = match tokio::fs::metadata(target).await {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                    Err(source) => return Err(EditError::io(display_path, source)),
                };
                if meta.nlink() <= 1 {
                    break;
                }
                let (dev, ino) = (meta.dev(), meta.ino());
                let inode_guard = self
                    .lock_key_cancellable(FileKey::Inode { dev, ino }, cancel)
                    .await?;
                let rechecked = match tokio::fs::metadata(target).await {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                    Err(source) => return Err(EditError::io(display_path, source)),
                };
                if rechecked.dev() == dev && rechecked.ino() == ino {
                    guards.push(inode_guard);
                    break;
                }
            }
        }
        Ok(guards)
    }

    /// Applies edits to a file under a strict two-level `Path -> Inode` queue.
    ///
    /// Regular files are replaced via atomic rename; hard-linked files (`nlink > 1`) are
    /// pre-staged to check capacity before an inode-preserving write with rollback on error.
    pub async fn edit_file(
        &self,
        path: &Path,
        edits: &[Replacement],
    ) -> Result<AppliedEdit, EditError> {
        self.edit_file_cancellable(path, edits, &CancellationToken::new())
            .await
    }

    /// Same as [`Self::edit_file`], checking `cancel` immediately after acquiring the queue
    /// guards and before reading or modifying the file.
    pub async fn edit_file_cancellable(
        &self,
        path: &Path,
        edits: &[Replacement],
        cancel: &CancellationToken,
    ) -> Result<AppliedEdit, EditError> {
        let target = tokio::fs::canonicalize(path)
            .await
            .map_err(|source| EditError::io(path, source))?;
        let guards = self.lock_file_queues(&target, path, cancel).await?;
        if cancel.is_cancelled() {
            return Err(EditError::Cancelled);
        }
        let original = tokio::fs::read_to_string(&target)
            .await
            .map_err(|source| EditError::io(path, source))?;
        let applied = apply_edits(&original, edits)?;
        write_files(vec![(target, original, applied.content.clone())], guards)
            .await
            .map_err(|(_, source)| EditError::io(path, source))?;
        Ok(applied)
    }

    /// Creates or atomically replaces a file under the same two-level `Path -> Inode` queue as
    /// [`Self::edit_file_cancellable`], checking `cancel` immediately after acquiring the queue.
    ///
    /// `path` must already have its existing parent directory canonicalized (and created for new
    /// files). Existing files are replaced via atomic rename (or pre-staged inode-preserving write
    /// with rollback when `nlink > 1`); missing files are staged and published with
    /// `persist_noclobber`.
    pub async fn write_file(
        &self,
        path: &Path,
        content: String,
        cancel: &CancellationToken,
    ) -> Result<(), EditError> {
        let target = match tokio::fs::canonicalize(path).await {
            Ok(canon) => canon,
            Err(err) if err.kind() == io::ErrorKind::NotFound => path.to_owned(),
            Err(source) => return Err(EditError::io(path, source)),
        };
        let guards = self.lock_file_queues(&target, path, cancel).await?;
        if cancel.is_cancelled() {
            return Err(EditError::Cancelled);
        }
        match tokio::fs::metadata(&target).await {
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(EditError::io(
                        path,
                        io::Error::new(io::ErrorKind::InvalidInput, "is not a regular file"),
                    ));
                }
                let original = tokio::fs::read_to_string(&target)
                    .await
                    .map_err(|source| EditError::io(path, source))?;
                write_files(vec![(target, original, content)], guards)
                    .await
                    .map_err(|(_, source)| EditError::io(path, source))?;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let target_owned = target;
                let write = tokio::task::spawn_blocking(move || {
                    let _guards = guards;
                    let folder = target_owned
                        .parent()
                        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
                    let mut builder = tempfile::Builder::new();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        // Staging files default to 0600. The umask still applies to this.
                        builder.permissions(std::fs::Permissions::from_mode(0o666));
                    }
                    let mut staged = builder.tempfile_in(folder)?;
                    staged.write_all(content.as_bytes())?;
                    staged.as_file().sync_all()?;
                    staged
                        .persist_noclobber(&target_owned)
                        .map_err(|error| error.error)?;
                    Ok::<(), io::Error>(())
                });
                write
                    .await
                    .unwrap_or_else(|join| Err(io::Error::other(join)))
                    .map_err(|source| EditError::io(path, source))
            }
            Err(source) => Err(EditError::io(path, source)),
        }
    }
}

/// Replaces files one by one: atomic rename for regular files, and pre-staged inode-preserving
/// write with rollback on error for hard-linked files (`nlink > 1`). Holds the queue guards until
/// the last write ends, even if the caller is cancelled.
pub(super) async fn write_files(
    files: Vec<(PathBuf, String, String)>,
    guards: Vec<OwnedMutexGuard<()>>,
) -> Result<(), (PathBuf, io::Error)> {
    let write = tokio::task::spawn_blocking(move || {
        let _guards = guards;
        for (path, original, content) in files {
            replace_file(&path, original.as_bytes(), content.as_bytes())
                .map_err(|error| (path, error))?;
        }
        Ok(())
    });
    write
        .await
        .unwrap_or_else(|join| Err((PathBuf::new(), io::Error::other(join))))
}

fn replace_file(path: &Path, original: &[u8], content: &[u8]) -> io::Result<()> {
    let meta = std::fs::metadata(path)?;
    let folder = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    #[cfg(unix)]
    {
        use std::io::{Seek, SeekFrom};
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            // Stage first so ENOSPC or directory errors fail before touching the shared inode.
            {
                let mut probe = tempfile::NamedTempFile::new_in(folder)?;
                probe.write_all(content)?;
                probe.as_file().sync_all()?;
            }
            let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
            let write_res = (|| -> io::Result<()> {
                file.write_all(content)?;
                file.set_len(content.len() as u64)?;
                file.sync_all()
            })();
            if let Err(err) = write_res {
                let _ = (|| -> io::Result<()> {
                    file.seek(SeekFrom::Start(0))?;
                    file.write_all(original)?;
                    file.set_len(original.len() as u64)?;
                    file.sync_all()
                })();
                return Err(err);
            }
            return Ok(());
        }
    }
    let _ = original;
    let permissions = meta.permissions();
    let mut staged = tempfile::NamedTempFile::new_in(folder)?;
    staged.write_all(content)?;
    staged.as_file().set_permissions(permissions)?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    Ok(())
}
