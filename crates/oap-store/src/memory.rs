//! Thread search, original transcripts, and opt-in Git trailers.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use oap_domain::{ContextEdit, DomainEvent, ProjectId, ThreadId, Turn, TurnId};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::store::{
    EventSink, SqliteEventStore, StoreError, from_i64, has_session_memory_schema,
    sanitize_fts5_query, to_i64,
};

/// Canonical Git commit trailer key emitted when `--thread-trailer` is enabled.
pub const THREAD_TRAILER_KEY: &str = "OAP-Thread-ID";

/// Historical Git commit trailer key kept readable on existing commits.
pub const LEGACY_SESSION_TRAILER_KEY: &str = "OAP-Session-ID";

pub fn format_thread_trailer(thread_id: &ThreadId, enabled: bool) -> Option<String> {
    enabled.then(|| format!("{THREAD_TRAILER_KEY}: {thread_id}"))
}

fn parse_oap_trailer_line(line: &str) -> Option<(&'static str, &str)> {
    let (key, value) = line.split_once(':')?;
    let key = key.trim();
    if key.eq_ignore_ascii_case(THREAD_TRAILER_KEY) {
        Some((THREAD_TRAILER_KEY, value.trim()))
    } else if key.eq_ignore_ascii_case(LEGACY_SESSION_TRAILER_KEY) {
        Some((LEGACY_SESSION_TRAILER_KEY, value.trim()))
    } else {
        None
    }
}

pub fn validate_commit_message_trailer_with_existing(
    message: &str,
    enabled: bool,
    source_messages: &[String],
) -> Result<(), StoreError> {
    if enabled {
        return Ok(());
    }
    let existing: BTreeSet<(&'static str, &str)> = source_messages
        .iter()
        .flat_map(|src| src.split(['\r', '\n']).filter_map(parse_oap_trailer_line))
        .collect();
    for line in message.split(['\r', '\n']) {
        if let Some((key, value)) = parse_oap_trailer_line(line)
            && !existing.contains(&(key, value))
        {
            return Err(StoreError::ThreadTrailerDisabled { key });
        }
    }
    Ok(())
}

pub fn validate_commit_message_trailer(message: &str, enabled: bool) -> Result<(), StoreError> {
    validate_commit_message_trailer_with_existing(message, enabled, &[])
}

/// Extracts a validated [`ThreadId`] from the final trailer paragraph of `message`, checking
/// `OAP-Thread-ID` first and falling back to historical `OAP-Session-ID` trailers.
pub fn extract_thread_id_from_commit_message(message: &str) -> Option<ThreadId> {
    let lines: Vec<&str> = message
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let end = lines.iter().rposition(|l| !l.trim().is_empty())?;
    let start = lines[..=end]
        .iter()
        .rposition(|l| l.trim().is_empty())
        .map_or(0, |idx| idx + 1);
    let mut canonical_hit = None;
    let mut legacy_hit = None;
    for line in &lines[start..=end] {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if key.eq_ignore_ascii_case(THREAD_TRAILER_KEY) {
            if let Ok(tid) = ThreadId::new(val.to_owned()) {
                canonical_hit = Some(tid);
            }
        } else if key.eq_ignore_ascii_case(LEGACY_SESSION_TRAILER_KEY)
            && let Ok(tid) = ThreadId::new(val.to_owned())
        {
            legacy_hit = Some(tid);
        }
    }
    canonical_hit.or(legacy_hit)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindSessionQuery {
    /// Literal keywords and optional `project:`, `repo:`, `commit:`, `pr:`,
    /// `after:` (Unix ms or UTC YYYY-MM-DD), and `--file path` filters.
    pub query: String,
    /// Project ID or display name.
    pub project: Option<String>,
    /// Basename of the registered project root.
    pub repo: Option<String>,
    /// Full or abbreviated Git commit SHA.
    pub commit: Option<String>,
    pub pr: Option<u32>,
    pub after_ms: Option<u64>,
    /// Exact repository-relative path, including any whitespace.
    pub file: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionSearchHit {
    pub thread_id: ThreadId,
    pub project_id: ProjectId,
    pub title: String,
    pub snippet: String,
    /// FTS5 BM25, lower is better. Filter-only hits have rank zero.
    pub rank: f64,
    pub matched_paths: Vec<String>,
    pub latest_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadSessionRequest {
    pub thread_id: ThreadId,
    /// Apply global edits and edits scoped to this branch when annotating originals.
    pub branch_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTranscriptView {
    pub turns: Vec<Turn>,
    pub records: Vec<SessionRecord>,
    pub context_edits: Vec<ContextEdit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    pub seq: u64,
    /// Only a `ToolCompleted` event establishes the outcome of a `ToolStarted` attempt.
    pub event: DomainEvent,
    pub superseded_by_edit_id: Option<String>,
}

pub(crate) struct CheckpointTouches {
    thread_id: ThreadId,
    turn_id: TurnId,
    paths: Vec<String>,
    commit_sha: String,
    captured_at_ms: u64,
}

impl CheckpointTouches {
    pub(crate) fn record(&self, tx: &Transaction<'_>) -> Result<(), StoreError> {
        record_paths(
            tx,
            &self.thread_id,
            &self.turn_id,
            &self.paths,
            Some(&self.commit_sha),
            self.captured_at_ms,
        )
    }
}

// The durable checkpoint event names only *excluded* paths. Read the two immutable
// trees before taking SQLite's writer lock, never the live working directory.
pub(crate) fn checkpoint_touches(
    conn: &Connection,
    events: &[DomainEvent],
) -> Result<Vec<CheckpointTouches>, StoreError> {
    let mut touches = Vec::new();
    for event in events {
        let DomainEvent::CheckpointCaptured {
            thread_id,
            turn_id,
            git_ref,
            captured_at_ms,
            excluded_base_drift_files,
            files_changed,
            skipped_non_git,
            ..
        } = event
        else {
            continue;
        };
        if *files_changed == 0
            || *skipped_non_git == Some(true)
            || *git_ref != format!("refs/oap/checkpoints/{thread_id}/{turn_id}")
        {
            continue;
        }
        let Some((dir, start)) = conn
            .query_row(
                "SELECT w.path, t.start_ref FROM turns t JOIN threads h ON h.id = t.thread_id
             JOIN workspaces w ON w.id = h.workspace_id
             WHERE t.thread_id = ?1 AND t.id = ?2 AND t.start_ref IS NOT NULL",
                params![thread_id.as_str(), turn_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
        else {
            continue;
        };
        if !matches!(start.len(), 40 | 64) || !start.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let git = |args: &[&str]| -> Result<Vec<u8>, StoreError> {
            let output = Command::new("git")
                .current_dir(&dir)
                .env_remove("OAP_AUTH_TOKEN")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_COMMON_DIR")
                .env_remove("GIT_OBJECT_DIRECTORY")
                .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
                .env_remove("GIT_INDEX_FILE")
                .env("GIT_NO_LAZY_FETCH", "1")
                .env("GIT_ALLOW_PROTOCOL", "")
                .args([
                    "--no-replace-objects",
                    "--literal-pathspecs",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .output()?;
            if !output.status.success() {
                return Err(StoreError::InvalidState("cannot read checkpoint trees"));
            }
            Ok(output.stdout)
        };
        let sha = git(&["rev-parse", "--verify", &format!("{git_ref}^{{commit}}")])?;
        let commit_sha = String::from_utf8_lossy(&sha).trim().to_owned();
        let names = git(&[
            "diff-tree",
            "-r",
            "-z",
            "--name-only",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            &start,
            &commit_sha,
            "--",
            ".",
        ])?;
        let excluded: BTreeSet<_> = excluded_base_drift_files.iter().collect();
        let paths = names
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .filter(|p| !excluded.contains(p))
            .collect();
        touches.push(CheckpointTouches {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            paths,
            commit_sha,
            captured_at_ms: *captured_at_ms,
        });
    }
    Ok(touches)
}

pub(crate) fn record_paths(
    tx: &Transaction<'_>,
    thread: &ThreadId,
    turn: &TurnId,
    paths: &[String],
    sha: Option<&str>,
    time: u64,
) -> Result<(), StoreError> {
    let time = to_i64(time)?;
    let owned: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM turns WHERE thread_id = ?1 AND id = ?2)",
        params![thread.as_str(), turn.as_str()],
        |row| row.get(0),
    )?;
    if !owned {
        return Err(StoreError::InvalidState("turn does not belong to session"));
    }
    let mut insert = tx.prepare(
        "INSERT INTO session_touched_files(thread_id,turn_id,path,commit_sha,touched_at_ms)
         VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(turn_id,path) DO UPDATE SET
             commit_sha = coalesce(excluded.commit_sha,commit_sha),
             touched_at_ms = excluded.touched_at_ms
         WHERE excluded.touched_at_ms >= touched_at_ms",
    )?;
    for path in paths {
        if path.is_empty() || path.contains('\0') {
            return Err(StoreError::InvalidState("invalid touched path"));
        }
        insert.execute(params![thread.as_str(), turn.as_str(), path, sha, time])?;
    }
    if !paths.is_empty() {
        tx.execute(
            "UPDATE session_metadata_tags SET updated_at_ms=max(updated_at_ms,?2)
                    WHERE thread_id=?1",
            params![thread.as_str(), time],
        )?;
    }
    Ok(())
}

impl SqliteEventStore {
    pub fn record_session_touched_files(
        &mut self,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        paths: &[String],
        commit_sha: Option<&str>,
        touched_at_ms: u64,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        record_paths(&tx, thread_id, turn_id, paths, commit_sha, touched_at_ms)?;
        tx.commit()?;
        Ok(())
    }
}

fn after_ms(conn: &Connection, raw: &str) -> Result<u64, StoreError> {
    if let Ok(ms) = raw.parse() {
        return Ok(ms);
    }
    let ms: Option<i64> = conn
        .query_row(
            "SELECT unixepoch(?1)*1000 WHERE length(?1)=10 AND date(?1)=?1",
            [raw],
            |row| row.get(0),
        )
        .optional()?;
    ms.and_then(|value| u64::try_from(value).ok())
        .ok_or(StoreError::InvalidSessionQuery(
            "expected milliseconds or YYYY-MM-DD after 'after:'",
        ))
}

fn set_filter<T: PartialEq>(slot: &mut Option<T>, value: T) -> Result<(), StoreError> {
    if slot.as_ref().is_some_and(|v| *v != value) {
        return Err(StoreError::InvalidSessionQuery("conflicting filters"));
    }
    *slot = Some(value);
    Ok(())
}

impl FindSessionQuery {
    fn has_filters(&self) -> bool {
        self.project.is_some()
            || self.repo.is_some()
            || self.commit.is_some()
            || self.pr.is_some()
            || self.file.is_some()
            || self.after_ms.is_some()
    }

    fn parse(&self, conn: &Connection) -> Result<Self, StoreError> {
        let mut filters = self.clone();
        let mut words = self.query.split_whitespace();
        let mut text = Vec::new();
        while let Some(word) = words.next() {
            let (name, value) = if word == "--file" {
                (
                    "file",
                    words
                        .next()
                        .ok_or(StoreError::InvalidSessionQuery("missing file path"))?,
                )
            } else if let Some(pair) = word.split_once(':') {
                pair
            } else {
                text.push(word);
                continue;
            };
            match name {
                "project" => set_filter(&mut filters.project, value.to_owned())?,
                "repo" => set_filter(&mut filters.repo, value.to_owned())?,
                "commit" => set_filter(&mut filters.commit, value.to_owned())?,
                "file" => set_filter(&mut filters.file, value.to_owned())?,
                "pr" => set_filter(
                    &mut filters.pr,
                    value
                        .parse()
                        .map_err(|_| StoreError::InvalidSessionQuery("invalid PR number"))?,
                )?,
                "after" => set_filter(&mut filters.after_ms, after_ms(conn, value)?)?,
                _ => text.push(word),
            }
        }
        if [
            &filters.project,
            &filters.repo,
            &filters.commit,
            &filters.file,
        ]
        .into_iter()
        .flatten()
        .any(|s| s.is_empty() || s.contains('\0'))
        {
            return Err(StoreError::InvalidSessionQuery(
                "empty filter or embedded NUL",
            ));
        }
        filters.query = text.join(" ");
        Ok(filters)
    }
}

impl SqliteEventStore {
    /// Filters combine with AND. File results use the last touch of that path,
    /// even when the thread has since worked on something else.
    pub fn find_session(
        &self,
        query: &FindSessionQuery,
    ) -> Result<Vec<SessionSearchHit>, StoreError> {
        if !has_session_memory_schema(&self.conn)? {
            return Err(StoreError::MigrationRequired);
        }
        let q = query.parse(&self.conn)?;
        let fts = sanitize_fts5_query(&q.query);
        if fts.is_none() && (!q.query.is_empty() || !q.has_filters()) {
            return Ok(Vec::new());
        }
        let (search, score, snippet) = if fts.is_some() {
            (
                "JOIN thread_fts ON thread_fts.thread_id=t.id AND thread_fts MATCH ?1",
                "thread_fts.rank",
                "snippet(thread_fts,-1,'[',']','...',18)",
            )
        } else {
            ("", "0.0", "coalesce(?2,t.title)")
        };
        let (files, latest) = if q.file.is_some() {
            ("JOIN (SELECT thread_id,max(touched_at_ms) AS touched
                    FROM session_touched_files WHERE path=?2 GROUP BY thread_id) f ON f.thread_id=t.id",
             "f.touched")
        } else {
            ("", "max(t.updated_at_ms,coalesce(m.updated_at_ms,0))")
        };
        let sql = format!(
            "SELECT t.id,t.project_id,t.title,{score} AS score,{snippet},{latest} AS latest
             FROM threads t JOIN projects p ON p.id=t.project_id
             LEFT JOIN session_metadata_tags m ON m.thread_id=t.id
             {search} {files}
             WHERE (?3 IS NULL OR t.project_id=?3 OR p.name=?3 COLLATE NOCASE)
               AND (?4 IS NULL OR substr(rtrim(replace(p.root_path,char(92),'/'),'/'),-length(?4)-1)
                    = '/' || ?4 COLLATE NOCASE)
               AND (?5 IS NULL OR EXISTS (
                    SELECT 1 FROM session_git_tags g WHERE g.thread_id=t.id
                      AND instr(lower(g.commit_sha),lower(?5))=1)
                    OR EXISTS (SELECT 1 FROM session_touched_files a WHERE a.thread_id=t.id
                      AND (?2 IS NULL OR a.path=?2) AND instr(lower(a.commit_sha),lower(?5))=1))
               AND (?6 IS NULL OR EXISTS (
                    SELECT 1 FROM session_git_tags g WHERE g.thread_id=t.id AND g.pr_number=?6))
               AND (?7 IS NULL OR {latest}>?7)
             ORDER BY score, latest DESC, t.id LIMIT ?8"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query(params![
            fts,
            q.file,
            q.project,
            q.repo,
            q.commit,
            q.pr,
            q.after_ms.map(to_i64).transpose()?,
            q.limit
                .map_or(Ok(-1), i64::try_from)
                .map_err(|_| StoreError::IntegerOverflow)?
        ])?;
        let mut hits = Vec::new();
        while let Some(row) = rows.next()? {
            hits.push(SessionSearchHit {
                thread_id: ThreadId::new(row.get::<_, String>(0)?)?,
                project_id: ProjectId::new(row.get::<_, String>(1)?)?,
                title: row.get(2)?,
                rank: row.get(3)?,
                snippet: row.get(4)?,
                matched_paths: q.file.iter().cloned().collect(),
                latest_at_ms: from_i64(row.get(5)?)?,
            });
        }
        Ok(hits)
    }

    /// Loads the full un-truncated `(title, body)` search corpus for `thread_id` so callers can
    /// run canary checks and secret redaction before generating highlighted snippets.
    pub fn load_thread_search_text(
        &self,
        thread_id: &ThreadId,
    ) -> Result<(String, String), StoreError> {
        if let Some(pair) = self
            .conn
            .query_row(
                "SELECT title, body FROM thread_search_corpus WHERE thread_id = ?1",
                params![thread_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
        {
            return Ok(pair);
        }
        let fallback = self
            .conn
            .query_row(
                "SELECT title FROM threads WHERE id = ?1",
                params![thread_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .unwrap_or_default();
        Ok((fallback, String::new()))
    }

    /// Builds a bounded, FTS5-highlighted snippet from ALREADY canary-checked and secret-scrubbed
    /// `(title, body)` text using the exact same `unicode61` tokenizer and query sanitizer as
    /// `thread_fts`. Returns `Ok(None)` when the query has no FTS terms or no scrubbed tokens match.
    pub fn fts5_snippet_for_scrubbed_text(
        scrubbed_title: &str,
        scrubbed_body: &str,
        query: &str,
        max_tokens: usize,
    ) -> Result<Option<String>, StoreError> {
        let mut text_terms = Vec::new();
        let mut words = query.split_whitespace();
        while let Some(word) = words.next() {
            if word == "--file" {
                let _ = words.next();
                continue;
            }
            if let Some((name, _)) = word.split_once(':')
                && matches!(
                    name,
                    "project" | "repo" | "commit" | "pr" | "after" | "file"
                )
            {
                continue;
            }
            text_terms.push(word);
        }
        let filtered_query = text_terms.join(" ");
        let Some(fts) = sanitize_fts5_query(&filtered_query) else {
            return Ok(None);
        };
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE VIRTUAL TABLE tmp USING fts5(title, body, tokenize = 'unicode61');",
        )?;
        conn.execute(
            "INSERT INTO tmp(title, body) VALUES (?1, ?2)",
            params![scrubbed_title, scrubbed_body],
        )?;
        let cap = i64::try_from(max_tokens.clamp(1, 64)).unwrap_or(18);
        let snippet = conn
            .query_row(
                "SELECT snippet(tmp, -1, '[', ']', '...', ?2) FROM tmp WHERE tmp MATCH ?1 LIMIT 1",
                params![fts, cap],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(snippet)
    }
}

pub fn fts5_snippet_for_scrubbed_text(
    scrubbed_title: &str,
    scrubbed_body: &str,
    query: &str,
    max_tokens: usize,
) -> Result<Option<String>, StoreError> {
    SqliteEventStore::fts5_snippet_for_scrubbed_text(
        scrubbed_title,
        scrubbed_body,
        query,
        max_tokens,
    )
}

impl SqliteEventStore {
    /// Read every original and its edits in one snapshot, including active turns.
    pub fn read_session(
        &self,
        req: &ReadSessionRequest,
    ) -> Result<SessionTranscriptView, StoreError> {
        if !has_session_memory_schema(&self.conn)? {
            return Err(StoreError::MigrationRequired);
        }
        let tx = self.conn.unchecked_transaction()?;
        let id = &req.thread_id;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM threads WHERE id=?1)",
            [id.as_str()],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::SessionNotFound);
        }
        let turns = self.list_turns(id)?;
        let context_edits = self.list_context_edits(id)?;
        let edits: BTreeMap<_, _> = context_edits
            .iter()
            .filter(|edit| edit.branch_id.is_none() || edit.branch_id == req.branch_id)
            .map(|edit| (edit.target_item_id.as_str(), &edit.edit_id))
            .collect();
        let mut stmt = tx.prepare(
            "SELECT seq, payload_json FROM session_history WHERE thread_id=?1
             UNION ALL SELECT seq, payload_json FROM session_transcript_events WHERE thread_id=?1
             ORDER BY seq",
        )?;
        let mut rows = stmt.query([id.as_str()])?;
        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let event = serde_json::from_str(&row.get::<_, String>(1)?)?;
            let (turn, item) = match &event {
                DomainEvent::TurnStarted { turn_id, .. }
                | DomainEvent::TurnCompleted { turn_id, .. }
                | DomainEvent::CheckpointCaptured { turn_id, .. }
                | DomainEvent::CheckpointFailed { turn_id, .. } => (turn_id, None),
                DomainEvent::TurnMessage {
                    turn_id, item_id, ..
                }
                | DomainEvent::TurnDelta {
                    turn_id, item_id, ..
                }
                | DomainEvent::ToolStarted {
                    turn_id, item_id, ..
                }
                | DomainEvent::ToolCompleted {
                    turn_id, item_id, ..
                } => (turn_id, Some(item_id.as_str())),
                _ => return Err(StoreError::InvalidState("unknown session record")),
            };
            let superseded_by_edit_id = item
                .and_then(|key| edits.get(key))
                .or_else(|| edits.get(format!("turn:{turn}").as_str()))
                .map(|id| (*id).clone());
            records.push(SessionRecord {
                seq: from_i64(row.get(0)?)?,
                event,
                superseded_by_edit_id,
            });
        }
        Ok(SessionTranscriptView {
            turns,
            records,
            context_edits,
        })
    }
}
