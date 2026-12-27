//! Strict LF-only (`0x0A`) JSONL frame reader preserving literal UTF-8 `U+2028` and `U+2029`.
//!
//! Unlike Unicode line splitters or JavaScript regexes that break lines on `U+2028` (Line
//! Separator) or `U+2029` (Paragraph Separator), every stdio JSONL harness adapter reads strictly
//! until byte `0x0A`.

use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Default maximum permitted single JSONL frame length (`16 MiB`).
pub const DEFAULT_MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned by [`LfLineReader`].
#[derive(Debug, Error)]
pub enum FramingError {
    /// Underlying async reader I/O failure.
    #[error("JSONL reader I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Frame exceeded configured `max_line_bytes` bound.
    #[error("JSONL frame exceeded maximum length of {max_bytes} bytes")]
    LineTooLong {
        /// Maximum permitted byte length.
        max_bytes: usize,
    },
    /// Frame bytes were not valid UTF-8.
    #[error("JSONL frame contained invalid UTF-8")]
    InvalidUtf8,
}

/// Async byte-level LF-only (`0x0A`) line reader that never splits on `U+2028` or `U+2029`.
#[derive(Debug)]
pub struct LfLineReader<R> {
    reader: R,
    buf: Vec<u8>,
    max_line_bytes: usize,
}

impl<R: AsyncBufRead + Unpin> LfLineReader<R> {
    /// Wraps an async buffered reader with [`DEFAULT_MAX_LINE_BYTES`] bound.
    pub fn new(reader: R) -> Self {
        Self::with_max_bytes(reader, DEFAULT_MAX_LINE_BYTES)
    }

    /// Wraps an async buffered reader with an explicit maximum frame size in bytes.
    pub fn with_max_bytes(reader: R, max_line_bytes: usize) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(4096),
            max_line_bytes: max_line_bytes.max(64),
        }
    }

    /// Reads the next LF-delimited (`0x0A`) UTF-8 frame, returning `Ok(None)` at clean EOF.
    ///
    /// Literal UTF-8 `U+2028` (`0xE2 0x80 0xA8`) and `U+2029` (`0xE2 0x80 0xA9`) are preserved
    /// verbatim inside the returned string.
    pub async fn next_line(&mut self) -> Result<Option<String>, FramingError> {
        self.buf.clear();
        let mut total = 0usize;

        loop {
            let chunk = self.reader.fill_buf().await?;
            if chunk.is_empty() {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                break;
            }

            if let Some(lf_pos) = chunk.iter().position(|&b| b == b'\n') {
                let take_len = lf_pos + 1;
                if total.saturating_add(lf_pos) > self.max_line_bytes {
                    self.reader.consume(take_len);
                    return Err(FramingError::LineTooLong {
                        max_bytes: self.max_line_bytes,
                    });
                }
                self.buf.extend_from_slice(&chunk[..lf_pos]);
                self.reader.consume(take_len);
                break;
            }

            let chunk_len = chunk.len();
            total = total.saturating_add(chunk_len);
            if total > self.max_line_bytes {
                self.reader.consume(chunk_len);
                return Err(FramingError::LineTooLong {
                    max_bytes: self.max_line_bytes,
                });
            }
            self.buf.extend_from_slice(chunk);
            self.reader.consume(chunk_len);
        }

        if self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        }

        let line = std::str::from_utf8(&self.buf)
            .map_err(|_| FramingError::InvalidUtf8)?
            .to_owned();
        Ok(Some(line))
    }
}

/// Splits raw bytes strictly on ASCII `0x0A` (`\n`), stripping an optional preceding `0x0D`
/// (`\r`) while preserving literal UTF-8 `U+2028` and `U+2029`.
pub fn split_lf_lines(bytes: &[u8]) -> Result<Vec<String>, FramingError> {
    let mut lines = Vec::new();
    for raw_line in bytes.split(|&b| b == b'\n') {
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if trimmed.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(trimmed)
            .map_err(|_| FramingError::InvalidUtf8)?
            .to_owned();
        lines.push(s);
    }
    Ok(lines)
}
