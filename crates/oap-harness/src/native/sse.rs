//! Incremental server-sent events decoder.

use super::types::ProviderError;

/// Largest single event accepted before the stream is treated as broken.
const MAX_EVENT_BYTES: usize = 16 * 1024 * 1024;

/// One dispatched event. Comments and events without data never produce a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    /// `event:` field, or empty.
    pub event: String,
    /// `data:` lines joined with a line feed.
    pub data: String,
}

/// Splits a byte stream into [`SseFrame`]s across arbitrary chunk boundaries.
#[derive(Debug, Default)]
pub struct SseDecoder {
    line: Vec<u8>,
    event: String,
    data: Option<String>,
}

impl SseDecoder {
    /// Feeds bytes and returns the events they completed.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<SseFrame>, ProviderError> {
        let mut frames = Vec::new();
        for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
            self.line.extend_from_slice(piece);
            let buffered = self.line.len() + self.data.as_ref().map_or(0, String::len);
            if buffered > MAX_EVENT_BYTES {
                return Err(ProviderError::Interrupted("event too large"));
            }
            if piece.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line);
                frames.extend(self.end_line(&line)?);
            }
        }
        Ok(frames)
    }

    fn end_line(&mut self, line: &[u8]) -> Result<Option<SseFrame>, ProviderError> {
        let line = std::str::from_utf8(line)
            .map_err(|_| ProviderError::Interrupted("stream is not UTF-8"))?;
        let line = line
            .trim_start_matches('\u{feff}')
            .trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            let event = std::mem::take(&mut self.event);
            return Ok(self.data.take().map(|data| SseFrame { event, data }));
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => value.clone_into(&mut self.event),
            "data" => match &mut self.data {
                Some(data) => {
                    data.push('\n');
                    data.push_str(value);
                }
                None => self.data = Some(value.to_owned()),
            },
            // An empty field name is a comment; id and retry mean nothing without reconnection.
            _ => {}
        }
        Ok(None)
    }
}
