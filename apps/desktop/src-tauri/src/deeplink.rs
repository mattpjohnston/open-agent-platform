//! Strictly read-only `oap://` deep-link parser and validator.
//!
//! Only navigation (`oap://thread/<id>`) and draft prefill (`oap://compose?text=...`)
//! are accepted. Deep links never trigger executions, mutations, or approval bypasses.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permitted raw byte length for an incoming `oap://` URL.
pub const MAX_DEEP_LINK_BYTES: usize = 2048;

/// Maximum permitted byte length for a thread identifier in `oap://thread/<id>`.
pub const MAX_THREAD_ID_BYTES: usize = 128;

/// Maximum permitted decoded UTF-8 byte length for `oap://compose?text=...`.
pub const MAX_COMPOSE_TEXT_BYTES: usize = 1024;

/// Strictly read-only deep-link actions emitted to the cockpit `WebView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeepLinkAction {
    /// Focus an existing thread without triggering any action.
    OpenThread {
        /// Validated thread identifier (`[A-Za-z0-9._-]`).
        thread_id: String,
    },
    /// Prefill the composer input without submitting it.
    PrefillCompose {
        /// Validated UTF-8 draft text.
        text: String,
    },
}

/// Value-free validation errors returned when rejecting a deep link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeepLinkError {
    /// Input was empty or exceeded [`MAX_DEEP_LINK_BYTES`].
    #[error("deep link length out of bounds")]
    InvalidLength,
    /// Input contained raw ASCII control characters.
    #[error("deep link contains control characters")]
    ControlCharacters,
    /// Scheme was not `oap://`.
    #[error("unsupported deep link scheme")]
    InvalidScheme,
    /// URL contained embedded userinfo (`@`) or a `#fragment`.
    #[error("deep link contains forbidden authority or fragment")]
    ForbiddenComponent,
    /// Route is not one of the allowed read-only actions (`thread`, `compose`).
    #[error("unsupported deep link action")]
    UnsupportedAction,
    /// Thread ID was missing, malformed, oversized, or contained traversal patterns.
    #[error("invalid thread identifier in deep link")]
    InvalidThreadId,
    /// Query string was malformed, duplicated, oversized, or contained unexpected keys.
    #[error("invalid query parameters in deep link")]
    InvalidQuery,
    /// Percent-encoding was malformed or decoded to invalid UTF-8 / control characters.
    #[error("invalid encoding in deep link")]
    InvalidEncoding,
}

/// Validates and parses an incoming `oap://` deep-link URL into a read-only [`DeepLinkAction`].
pub fn parse_deep_link(raw: &str) -> Result<DeepLinkAction, DeepLinkError> {
    if raw.is_empty() || raw.len() > MAX_DEEP_LINK_BYTES {
        return Err(DeepLinkError::InvalidLength);
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DeepLinkError::ControlCharacters);
    }

    let (scheme, rest) = raw.split_once("://").ok_or(DeepLinkError::InvalidScheme)?;
    if !scheme.eq_ignore_ascii_case("oap") {
        return Err(DeepLinkError::InvalidScheme);
    }
    if rest.contains('#') {
        return Err(DeepLinkError::ForbiddenComponent);
    }

    let (before_query, query_opt) = match rest.split_once('?') {
        Some((head, q)) => (head, Some(q)),
        None => (rest, None),
    };
    let (authority, path) = match before_query.split_once('/') {
        Some((host, tail)) => (host, tail),
        None => (before_query, ""),
    };

    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return Err(DeepLinkError::ForbiddenComponent);
    }

    match authority.to_ascii_lowercase().as_str() {
        "thread" => parse_thread_action(path, query_opt),
        "compose" => parse_compose_action(path, query_opt),
        _ => Err(DeepLinkError::UnsupportedAction),
    }
}

fn parse_thread_action(path: &str, query: Option<&str>) -> Result<DeepLinkAction, DeepLinkError> {
    if query.is_some() {
        return Err(DeepLinkError::InvalidQuery);
    }
    if path.is_empty()
        || path.len() > MAX_THREAD_ID_BYTES
        || path.contains('/')
        || path.contains('\\')
        || path.contains('%')
        || path == "."
        || path == ".."
        || path.contains("..")
    {
        return Err(DeepLinkError::InvalidThreadId);
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DeepLinkError::InvalidThreadId);
    }
    Ok(DeepLinkAction::OpenThread {
        thread_id: path.to_owned(),
    })
}

fn parse_compose_action(path: &str, query: Option<&str>) -> Result<DeepLinkAction, DeepLinkError> {
    if !path.is_empty() {
        return Err(DeepLinkError::UnsupportedAction);
    }
    let query_str = query.ok_or(DeepLinkError::InvalidQuery)?;
    if query_str.is_empty() {
        return Err(DeepLinkError::InvalidQuery);
    }

    let mut text_value: Option<String> = None;
    for pair in query_str.split('&') {
        if pair.is_empty() {
            return Err(DeepLinkError::InvalidQuery);
        }
        let (key, raw_val) = pair.split_once('=').ok_or(DeepLinkError::InvalidQuery)?;
        if key != "text" || text_value.is_some() {
            return Err(DeepLinkError::InvalidQuery);
        }
        let decoded = decode_query_value(raw_val)?;
        if decoded.trim().is_empty() || decoded.len() > MAX_COMPOSE_TEXT_BYTES {
            return Err(DeepLinkError::InvalidQuery);
        }
        text_value = Some(decoded);
    }

    let text = text_value.ok_or(DeepLinkError::InvalidQuery)?;
    Ok(DeepLinkAction::PrefillCompose { text })
}

fn decode_query_value(raw: &str) -> Result<String, DeepLinkError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;

    while idx < bytes.len() {
        match bytes[idx] {
            b'+' => {
                out.push(b' ');
                idx += 1;
            }
            b'%' => {
                let hi = bytes.get(idx + 1).ok_or(DeepLinkError::InvalidEncoding)?;
                let lo = bytes.get(idx + 2).ok_or(DeepLinkError::InvalidEncoding)?;
                let decoded = (hex_nibble(*hi)? << 4) | hex_nibble(*lo)?;
                out.push(decoded);
                idx += 3;
            }
            b => {
                out.push(b);
                idx += 1;
            }
        }
        if out.len() > MAX_COMPOSE_TEXT_BYTES {
            return Err(DeepLinkError::InvalidQuery);
        }
    }

    let text = String::from_utf8(out).map_err(|_| DeepLinkError::InvalidEncoding)?;
    // Reject all control bytes except LF so prefilled prompts cannot inject terminal/header controls.
    if text.bytes().any(|b| (b < 0x20 && b != b'\n') || b == 0x7f) {
        return Err(DeepLinkError::ControlCharacters);
    }
    Ok(text)
}

fn hex_nibble(byte: u8) -> Result<u8, DeepLinkError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(DeepLinkError::InvalidEncoding),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_thread_links() {
        assert_eq!(
            parse_deep_link("oap://thread/thr_01JABC-xyz.2"),
            Ok(DeepLinkAction::OpenThread {
                thread_id: "thr_01JABC-xyz.2".to_owned(),
            })
        );
        assert_eq!(
            parse_deep_link("OAP://thread/abc123"),
            Ok(DeepLinkAction::OpenThread {
                thread_id: "abc123".to_owned(),
            })
        );
    }

    #[test]
    fn accepts_valid_compose_links() {
        assert_eq!(
            parse_deep_link("oap://compose?text=Review+PR%2042%0APlease+check"),
            Ok(DeepLinkAction::PrefillCompose {
                text: "Review PR 42\nPlease check".to_owned(),
            })
        );
    }

    #[test]
    fn rejects_mutating_unknown_and_injection_links() {
        let invalid = [
            "",
            "https://example.com/thread/1",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "oap://approve/apr_1",
            "oap://run?cmd=rm",
            "oap://exec/whoami",
            "oap://thread/../secret",
            "oap://thread/%2e%2e",
            "oap://thread/a/b",
            "oap://thread/a?auto=1",
            "oap://thread/a#frag",
            "oap://user@thread/a",
            "oap://thread:80/a",
            "oap://compose/extra?text=hi",
            "oap://compose?text=hi&approve=true",
            "oap://compose?text=a&text=b",
            "oap://compose?text=",
            "oap://compose?text=%20%20",
            "oap://compose?text=bad%00byte",
            "oap://compose?text=bad%0Dline",
            "oap://compose?text=%ZZ",
            "oap://compose?text=trailing%",
            "oap://compose?text=hi\nctl",
            "oap://compose?text=hi#frag",
        ];
        for sample in invalid {
            assert!(
                parse_deep_link(sample).is_err(),
                "expected rejection for {sample:?}"
            );
        }
    }

    #[test]
    fn rejects_oversized_links_and_fields() {
        let long_id = "a".repeat(MAX_THREAD_ID_BYTES + 1);
        assert_eq!(
            parse_deep_link(&format!("oap://thread/{long_id}")),
            Err(DeepLinkError::InvalidThreadId)
        );
        let long_text = "x".repeat(MAX_COMPOSE_TEXT_BYTES + 1);
        assert_eq!(
            parse_deep_link(&format!("oap://compose?text={long_text}")),
            Err(DeepLinkError::InvalidQuery)
        );
        let oversized = format!("oap://compose?text={}", "y".repeat(MAX_DEEP_LINK_BYTES));
        assert_eq!(
            parse_deep_link(&oversized),
            Err(DeepLinkError::InvalidLength)
        );
    }
}
