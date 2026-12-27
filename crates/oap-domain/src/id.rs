//! Validated ASCII refinement identifiers for OAP v2 domain boundaries.
//!
//! Every identifier rejects empty values, overlong values (`> 64` bytes),
//! whitespace, control characters, path separators, and path-traversal dots.
//! Errors are strictly value-free and never echo raw untrusted input.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use ts_rs::TS;

/// Maximum length in ASCII bytes permitted for any domain identifier.
pub const MAX_ID_LEN: usize = 64;

/// Value-free error returned when constructing an invalid domain identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdError {
    /// Identifier string was empty.
    #[error("identifier must not be empty")]
    Empty,
    /// Identifier exceeded [`MAX_ID_LEN`] bytes.
    #[error("identifier length {len} exceeds maximum of {max} bytes")]
    TooLong {
        /// Actual byte length.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },
    /// Identifier contained a byte outside ASCII `[A-Za-z0-9_-]`.
    #[error("identifier contains forbidden character at byte offset {offset}")]
    InvalidCharacter {
        /// Zero-based byte offset of the first forbidden byte.
        offset: usize,
    },
}

/// Validates a raw identifier against `^[A-Za-z0-9_-]{1,64}$`.
pub fn validate_id(raw: &str) -> Result<(), IdError> {
    if raw.is_empty() {
        return Err(IdError::Empty);
    }
    if raw.len() > MAX_ID_LEN {
        return Err(IdError::TooLong {
            len: raw.len(),
            max: MAX_ID_LEN,
        });
    }
    for (offset, byte) in raw.bytes().enumerate() {
        let valid = byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-';
        if !valid {
            return Err(IdError::InvalidCharacter { offset });
        }
    }
    Ok(())
}

macro_rules! define_refinement_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, TS)]
        pub struct $name(String);

        impl $name {
            /// Validates and constructs a new identifier.
            pub fn new(raw: impl Into<String>) -> Result<Self, IdError> {
                let s = raw.into();
                validate_id(&s)?;
                Ok(Self(s))
            }

            /// Returns the validated identifier string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consumes the identifier and returns the inner `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = IdError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> Self {
                id.0
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_refinement_id!(
    /// Validated identifier for a registered project (`proj_...`).
    ProjectId
);
define_refinement_id!(
    /// Validated identifier for a project workspace (`ws_...`).
    WorkspaceId
);
define_refinement_id!(
    /// Validated identifier for a conversation thread (`thr_...`).
    ThreadId
);
define_refinement_id!(
    /// Validated identifier for a turn within a thread (`trn_...`).
    TurnId
);
define_refinement_id!(
    /// Validated identifier for an approval request (`apr_...`).
    ApprovalId
);
define_refinement_id!(
    /// Validated idempotency key for a mutating command (`cmd_...`).
    CommandId
);
define_refinement_id!(
    /// Validated identifier for an interactive PTY session (`pty_...`).
    PtyId
);
define_refinement_id!(
    /// Validated immutable identifier for an event log epoch (`log_...`).
    EventLogId
);
