//! Typed prompts and response validation for host-mediated human interaction.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

pub const MAX_ATTACHMENT_BYTES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PromptError {
    #[error("a choice prompt needs 2–5 distinct non-empty options")]
    InvalidOptions,
    #[error("a confirmation form needs fields with distinct non-empty IDs and non-empty labels")]
    InvalidFields,
    #[error("a file attachment needs a valid file name")]
    InvalidFileName,
    #[error("a file attachment exceeds 65,536 bytes")]
    AttachmentTooLarge,
    #[error("this prompt requires a human response")]
    HumanRequired,
    #[error("the response does not match the prompt")]
    InvalidResponse,
}

/// Responder provenance established by the host from the authenticated response channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseOrigin {
    Human,
    Automated,
    Agent,
    Adapter,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanPromptRequest {
    AskUserChoice {
        message: String,
        require_human: bool,
        options: ChoiceOptions,
        #[serde(default)]
        allow_other: bool,
    },
    Confirm {
        message: String,
        require_human: bool,
        fields: ConfirmFields,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub struct ChoiceOptions(Vec<String>);

impl TryFrom<Vec<String>> for ChoiceOptions {
    type Error = PromptError;

    fn try_from(options: Vec<String>) -> Result<Self, Self::Error> {
        let distinct: BTreeSet<_> = options.iter().map(|option| option.trim()).collect();
        if !(2..=5).contains(&options.len())
            || distinct.contains("")
            || distinct.len() != options.len()
        {
            return Err(PromptError::InvalidOptions);
        }
        Ok(Self(options))
    }
}

impl ChoiceOptions {
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<ConfirmField>")]
pub struct ConfirmFields(Vec<ConfirmField>);

impl TryFrom<Vec<ConfirmField>> for ConfirmFields {
    type Error = PromptError;

    fn try_from(fields: Vec<ConfirmField>) -> Result<Self, Self::Error> {
        let mut ids = BTreeSet::new();
        if fields.is_empty()
            || fields.iter().any(|field| {
                field.id.trim().is_empty()
                    || field.label.trim().is_empty()
                    || !ids.insert(field.id.trim())
            })
        {
            return Err(PromptError::InvalidFields);
        }
        Ok(Self(fields))
    }
}

impl ConfirmFields {
    pub fn as_slice(&self) -> &[ConfirmField] {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmField {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub collapsed: bool,
    pub kind: ConfirmFieldKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfirmFieldKind {
    Text {
        #[serde(default)]
        value: String,
    },
    Checkbox {
        #[serde(default)]
        checked: bool,
    },
    Link {
        url: String,
    },
    File {
        #[serde(skip_serializing_if = "Option::is_none")]
        value: Option<FileAttachment>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanPromptResponse {
    AskUserChoice {
        answer: ChoiceAnswer,
    },
    Confirm {
        confirmed: bool,
        #[serde(default)]
        values: BTreeMap<String, ConfirmValue>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ChoiceAnswer {
    Option(String),
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ConfirmValue {
    Text(String),
    Checkbox(bool),
    File(FileAttachment),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AttachmentWire")]
pub struct FileAttachment {
    name: String,
    bytes: Vec<u8>,
}

impl fmt::Debug for FileAttachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileAttachment")
            .field("byte_count", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl FileAttachment {
    pub fn new(name: String, bytes: Vec<u8>) -> Result<Self, PromptError> {
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(PromptError::AttachmentTooLarge);
        }
        if name.trim().is_empty()
            || matches!(name.as_str(), "." | "..")
            || name.contains(['/', '\\', ':'])
            || name.chars().any(char::is_control)
        {
            return Err(PromptError::InvalidFileName);
        }
        Ok(Self { name, bytes })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentWire {
    name: String,
    #[serde(deserialize_with = "read_attachment_bytes")]
    bytes: Vec<u8>,
}

impl TryFrom<AttachmentWire> for FileAttachment {
    type Error = PromptError;

    fn try_from(wire: AttachmentWire) -> Result<Self, Self::Error> {
        Self::new(wire.name, wire.bytes)
    }
}

fn read_attachment_bytes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    struct AttachmentBytes;

    impl<'de> Visitor<'de> for AttachmentBytes {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an array of up to 65,536 bytes")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut bytes =
                Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_ATTACHMENT_BYTES));
            while bytes.len() < MAX_ATTACHMENT_BYTES {
                let Some(byte) = seq.next_element()? else {
                    return Ok(bytes);
                };
                bytes.push(byte);
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                return Err(de::Error::custom(PromptError::AttachmentTooLarge));
            }
            Ok(bytes)
        }
    }

    deserializer.deserialize_seq(AttachmentBytes)
}

impl HumanPromptRequest {
    pub fn require_human(&self) -> bool {
        match self {
            Self::AskUserChoice { require_human, .. } | Self::Confirm { require_human, .. } => {
                *require_human
            }
        }
    }

    /// Validates a response against the stored request and the host's responder provenance.
    pub fn validate_response(
        &self,
        response: &HumanPromptResponse,
        origin: ResponseOrigin,
    ) -> Result<(), PromptError> {
        if self.require_human() && origin != ResponseOrigin::Human {
            return Err(PromptError::HumanRequired);
        }

        let valid = match (self, response) {
            (
                Self::AskUserChoice {
                    options,
                    allow_other,
                    ..
                },
                HumanPromptResponse::AskUserChoice { answer },
            ) => match answer {
                ChoiceAnswer::Option(value) => options.as_slice().contains(value),
                ChoiceAnswer::Other(value) => *allow_other && !value.trim().is_empty(),
            },
            (Self::Confirm { fields, .. }, HumanPromptResponse::Confirm { confirmed, values }) => {
                (*confirmed || values.is_empty())
                    && values.iter().all(|(id, value)| {
                        fields.as_slice().iter().any(|field| {
                            field.id == *id
                                && !field.read_only
                                && matches!(
                                    (&field.kind, value),
                                    (ConfirmFieldKind::Text { .. }, ConfirmValue::Text(_))
                                        | (
                                            ConfirmFieldKind::Checkbox { .. },
                                            ConfirmValue::Checkbox(_)
                                        )
                                        | (ConfirmFieldKind::File { .. }, ConfirmValue::File(_))
                                )
                        })
                    })
            }
            _ => false,
        };

        if valid {
            Ok(())
        } else {
            Err(PromptError::InvalidResponse)
        }
    }
}
