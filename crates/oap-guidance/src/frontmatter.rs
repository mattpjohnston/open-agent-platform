//! Pure-Rust bounded YAML frontmatter parser for `AGENTS.md`, `.claude/rules/*.md`,
//! `.cursor/rules/*.mdc`, and `SKILL.md` files.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{GuidanceError, MAX_FRONTMATTER_BYTES};

/// Value captured for unrecognized YAML frontmatter keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FrontmatterValue {
    /// Boolean scalar (`true` / `false`).
    Bool(bool),
    /// String scalar.
    String(String),
    /// List of string scalars.
    List(Vec<String>),
}

/// Parsed metadata header extracted from a Markdown guidance or skill file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frontmatter {
    /// Skill or rule name (`name:`).
    pub name: Option<String>,
    /// Human- and model-facing summary (`description:`).
    pub description: Option<String>,
    /// Rule globs collected from `globs:` and `paths:`.
    pub globs: Vec<String>,
    /// Explicit always-apply flag (`alwaysApply:` / `always_apply:`).
    pub always_apply: Option<bool>,
    /// Lazy MCP tool selectors requested by a skill (`includeTools:` / `include_tools:`).
    pub include_tools: Vec<String>,
    /// Additional frontmatter keys not mapped to dedicated fields.
    pub extra: BTreeMap<String, FrontmatterValue>,
}

/// Parses an optional leading YAML frontmatter block (`--- ... ---`), returning
/// `(frontmatter, body)`.
///
/// Files without a leading closing `---` fence are treated as body-only Markdown
/// so horizontal rules or prose files never fail spuriously.
pub fn parse_frontmatter(input: &str) -> Result<(Frontmatter, &str), GuidanceError> {
    let content = input.strip_prefix('\u{feff}').unwrap_or(input);
    let Some((header, body)) = split_frontmatter(content) else {
        return Ok((Frontmatter::default(), content));
    };

    if header.len() > MAX_FRONTMATTER_BYTES {
        return Err(GuidanceError::InvalidFrontmatter {
            reason: "frontmatter_too_large",
        });
    }

    let mut fm = Frontmatter::default();
    let lines: Vec<&str> = header.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let raw_line = lines[i];
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            return Err(GuidanceError::InvalidFrontmatter {
                reason: "unexpected_indentation",
            });
        }
        let Some((key_raw, rest_raw)) = raw_line.split_once(':') else {
            return Err(GuidanceError::InvalidFrontmatter {
                reason: "missing_colon",
            });
        };
        let key = key_raw.trim();
        if key.is_empty() {
            return Err(GuidanceError::InvalidFrontmatter {
                reason: "empty_key",
            });
        }

        let rest = strip_inline_comment(rest_raw).trim();
        let (value, next_i) = if rest.is_empty() {
            parse_indented_block(&lines, i + 1)?
        } else if matches!(rest, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
            let folded = rest.starts_with('>');
            let strip_final = rest.ends_with('-');
            let (text, next) = parse_block_scalar(&lines, i + 1, folded, strip_final);
            (FrontmatterValue::String(text), next)
        } else if rest.starts_with('[') {
            (parse_inline_list(rest)?, i + 1)
        } else {
            let (folded_rest, next) = collect_plain_continuation(&lines, i + 1, rest);
            if next == i + 1
                && let Some(b) = parse_bool(&folded_rest)
            {
                (FrontmatterValue::Bool(b), next)
            } else {
                (FrontmatterValue::String(unquote(&folded_rest)?), next)
            }
        };

        assign_field(&mut fm, key, value);
        i = next_i;
    }

    Ok((fm, body))
}

fn split_frontmatter(content: &str) -> Option<(&str, &str)> {
    let after_open = if let Some(rest) = content.strip_prefix("---\r\n") {
        rest
    } else {
        content.strip_prefix("---\n")?
    };

    let mut offset = 0usize;
    for chunk in after_open.split_inclusive('\n') {
        let line = chunk.trim_end_matches(['\r', '\n']);
        if line == "---" {
            let header = &after_open[..offset];
            let body = &after_open[offset + chunk.len()..];
            return Some((header, body));
        }
        offset += chunk.len();
    }

    let tail = after_open[offset..].trim_end_matches(['\r', '\n']);
    if tail == "---" {
        return Some((&after_open[..offset], ""));
    }
    None
}

fn assign_field(fm: &mut Frontmatter, key: &str, value: FrontmatterValue) {
    match key {
        "name" => {
            if let FrontmatterValue::String(s) = value {
                let t = s.trim();
                if !t.is_empty() {
                    fm.name = Some(t.to_string());
                }
            } else {
                fm.extra.insert(key.to_string(), value);
            }
        }
        "description" => {
            if let FrontmatterValue::String(s) = value {
                let t = s.trim();
                if !t.is_empty() {
                    fm.description = Some(t.to_string());
                }
            } else {
                fm.extra.insert(key.to_string(), value);
            }
        }
        "globs" | "paths" => {
            let items = match value {
                FrontmatterValue::List(list) => list,
                FrontmatterValue::String(s) => split_brace_aware_commas(&s),
                FrontmatterValue::Bool(_) => {
                    fm.extra.insert(key.to_string(), value);
                    return;
                }
            };
            push_unique(&mut fm.globs, items);
        }
        "alwaysApply" | "always_apply" => {
            if let FrontmatterValue::Bool(b) = value {
                fm.always_apply = Some(b);
            } else {
                fm.extra.insert(key.to_string(), value);
            }
        }
        "includeTools" | "include_tools" | "include-tools" => {
            let items = match value {
                FrontmatterValue::List(list) => list,
                FrontmatterValue::String(s) => split_brace_aware_commas(&s),
                FrontmatterValue::Bool(_) => {
                    fm.extra.insert(key.to_string(), value);
                    return;
                }
            };
            push_unique(&mut fm.include_tools, items);
        }
        _ => {
            fm.extra.insert(key.to_string(), value);
        }
    }
}

fn push_unique(target: &mut Vec<String>, items: Vec<String>) {
    for raw in items {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !target.iter().any(|existing| existing == trimmed) {
            target.push(trimmed.to_string());
        }
    }
}

fn collect_plain_continuation(lines: &[&str], start: usize, first: &str) -> (String, usize) {
    let mut i = start;
    let mut parts = Vec::new();
    let mut saw_blank = false;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            saw_blank = true;
            i += 1;
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }
        if trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if saw_blank {
            parts.push("\n".to_string());
            saw_blank = false;
        }
        parts.push(trimmed.to_string());
        i += 1;
    }

    if parts.is_empty() {
        return (first.to_string(), start);
    }
    let mut out = first.to_string();
    for part in parts {
        if part == "\n" {
            out.push('\n');
        } else if out.ends_with('\n') {
            out.push_str(&part);
        } else {
            out.push(' ');
            out.push_str(&part);
        }
    }
    (out, i)
}

fn parse_indented_block(
    lines: &[&str],
    start: usize,
) -> Result<(FrontmatterValue, usize), GuidanceError> {
    let mut i = start;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        break;
    }
    if i >= lines.len() {
        return Ok((FrontmatterValue::String(String::new()), i));
    }

    let first_line = lines[i];
    let first_trimmed = first_line.trim();
    let first_indented = first_line.starts_with(' ') || first_line.starts_with('\t');
    if !first_indented && !first_trimmed.starts_with('-') {
        return Ok((FrontmatterValue::String(String::new()), i));
    }

    // Nested mapping or arbitrary indented block (e.g. `metadata:\n  author: x`):
    // skip its indented lines so unknown metadata never drops valid skills or AGENTS.md.
    if !first_trimmed.starts_with('-') {
        i += 1;
        while i < lines.len() {
            let line = lines[i];
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                i += 1;
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') {
                break;
            }
            i += 1;
        }
        return Ok((FrontmatterValue::String(String::new()), i));
    }

    let mut items = Vec::new();
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.starts_with('-') {
            break;
        }
        let Some(after_dash) = trimmed.strip_prefix('-') else {
            return Err(GuidanceError::InvalidFrontmatter {
                reason: "expected_list_item",
            });
        };
        let item_raw = strip_inline_comment(after_dash).trim();
        if item_raw.is_empty() {
            return Err(GuidanceError::InvalidFrontmatter {
                reason: "empty_list_item",
            });
        }
        items.push(unquote(item_raw)?);
        i += 1;
    }

    if items.is_empty() {
        Ok((FrontmatterValue::String(String::new()), i))
    } else {
        Ok((FrontmatterValue::List(items), i))
    }
}

fn parse_block_scalar(
    lines: &[&str],
    start: usize,
    folded: bool,
    strip_final: bool,
) -> (String, usize) {
    let mut i = start;
    let mut base_indent: Option<usize> = None;
    let mut collected = Vec::new();

    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            if base_indent.is_some() {
                collected.push(String::new());
            }
            i += 1;
            continue;
        }
        let indent = line.bytes().take_while(|b| *b == b' ').count();
        match base_indent {
            None if indent == 0 => break,
            None => base_indent = Some(indent),
            Some(base) if indent < base => break,
            Some(_) => {}
        }
        let slice_at = base_indent.unwrap_or(0).min(line.len());
        collected.push(line[slice_at..].to_string());
        i += 1;
    }

    while collected.last().is_some_and(String::is_empty) {
        collected.pop();
    }

    let mut text = if folded {
        let mut out = String::new();
        for (idx, line) in collected.iter().enumerate() {
            if idx > 0 {
                if line.is_empty() || collected[idx - 1].is_empty() {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            out.push_str(line);
        }
        out
    } else {
        collected.join("\n")
    };

    if !strip_final && !text.is_empty() {
        text.push('\n');
    }
    (text, i)
}

fn parse_inline_list(raw: &str) -> Result<FrontmatterValue, GuidanceError> {
    let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(GuidanceError::InvalidFrontmatter {
            reason: "unclosed_inline_list",
        });
    };
    if inner.trim().is_empty() {
        return Ok(FrontmatterValue::List(Vec::new()));
    }

    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut brace_depth = 0usize;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            '{' => {
                brace_depth += 1;
                current.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if brace_depth == 0 => {
                items.push(unquote(current.trim())?);
                current.clear();
            }
            _ => current.push(ch),
        }
    }

    if quote.is_some() {
        return Err(GuidanceError::InvalidFrontmatter {
            reason: "unclosed_quote",
        });
    }
    let tail = current.trim();
    if !tail.is_empty() {
        items.push(unquote(tail)?);
    }
    Ok(FrontmatterValue::List(items))
}

fn split_brace_aware_commas(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut brace_depth = 0usize;

    for ch in input.chars() {
        match ch {
            '{' => {
                brace_depth += 1;
                current.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if brace_depth == 0 => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    out
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut prev_ws = true;
    let mut escaped = false;

    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            prev_ws = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            prev_ws = false;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            prev_ws = false;
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                prev_ws = false;
            }
            '#' if prev_ws => return &raw[..idx],
            c if c.is_whitespace() => prev_ws = true,
            _ => prev_ws = false,
        }
    }
    raw
}

fn parse_bool(raw: &str) -> Option<bool> {
    if raw.eq_ignore_ascii_case("true") {
        Some(true)
    } else if raw.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn unquote(raw: &str) -> Result<String, GuidanceError> {
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.replace("''", "'"));
    }
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err(GuidanceError::InvalidFrontmatter {
                            reason: "trailing_escape",
                        });
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if raw.starts_with('"') || raw.starts_with('\'') {
        return Err(GuidanceError::InvalidFrontmatter {
            reason: "unclosed_quote",
        });
    }
    Ok(raw.to_string())
}
