//! Pure-Rust, linear-time-per-pattern glob matcher for `globs:` and `paths:` rules.
//!
//! Uses dynamic programming over compiled tokens so untrusted rule patterns
//! cannot trigger catastrophic backtracking (`ReDoS`).

use crate::GuidanceError;

const MAX_PATTERN_LEN: usize = 1024;
const MAX_BRACE_DEPTH: usize = 4;
const MAX_EXPANSIONS: usize = 64;

/// A compiled rule glob supporting `*`, `?`, `**`, `[abc]`/`[a-z]`/`[!a-z]`,
/// bounded `{a,b}` brace expansion, and optional `!` negation prefixes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobMatcher {
    raw: String,
    negated: bool,
    match_basename_only_eligible: bool,
    variants: Vec<Vec<Token>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Literal(char),
    Question,
    Star,
    StarStar,
    StarStarSlash,
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl GlobMatcher {
    /// Compiles a glob pattern into bounded DP tokens.
    pub fn compile(pattern: &str) -> Result<Self, GuidanceError> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Err(GuidanceError::InvalidGlob {
                reason: "empty_pattern",
            });
        }
        if trimmed.len() > MAX_PATTERN_LEN {
            return Err(GuidanceError::InvalidGlob {
                reason: "pattern_too_long",
            });
        }

        let (negated, body_raw) = match trimmed.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed),
        };
        if body_raw.is_empty() {
            return Err(GuidanceError::InvalidGlob {
                reason: "empty_negated_pattern",
            });
        }

        let mut normalized = body_raw.replace('\\', "/");
        while let Some(stripped) = normalized.strip_prefix("./") {
            normalized = stripped.to_string();
        }
        if normalized.ends_with('/') {
            normalized.push_str("**");
        }
        let expanded = expand_braces(&normalized, 0)?;
        let match_basename_only_eligible = !normalized.contains('/');

        let mut variants = Vec::with_capacity(expanded.len());
        for item in expanded {
            variants.push(tokenize(&item)?);
        }

        Ok(Self {
            raw: trimmed.to_string(),
            negated,
            match_basename_only_eligible,
            variants,
        })
    }

    /// Returns the original unparsed pattern string.
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Returns `true` when this pattern starts with `!`.
    pub fn is_negated(&self) -> bool {
        self.negated
    }

    /// Evaluates whether the underlying positive pattern matches `path`.
    ///
    /// For negation patterns (`!foo`), this returns `true` when `foo` matches so
    /// callers can apply exclusion logic via [`matches_any_glob`].
    pub fn matches_raw(&self, path: &str) -> bool {
        let Some(norm) = normalize_rel_path(path) else {
            return false;
        };
        let full_chars: Vec<char> = norm.chars().collect();
        let base_chars: Option<Vec<char>> = if self.match_basename_only_eligible {
            norm.rsplit_once('/')
                .map(|(_, base)| base.chars().collect())
        } else {
            None
        };

        self.variants.iter().any(|tokens| {
            dp_match(tokens, &full_chars)
                || base_chars
                    .as_ref()
                    .is_some_and(|base| dp_match(tokens, base))
        })
    }
}

/// Normalizes a candidate repository-relative path to forward slashes and rejects
/// empty strings or parent-directory traversal (`..`).
pub fn normalize_rel_path(path: &str) -> Option<String> {
    let replaced = path.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => return None,
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Returns the first positive glob pattern matching `path`, unless a `!`
/// negation pattern also matches `path`.
pub fn matches_any_glob<'a>(patterns: &'a [String], path: &str) -> Option<&'a str> {
    let norm = normalize_rel_path(path)?;

    let mut matched: Option<&'a str> = None;
    for pattern in patterns {
        let Ok(compiled) = GlobMatcher::compile(pattern) else {
            continue;
        };
        if compiled.is_negated() {
            if compiled.matches_raw(&norm) {
                return None;
            }
        } else if matched.is_none() && compiled.matches_raw(&norm) {
            matched = Some(pattern.as_str());
        }
    }
    matched
}

fn expand_braces(pattern: &str, depth: usize) -> Result<Vec<String>, GuidanceError> {
    if depth > MAX_BRACE_DEPTH {
        return Err(GuidanceError::InvalidGlob {
            reason: "brace_depth_exceeded",
        });
    }

    let chars: Vec<char> = pattern.chars().collect();
    let mut open_idx = None;
    let mut close_idx = None;
    let mut nesting = 0usize;
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == '{' {
            if open_idx.is_none() {
                open_idx = Some(i);
            }
            nesting += 1;
        } else if chars[i] == '}' && open_idx.is_some() {
            nesting -= 1;
            if nesting == 0 {
                close_idx = Some(i);
                break;
            }
        }
        i += 1;
    }

    let Some(start) = open_idx else {
        return Ok(vec![pattern.to_string()]);
    };
    let Some(end) = close_idx else {
        return Err(GuidanceError::InvalidGlob {
            reason: "unclosed_brace",
        });
    };

    let prefix: String = chars[..start].iter().collect();
    let inner: String = chars[start + 1..end].iter().collect();
    let suffix: String = chars[end + 1..].iter().collect();

    let parts = split_top_level_commas(&inner);
    let mut results = Vec::new();
    for part in parts {
        let candidate = format!("{prefix}{part}{suffix}");
        let expanded = expand_braces(&candidate, depth + 1)?;
        if results.len() + expanded.len() > MAX_EXPANSIONS {
            return Err(GuidanceError::InvalidGlob {
                reason: "brace_expansion_limit",
            });
        }
        results.extend(expanded);
    }
    Ok(results)
}

fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            current.push(ch);
            if let Some(next) = chars.next() {
                current.push(next);
            }
            continue;
        }
        match ch {
            '{' => {
                depth += 1;
                current.push(ch);
            }
            '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    out.push(current);
    out
}

fn tokenize(pattern: &str) -> Result<Vec<Token>, GuidanceError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 2;
                    while i < chars.len() && chars[i] == '*' {
                        i += 1;
                    }
                    if i < chars.len() && chars[i] == '/' {
                        i += 1;
                        tokens.push(Token::StarStarSlash);
                    } else {
                        tokens.push(Token::StarStar);
                    }
                } else {
                    i += 1;
                    tokens.push(Token::Star);
                }
            }
            '?' => {
                i += 1;
                tokens.push(Token::Question);
            }
            '[' => {
                let (token, next_i) = parse_char_class(&chars, i + 1)?;
                tokens.push(token);
                i = next_i;
            }
            '\\' => {
                i += 1;
                if i < chars.len() {
                    tokens.push(Token::Literal(chars[i]));
                    i += 1;
                } else {
                    tokens.push(Token::Literal('\\'));
                }
            }
            other => {
                i += 1;
                tokens.push(Token::Literal(other));
            }
        }
    }

    Ok(tokens)
}

fn parse_char_class(chars: &[char], start: usize) -> Result<(Token, usize), GuidanceError> {
    let mut i = start;
    if i >= chars.len() {
        return Err(GuidanceError::InvalidGlob {
            reason: "unclosed_char_class",
        });
    }
    let negated = if chars[i] == '!' || chars[i] == '^' {
        i += 1;
        true
    } else {
        false
    };

    let mut ranges = Vec::new();
    let mut first = true;
    while i < chars.len() {
        if chars[i] == ']' && !first {
            return Ok((Token::CharClass { negated, ranges }, i + 1));
        }
        first = false;
        let lo = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            let escaped = chars[i];
            i += 1;
            escaped
        } else {
            let ch = chars[i];
            i += 1;
            ch
        };
        if i + 1 < chars.len() && chars[i] == '-' && chars[i + 1] != ']' {
            i += 1;
            let hi = if chars[i] == '\\' && i + 1 < chars.len() {
                i += 1;
                let escaped = chars[i];
                i += 1;
                escaped
            } else {
                let ch = chars[i];
                i += 1;
                ch
            };
            if lo > hi {
                return Err(GuidanceError::InvalidGlob {
                    reason: "reversed_char_range",
                });
            }
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
    }

    Err(GuidanceError::InvalidGlob {
        reason: "unclosed_char_class",
    })
}

fn char_class_matches(negated: bool, ranges: &[(char, char)], ch: char) -> bool {
    if ch == '/' {
        return false;
    }
    let hit = ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
    if negated { !hit } else { hit }
}

fn dp_match(tokens: &[Token], path: &[char]) -> bool {
    let n = path.len();
    let mut prev = vec![false; n + 1];
    prev[0] = true;

    for token in tokens {
        let mut curr = vec![false; n + 1];
        match token {
            Token::Literal(expected) => {
                for j in 0..n {
                    if prev[j] && path[j] == *expected {
                        curr[j + 1] = true;
                    }
                }
            }
            Token::Question => {
                for j in 0..n {
                    if prev[j] && path[j] != '/' {
                        curr[j + 1] = true;
                    }
                }
            }
            Token::CharClass { negated, ranges } => {
                for j in 0..n {
                    if prev[j] && char_class_matches(*negated, ranges, path[j]) {
                        curr[j + 1] = true;
                    }
                }
            }
            Token::Star => {
                for j in 0..=n {
                    if prev[j] {
                        curr[j] = true;
                    }
                    if j > 0 && curr[j - 1] && path[j - 1] != '/' {
                        curr[j] = true;
                    }
                }
            }
            Token::StarStar => {
                let mut seen = false;
                for j in 0..=n {
                    if prev[j] {
                        seen = true;
                    }
                    curr[j] = seen;
                }
            }
            Token::StarStarSlash => {
                let mut active = false;
                for j in 0..=n {
                    if prev[j] && (j == 0 || path[j - 1] == '/') {
                        active = true;
                        curr[j] = true;
                    }
                    if active && j < n && path[j] == '/' {
                        curr[j + 1] = true;
                    }
                }
            }
        }
        prev = curr;
    }

    prev[n]
}
