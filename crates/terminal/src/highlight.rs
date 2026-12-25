use std::sync::OnceLock;

use regex::Regex;
use tc_core::HighlightRule;
use tracing::warn;

/// A compiled keyword/regex highlight rule ready for per-line matching.
#[derive(Debug, Clone)]
pub struct CompiledHighlightRule {
    pub rule: HighlightRule,
    regex: Regex,
}

impl CompiledHighlightRule {
    /// Compile a `HighlightRule`. Returns `None` if the rule is disabled or its regex is invalid.
    pub fn compile(rule: HighlightRule) -> Option<Self> {
        if !rule.enabled || rule.pattern.is_empty() {
            return None;
        }
        match Regex::new(&rule.pattern) {
            Ok(regex) => Some(Self { rule, regex }),
            Err(err) => {
                warn!(
                    rule_name = %rule.name,
                    pattern = %rule.pattern,
                    "skipping invalid highlight regex: {err}"
                );
                None
            }
        }
    }

    /// Compile a list of rules, skipping disabled or invalid entries.
    pub fn compile_all(rules: Vec<HighlightRule>) -> Vec<Self> {
        rules.into_iter().filter_map(Self::compile).collect()
    }
}

/// A matched character-column range on a terminal line with highlight styling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightMatch {
    /// Inclusive starting character column (0-based).
    pub start_col: usize,
    /// Exclusive ending character column.
    pub end_col: usize,
    pub fg_color: Option<u32>,
    pub bg_color: Option<u32>,
    pub bold: bool,
}

/// A matched URL range on a terminal line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlMatch {
    /// Inclusive starting character column (0-based).
    pub start_col: usize,
    /// Exclusive ending character column.
    pub end_col: usize,
    pub url: String,
}

/// Map a byte offset in `s` to its character-column index.
fn byte_to_char_col(s: &str, byte_idx: usize) -> usize {
    if s.is_ascii() {
        byte_idx
    } else {
        s[..byte_idx].chars().count()
    }
}

/// Find non-overlapping highlight matches on `line_text` using `rules`.
/// Earlier rules in `rules` take precedence over later rules when ranges overlap.
/// Returned matches are sorted by `start_col`.
pub fn find_line_highlights(line_text: &str, rules: &[CompiledHighlightRule]) -> Vec<HighlightMatch> {
    if line_text.is_empty() || rules.is_empty() {
        return Vec::new();
    }

    let mut matches: Vec<HighlightMatch> = Vec::new();

    for compiled in rules {
        for m in compiled.regex.find_iter(line_text) {
            if m.start() == m.end() {
                continue;
            }
            let start_col = byte_to_char_col(line_text, m.start());
            let end_col = byte_to_char_col(line_text, m.end());
            if start_col >= end_col {
                continue;
            }

            // Earlier rules have higher priority: skip if overlapping any already accepted match.
            let overlaps = matches
                .iter()
                .any(|existing| start_col < existing.end_col && end_col > existing.start_col);
            if overlaps {
                continue;
            }

            matches.push(HighlightMatch {
                start_col,
                end_col,
                fg_color: compiled.rule.fg_color,
                bg_color: compiled.rule.bg_color,
                bold: compiled.rule.bold,
            });
        }
    }

    matches.sort_by_key(|m| m.start_col);
    matches
}

fn url_regex() -> &'static Regex {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    URL_RE.get_or_init(|| {
        Regex::new(r#"https?://[^\s<>"'\]]+"#).expect("URL regex must compile")
    })
}

/// Trim trailing punctuation (`.`, `,`, `;`, `:`, and unpaired `)`) from a raw URL match.
fn trim_url_trailing(raw: &str) -> &str {
    let mut s = raw;
    loop {
        if let Some(stripped) = s.strip_suffix(['.', ',', ';', ':']) {
            s = stripped;
            continue;
        }
        if s.ends_with(')') {
            let opens = s.bytes().filter(|&b| b == b'(').count();
            let closes = s.bytes().filter(|&b| b == b')').count();
            if closes > opens {
                s = &s[..s.len() - 1];
                continue;
            }
        }
        break;
    }
    s
}

/// Find a URL covering character column `col` in `line_text`, if any.
pub fn find_url_at_col(line_text: &str, col: usize) -> Option<UrlMatch> {
    if line_text.is_empty() {
        return None;
    }

    for m in url_regex().find_iter(line_text) {
        let trimmed = trim_url_trailing(m.as_str());
        if trimmed.is_empty() {
            continue;
        }
        let start_col = byte_to_char_col(line_text, m.start());
        let end_col = start_col + trimmed.chars().count();
        if col >= start_col && col < end_col {
            return Some(UrlMatch {
                start_col,
                end_col,
                url: trimmed.to_string(),
            });
        }
    }

    None
}
