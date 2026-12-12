//! Pure-Rust JSON-with-comments (JSONC) and trailing-comma stripper.
//!
//! Matches Xray-core's `infra/conf/json/reader.go`:
//! - Strips `//` line comments
//! - Strips `#` Python-style line comments
//! - Strips `/* ... */` multi-line block comments (preserving newlines for error line numbers)
//! - Strips trailing commas before `}` or `]`
//! - Accurately preserves string literals and escape sequences.

use mp_common::{MpError, Result};
use serde::de::DeserializeOwned;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommentState {
    Content,
    DoubleQuote,
    DoubleQuoteEscape,
    SingleQuote,
    SingleQuoteEscape,
    LineComment,
    Slash,
    BlockComment,
    BlockCommentStar,
}

/// Strip `//`, `#`, and `/* ... */` comments from JSONC input while preserving
/// string literals, escape sequences, and line numbers.
pub fn strip_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut state = CommentState::Content;

    for ch in input.chars() {
        match state {
            CommentState::Content => match ch {
                '"' => {
                    state = CommentState::DoubleQuote;
                    out.push(ch);
                }
                '\'' => {
                    state = CommentState::SingleQuote;
                    out.push(ch);
                }
                '#' => {
                    state = CommentState::LineComment;
                }
                '/' => {
                    state = CommentState::Slash;
                }
                _ => out.push(ch),
            },
            CommentState::DoubleQuote => match ch {
                '"' => {
                    state = CommentState::Content;
                    out.push(ch);
                }
                '\\' => {
                    state = CommentState::DoubleQuoteEscape;
                    out.push(ch);
                }
                _ => out.push(ch),
            },
            CommentState::DoubleQuoteEscape => {
                out.push(ch);
                state = CommentState::DoubleQuote;
            }
            CommentState::SingleQuote => match ch {
                '\'' => {
                    state = CommentState::Content;
                    out.push(ch);
                }
                '\\' => {
                    state = CommentState::SingleQuoteEscape;
                    out.push(ch);
                }
                _ => out.push(ch),
            },
            CommentState::SingleQuoteEscape => {
                out.push(ch);
                state = CommentState::SingleQuote;
            }
            CommentState::LineComment => {
                if ch == '\n' {
                    state = CommentState::Content;
                    out.push('\n');
                }
            }
            CommentState::Slash => match ch {
                '/' => {
                    state = CommentState::LineComment;
                }
                '*' => {
                    state = CommentState::BlockComment;
                }
                '"' => {
                    out.push('/');
                    out.push('"');
                    state = CommentState::DoubleQuote;
                }
                '\'' => {
                    out.push('/');
                    out.push('\'');
                    state = CommentState::SingleQuote;
                }
                '#' => {
                    out.push('/');
                    state = CommentState::LineComment;
                }
                _ => {
                    out.push('/');
                    out.push(ch);
                    state = CommentState::Content;
                }
            },
            CommentState::BlockComment => match ch {
                '*' => state = CommentState::BlockCommentStar,
                '\n' => out.push('\n'),
                _ => {}
            },
            CommentState::BlockCommentStar => match ch {
                '/' => state = CommentState::Content,
                '*' => {}
                '\n' => {
                    out.push('\n');
                    state = CommentState::BlockComment;
                }
                _ => state = CommentState::BlockComment,
            },
        }
    }

    if state == CommentState::Slash {
        out.push('/');
    }

    out
}

/// Remove trailing commas before `}` or `]` outside of string literals.
pub fn strip_trailing_commas(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(input.len());

    let mut i = 0;
    let mut in_double_quote = false;
    let mut in_single_quote = false;

    while i < len {
        let ch = chars[i];
        if in_double_quote {
            out.push(ch);
            if ch == '\\' && i + 1 < len {
                i += 1;
                out.push(chars[i]);
            } else if ch == '"' {
                in_double_quote = false;
            }
            i += 1;
            continue;
        }
        if in_single_quote {
            out.push(ch);
            if ch == '\\' && i + 1 < len {
                i += 1;
                out.push(chars[i]);
            } else if ch == '\'' {
                in_single_quote = false;
            }
            i += 1;
            continue;
        }

        match ch {
            '"' => {
                in_double_quote = true;
                out.push(ch);
            }
            '\'' => {
                in_single_quote = true;
                out.push(ch);
            }
            ',' => {
                // Look ahead past whitespace; if the next non-whitespace token is '}' or ']',
                // drop this trailing comma.
                let mut j = i + 1;
                while j < len && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < len && (chars[j] == '}' || chars[j] == ']') {
                    // Omit trailing comma
                } else {
                    out.push(ch);
                }
            }
            _ => out.push(ch),
        }
        i += 1;
    }

    out
}

/// Strip both comments (`//`, `#`, `/* */`) and trailing commas from JSONC text,
/// producing standard RFC 8259 JSON.
pub fn strip_jsonc(input: &str) -> String {
    let no_comments = strip_comments(input);
    strip_trailing_commas(&no_comments)
}

/// Parse a JSONC string into any `serde::Deserialize` type.
pub fn parse_jsonc<T: DeserializeOwned>(input: &str) -> Result<T> {
    let clean = strip_jsonc(input);
    serde_json::from_str(&clean).map_err(|e| MpError::Config(format!("JSONC parse error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn strips_all_comment_styles() {
        let input = r#"
        {
            // single-line slash comment
            "a": 1, # python hash comment
            /* multi-line
               block comment
               with * stars ** inside */
            "b": "hello // not a comment # also not /* neither */",
            "c": "escaped \" // still string \\" // real trailing comment
        }
        "#;
        let parsed: Value = parse_jsonc(input).expect("valid jsonc");
        assert_eq!(parsed["a"], 1);
        assert_eq!(
            parsed["b"],
            "hello // not a comment # also not /* neither */"
        );
        assert_eq!(parsed["c"], "escaped \" // still string \\");
    }

    #[test]
    fn strips_trailing_commas_including_before_comments() {
        let input = r#"
        {
            "arr": [
                1,
                2, // comment after comma
            ],
            "obj": {
                "k": "v,", /* trailing comma inside string preserved */
            },
        }
        "#;
        let parsed: Value = parse_jsonc(input).expect("valid jsonc");
        assert_eq!(parsed["arr"], serde_json::json!([1, 2]));
        assert_eq!(parsed["obj"]["k"], "v,");
    }

    #[test]
    fn preserves_urls_in_strings() {
        let input = r#"
        {
            "doh": "https://1.1.1.1/dns-query",
            "path": "/vless#fragment"
        }
        "#;
        let parsed: Value = parse_jsonc(input).expect("valid jsonc");
        assert_eq!(parsed["doh"], "https://1.1.1.1/dns-query");
        assert_eq!(parsed["path"], "/vless#fragment");
    }

    #[test]
    fn preserves_line_count_across_multiline_comments() {
        let input = "{\n/* line 2\nline 3\nline 4 */\n\"x\": 1\n}";
        let stripped = strip_jsonc(input);
        assert_eq!(input.lines().count(), stripped.lines().count());
    }
}
