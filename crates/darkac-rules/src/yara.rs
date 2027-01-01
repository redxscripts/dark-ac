//! A documented, deliberately small YARA-subset engine.
//!
//! Supported syntax:
//! ```text
//! rule Example {
//!   strings:
//!     $a = "text" nocase wide
//!     $b = { 4D 5A ?? 00 }
//!   condition:
//!     any of them
//! }
//! ```
//! Conditions: `any of them`, `all of them`, `N of them`. Anything outside this
//! subset is rejected at import time with an explicit error.

use std::fmt;

const MAX_SOURCE_BYTES: usize = 256 * 1024;
const MAX_RULES: usize = 100;
const MAX_STRINGS: usize = 64;
const MAX_TEXT_BYTES: usize = 1024;
const MAX_HEX_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexByte {
    Exact(u8),
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    Text {
        value: Vec<u8>,
        nocase: bool,
        wide: bool,
    },
    Hex(Vec<HexByte>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraString {
    pub id: String,
    pub pattern: Pattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Condition {
    Any,
    All,
    AtLeast(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraRule {
    pub name: String,
    pub strings: Vec<YaraString>,
    pub condition: Condition,
}

impl fmt::Display for YaraRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule {} ({} strings)", self.name, self.strings.len())
    }
}

fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_string = false;
    let mut in_hex = false;
    while i < b.len() {
        let c = b[i];
        if in_string {
            out.push(c as char);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1] as char);
                i += 2;
                continue;
            }
            if c == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if in_hex {
            out.push(c as char);
            if c == b'}' {
                in_hex = false;
            }
            i += 1;
            continue;
        }
        if c == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }
        if c == b'{' {
            // A brace that is not the rule's own body brace starts a hex string.
            in_hex = true;
            out.push('{');
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        out.push(c as char);
        i += 1;
    }
    out
}

fn unescape_text(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            if i + 1 >= b.len() {
                return Err("text string ends with a dangling backslash".into());
            }
            match b[i + 1] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'x' => {
                    if i + 3 >= b.len() {
                        return Err("incomplete \\xNN escape in text string".into());
                    }
                    let hex = std::str::from_utf8(&b[i + 2..i + 4])
                        .map_err(|_| "invalid \\xNN escape".to_string())?;
                    let v = u8::from_str_radix(hex, 16)
                        .map_err(|_| format!("invalid hex escape \\x{}", hex))?;
                    out.push(v);
                    i += 4;
                    continue;
                }
                other => return Err(format!("unsupported escape \\{}", other as char)),
            }
            i += 2;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn parse_quoted(src: &str, start: usize) -> Result<(String, usize), String> {
    // start points at the opening quote.
    let b = src.as_bytes();
    let mut i = start + 1;
    let mut out = String::new();
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            out.push('\\');
            out.push(b[i + 1] as char);
            i += 2;
            continue;
        }
        if b[i] == b'"' {
            return Ok((out, i + 1));
        }
        out.push(b[i] as char);
        i += 1;
    }
    Err("unterminated text string".into())
}

fn parse_hex(body: &str) -> Result<Vec<HexByte>, String> {
    let mut out = Vec::new();
    for token in body.split_whitespace() {
        if token == "??" || token == "?" {
            out.push(HexByte::Any);
        } else if token.len() == 2 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push(HexByte::Exact(
                u8::from_str_radix(token, 16).map_err(|_| format!("bad hex byte '{}'", token))?,
            ));
        } else {
            return Err(format!(
                "unsupported hex token '{}' (use two hex digits or ??)",
                token
            ));
        }
        if out.len() > MAX_HEX_BYTES {
            return Err("hex pattern is too long".into());
        }
    }
    if out.is_empty() {
        return Err("empty hex pattern".into());
    }
    Ok(out)
}

fn find_section(body: &str, keyword: &str) -> Option<usize> {
    let b = body.as_bytes();
    let k = keyword.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    let mut in_hex = false;
    while i + k.len() <= b.len() {
        let c = b[i];
        if in_string {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if in_hex {
            if c == b'}' {
                in_hex = false;
            }
            i += 1;
            continue;
        }
        if c == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if c == b'{' {
            in_hex = true;
            i += 1;
            continue;
        }
        if &b[i..i + k.len()] == k {
            let before_ok = i == 0 || b[i - 1].is_ascii_whitespace();
            return if before_ok { Some(i) } else { None };
        }
        i += 1;
    }
    None
}

fn parse_strings_section(section: &str) -> Result<Vec<YaraString>, String> {
    let b = section.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b[i] != b'$' {
            return Err(format!(
                "expected '$' to start a string identifier near '{}'",
                section[i..].chars().take(20).collect::<String>()
            ));
        }
        i += 1;
        let id_start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        let id = section[id_start..i].to_string();
        if id.is_empty() {
            return Err("empty string identifier".into());
        }
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            return Err(format!("expected '=' after ${}", id));
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            return Err(format!("missing value for ${}", id));
        }
        let pattern = if b[i] == b'"' {
            let (raw, next) = parse_quoted(section, i)?;
            let value = unescape_text(&raw)?;
            if value.is_empty() {
                return Err(format!("text string ${} is empty", id));
            }
            if value.len() > MAX_TEXT_BYTES {
                return Err(format!("text string ${} is too long", id));
            }
            i = next;
            let mut nocase = false;
            let mut wide = false;
            loop {
                while i < b.len() && b[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= b.len() || b[i] == b'$' {
                    break;
                }
                let ms = i;
                while i < b.len() && b[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let modifier = &section[ms..i];
                match modifier {
                    "nocase" => nocase = true,
                    "wide" => wide = true,
                    "" => return Err(format!("unexpected character in modifiers of ${}", id)),
                    other => return Err(format!("unsupported modifier '{}' on ${}", other, id)),
                }
            }
            Pattern::Text {
                value,
                nocase,
                wide,
            }
        } else if b[i] == b'{' {
            let start = i + 1;
            let Some(end_rel) = section[start..].find('}') else {
                return Err(format!("unterminated hex string ${}", id));
            };
            let hex_body = &section[start..start + end_rel];
            i = start + end_rel + 1;
            Pattern::Hex(parse_hex(hex_body)?)
        } else {
            return Err(format!(
                "value of ${} must be a quoted string or a {{ hex }} block",
                id
            ));
        };
        out.push(YaraString { id, pattern });
        if out.len() > MAX_STRINGS {
            return Err("too many strings in one rule".into());
        }
    }
    if out.is_empty() {
        return Err("rule has no strings".into());
    }
    Ok(out)
}

fn parse_condition(section: &str) -> Result<Condition, String> {
    let cond = section
        .trim()
        .trim_end_matches('}')
        .trim()
        .to_ascii_lowercase();
    let cond = cond.split_whitespace().collect::<Vec<_>>().join(" ");
    match cond.as_str() {
        "any of them" => Ok(Condition::Any),
        "all of them" => Ok(Condition::All),
        other => {
            if let Some(n) = other
                .strip_suffix(" of them")
                .and_then(|p| p.trim().parse::<usize>().ok())
            {
                if (1..=MAX_STRINGS).contains(&n) {
                    return Ok(Condition::AtLeast(n));
                }
            }
            Err(format!(
                "unsupported condition '{}' (supported: any/all/N of them)",
                cond
            ))
        }
    }
}

/// Parse a source string containing one or more rules of the supported subset.
pub fn parse_yara(source: &str) -> Result<Vec<YaraRule>, String> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err("YARA source is larger than 256 KB".into());
    }
    let cleaned = strip_comments(source);
    let bytes = cleaned.as_bytes();
    let mut rules = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        // Find the keyword "rule" at a word boundary.
        let Some(rel) = cleaned[i..].find("rule") else {
            break;
        };
        let pos = i + rel;
        let boundary_before =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let boundary_after = pos + 4 >= bytes.len() || bytes[pos + 4].is_ascii_whitespace();
        if !(boundary_before && boundary_after) {
            i = pos + 4;
            continue;
        }
        let mut j = pos + 4;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let name_start = j;
        while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
            j += 1;
        }
        let name = cleaned[name_start..j].to_string();
        if name.is_empty() {
            return Err("rule is missing a name".into());
        }
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'{' {
            return Err(format!("rule {} is missing its opening brace", name));
        }
        let body_start = j + 1;
        // Find the closing brace of the rule body: skip strings and hex blocks.
        let mut k = body_start;
        let mut in_string = false;
        let mut in_hex = false;
        let mut body_end = None;
        while k < bytes.len() {
            let c = bytes[k];
            if in_string {
                if c == b'\\' {
                    k += 2;
                    continue;
                }
                if c == b'"' {
                    in_string = false;
                }
                k += 1;
                continue;
            }
            if in_hex {
                if c == b'}' {
                    in_hex = false;
                }
                k += 1;
                continue;
            }
            if c == b'"' {
                in_string = true;
            } else if c == b'{' {
                in_hex = true;
            } else if c == b'}' {
                body_end = Some(k);
                break;
            }
            k += 1;
        }
        let Some(end) = body_end else {
            return Err(format!("rule {} is not closed", name));
        };
        let body = &cleaned[body_start..end];
        let strings_pos = find_section(body, "strings:")
            .ok_or_else(|| format!("rule {} has no strings: section", name))?;
        let after_strings = strings_pos + "strings:".len();
        let cond_pos_rel = find_section(&body[after_strings..], "condition:")
            .ok_or_else(|| format!("rule {} has no condition: section", name))?;
        let cond_pos = after_strings + cond_pos_rel;
        let strings = parse_strings_section(&body[after_strings..cond_pos])?;
        let condition = parse_condition(&body[cond_pos + "condition:".len()..])?;
        if condition == Condition::AtLeast(1) {
            // Equivalent to any; keep as written for transparency.
        }
        rules.push(YaraRule {
            name,
            strings,
            condition,
        });
        if rules.len() > MAX_RULES {
            return Err("too many YARA rules in one source".into());
        }
        i = end + 1;
    }
    if rules.is_empty() {
        return Err("no rules found in YARA source".into());
    }
    Ok(rules)
}

fn find_bytes(hay: &[u8], needle: &[u8], nocase: bool) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let first = needle[0];
    let limit = hay.len() - needle.len();
    'outer: for start in 0..=limit {
        let h0 = hay[start];
        let first_match = if nocase {
            h0.eq_ignore_ascii_case(&first)
        } else {
            h0 == first
        };
        if !first_match {
            continue;
        }
        for k in 1..needle.len() {
            let hb = hay[start + k];
            let nb = needle[k];
            let ok = if nocase {
                hb.eq_ignore_ascii_case(&nb)
            } else {
                hb == nb
            };
            if !ok {
                continue 'outer;
            }
        }
        return true;
    }
    false
}

fn match_pattern(pattern: &Pattern, data: &[u8]) -> bool {
    match pattern {
        Pattern::Text {
            value,
            nocase,
            wide,
        } => {
            if find_bytes(data, value, *nocase) {
                return true;
            }
            if *wide {
                let wide_bytes: Vec<u8> = value.iter().flat_map(|&b| [b, 0u8]).collect();
                return find_bytes(data, &wide_bytes, *nocase);
            }
            false
        }
        Pattern::Hex(bytes) => {
            if bytes.is_empty() || bytes.len() > data.len() {
                return false;
            }
            for start in 0..=(data.len() - bytes.len()) {
                let mut ok = true;
                for (k, hb) in bytes.iter().enumerate() {
                    if let HexByte::Exact(v) = hb {
                        if data[start + k] != *v {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    return true;
                }
            }
            false
        }
    }
}

/// Evaluate a parsed rule against a byte buffer.
pub fn match_rule(rule: &YaraRule, data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let hits = rule
        .strings
        .iter()
        .filter(|s| match_pattern(&s.pattern, data))
        .count();
    match rule.condition {
        Condition::Any => hits >= 1,
        Condition::All => hits == rule.strings.len(),
        Condition::AtLeast(n) => hits >= n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = r#"
        // sample rule pack for tests
        rule Suspicious_Loader {
            strings:
                $a = "aimbot" nocase
                $b = "wallhack" wide
                $c = { 4D 5A ?? 90 00 }
            condition:
                any of them
        }
        rule Both_Markers {
            strings:
                $x = "kernel" nocase
                $y = { DE AD BE EF }
            condition:
                all of them
        }
    "#;

    #[test]
    fn parses_supported_syntax() {
        let rules = parse_yara(SRC).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].name, "Suspicious_Loader");
        assert_eq!(rules[0].strings.len(), 3);
        assert_eq!(rules[0].condition, Condition::Any);
        assert_eq!(rules[1].condition, Condition::All);
        assert_eq!(
            rules[0].strings[2].pattern,
            Pattern::Hex(vec![
                HexByte::Exact(0x4D),
                HexByte::Exact(0x5A),
                HexByte::Any,
                HexByte::Exact(0x90),
                HexByte::Exact(0x00)
            ])
        );
    }

    #[test]
    fn matches_text_hex_and_wide() {
        let rules = parse_yara(SRC).unwrap();
        assert!(match_rule(&rules[0], b"contains AIMBOT config"));
        assert!(match_rule(&rules[0], b"\x4d\x5a\x11\x90\x00rest"));
        let wide: Vec<u8> = "wallhack"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert!(match_rule(&rules[0], &wide));
        assert!(!match_rule(&rules[0], b"harmless text"));
        assert!(match_rule(&rules[1], b"KERNEL ... \xde\xad\xbe\xef"));
        assert!(!match_rule(&rules[1], b"KERNEL without marker"));
    }

    #[test]
    fn rejects_unsupported_syntax() {
        assert!(
            parse_yara("rule Bad { strings: $a = \"x\" condition: $a and filesize < 10 }").is_err()
        );
        assert!(parse_yara("rule Bad { strings: $a = { 4D 5 } condition: any of them }").is_err());
        // "N of them" is part of the documented subset and must parse.
        assert!(parse_yara(
            "rule Good { strings: $a = \"x\" $b = \"y\" $c = \"z\" condition: 3 of them }"
        )
        .is_ok());
        // Wildcard rule sets and unsupported condition expressions must be rejected.
        assert!(parse_yara("rule Bad { strings: $a = \"x\" condition: 1 of ($a*) }").is_err());
        assert!(parse_yara(
            "rule Bad { strings: $a = \"x\" condition: any of them and filesize < 10 }"
        )
        .is_err());
        assert!(parse_yara("nothing here").is_err());
        assert!(
            parse_yara("rule Bad { strings: $a = \"x\" nocaze condition: any of them }").is_err()
        );
    }

    #[test]
    fn contained_match_rule_count() {
        let rules = parse_yara(
            "rule Three { strings: $a = \"a\" $b = \"b\" $c = \"c\" condition: 2 of them }",
        )
        .unwrap();
        assert!(match_rule(&rules[0], b"ab"));
        assert!(!match_rule(&rules[0], b"a"));
    }
}
