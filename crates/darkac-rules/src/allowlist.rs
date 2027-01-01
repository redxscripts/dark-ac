//! User allowlist matching. Allowlisted items are kept but downgraded to Information
//! so the decision stays visible and auditable.

use darkac_core::AllowlistEntry;

fn norm_path(p: &str) -> String {
    p.replace('/', "\\").to_ascii_lowercase()
}

/// Find the allowlist entry that covers a finding, if any.
/// Precedence: SHA-256, then path, then process/file name.
pub fn match_allowlist(
    entries: &[AllowlistEntry],
    sha256: Option<&str>,
    file_path: Option<&str>,
    process_name: Option<&str>,
) -> Option<AllowlistEntry> {
    if let Some(hash) = sha256 {
        let h = hash.to_ascii_lowercase();
        if let Some(e) = entries
            .iter()
            .find(|e| e.kind == "sha256" && e.value.to_ascii_lowercase() == h)
        {
            return Some(e.clone());
        }
    }
    if let Some(path) = file_path {
        let p = norm_path(path);
        if let Some(e) = entries.iter().find(|e| {
            e.kind == "path" && {
                let v = norm_path(&e.value);
                let v = v.trim_end_matches('\\');
                p == v || p.starts_with(&format!("{}\\", v))
            }
        }) {
            return Some(e.clone());
        }
    }
    if let Some(name) = process_name {
        let n = name.to_ascii_lowercase();
        if let Some(e) = entries
            .iter()
            .find(|e| e.kind == "name" && e.value.to_ascii_lowercase() == n)
        {
            return Some(e.clone());
        }
    }
    None
}

/// Validate a new allowlist entry.
pub fn validate_entry(kind: &str, value: &str) -> Result<(), String> {
    let v = value.trim();
    if v.is_empty() {
        return Err("allowlist value is required".into());
    }
    match kind {
        "sha256" => {
            if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) {
                Err("allowlist SHA-256 must be 64 hex characters".into())
            } else {
                Ok(())
            }
        }
        "path" => {
            if v.len() < 4 || !(v.contains('\\') || v.contains('/')) {
                Err("allowlist path must be a full or relative path (for example C:\\Tools\\tool.exe)".into())
            } else {
                Ok(())
            }
        }
        "name" => {
            if v.len() > 120 || v.contains(['\\', '/']) {
                Err("allowlist name must be a bare file or process name".into())
            } else {
                Ok(())
            }
        }
        other => Err(format!("unknown allowlist kind '{}'", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, value: &str) -> AllowlistEntry {
        AllowlistEntry {
            id: format!("id-{}", value),
            kind: kind.into(),
            value: value.into(),
            note: "test".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn matches_hash_path_and_name() {
        let entries = vec![
            entry("sha256", &"A".repeat(64)),
            entry("path", "C:\\Tools\\Bench"),
            entry("name", "BenchTool.exe"),
        ];
        assert!(match_allowlist(&entries, Some(&"a".repeat(64)), None, None).is_some());
        assert!(match_allowlist(&entries, None, Some("c:/tools/bench/bin/x.exe"), None).is_some());
        assert!(
            match_allowlist(&entries, None, Some("C:\\Tools\\Benchmark\\x.exe"), None).is_none(),
            "prefix must respect path boundaries"
        );
        assert!(match_allowlist(&entries, None, None, Some("benchtool.exe")).is_some());
        assert!(match_allowlist(
            &entries,
            Some(&"b".repeat(64)),
            Some("C:\\Windows\\x.exe"),
            Some("x.exe")
        )
        .is_none());
    }

    #[test]
    fn validates_entries() {
        assert!(validate_entry("sha256", &"a".repeat(64)).is_ok());
        assert!(validate_entry("sha256", "abc").is_err());
        assert!(validate_entry("path", "C:\\Tools").is_ok());
        assert!(validate_entry("path", "notapath").is_err());
        assert!(validate_entry("name", "tool.exe").is_ok());
        assert!(validate_entry("name", "a\\b.exe").is_err());
        assert!(validate_entry("other", "x").is_err());
    }
}
