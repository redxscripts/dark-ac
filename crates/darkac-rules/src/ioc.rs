//! Community IOC rule packs: schema, validation, provenance and SHA-256 fingerprint.

use darkac_core::{Category, Confidence, RulePackInfo, Severity};
use serde::{Deserialize, Serialize};

pub const IOC_PACK_SCHEMA: &str = "darkac.ioc-pack.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocPack {
    pub schema: String,
    pub name: String,
    pub version: String,
    pub author: String,
    /// Where the pack came from (URL, repository, vendor advisory, or "user-authored").
    pub provenance: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub created: String,
    pub rules: Vec<IocRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocRule {
    pub id: String,
    pub name: String,
    pub description: String,
    /// `detection` or `warning` (IOC rules cannot be information-only).
    pub severity: String,
    /// `low`, `medium`, `high` or `confirmed`.
    pub confidence: String,
    pub category: Category,
    #[serde(default)]
    pub recommendation: String,
    #[serde(default)]
    pub limitations: String,
    /// Lower-case hex SHA-256 hashes of files.
    #[serde(default)]
    pub hashes_sha256: Vec<String>,
    /// Exact file names (case-insensitive), no path separators.
    #[serde(default)]
    pub file_names: Vec<String>,
    /// Case-insensitive path fragments, e.g. `\\FiveM\\plugins\\`.
    #[serde(default)]
    pub path_contains: Vec<String>,
    /// Optional YARA-subset rule source matched against file content.
    #[serde(default)]
    pub yara: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LoadedPack {
    pub info: RulePackInfo,
    pub pack: IocPack,
}

/// A validated IOC rule ready for matching, with its pack provenance attached.
#[derive(Debug, Clone)]
pub struct CompiledPackRule {
    pub rule: IocRule,
    pub severity: Severity,
    pub confidence: Confidence,
    pub meta: crate::ruleset::IocMatch,
    pub pack_name: String,
    pub pack_version: String,
    pub provenance: String,
    pub author: String,
}

impl CompiledPackRule {
    pub fn new(lp: &LoadedPack, r: &IocRule, severity: Severity, confidence: Confidence) -> Self {
        let meta = crate::ruleset::IocMatch {
            ioc_rule_id: r.id.clone(),
            name: r.name.clone(),
            description: r.description.clone(),
            severity,
            confidence,
            category: r.category,
            pack_name: lp.pack.name.clone(),
            pack_version: lp.pack.version.clone(),
            provenance: lp.pack.provenance.clone(),
            author: lp.pack.author.clone(),
            recommendation: if r.recommendation.is_empty() {
                "Review the evidence before drawing a conclusion.".into()
            } else {
                r.recommendation.clone()
            },
            limitations: if r.limitations.is_empty() {
                "None specific to this rule beyond the shared forensic limitations in the report."
                    .into()
            } else {
                r.limitations.clone()
            },
            matcher: String::new(),
        };
        Self {
            rule: r.clone(),
            severity,
            confidence,
            meta,
            pack_name: lp.pack.name.clone(),
            pack_version: lp.pack.version.clone(),
            provenance: lp.pack.provenance.clone(),
            author: lp.pack.author.clone(),
        }
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn parse_severity(s: &str) -> Result<Severity, String> {
    match s.to_ascii_lowercase().as_str() {
        "detection" => Ok(Severity::Detection),
        "warning" => Ok(Severity::Warning),
        other => Err(format!(
            "IOC rule severity must be 'detection' or 'warning', got '{}'",
            other
        )),
    }
}

pub fn parse_confidence(s: &str) -> Result<Confidence, String> {
    match s.to_ascii_lowercase().as_str() {
        "low" => Ok(Confidence::Low),
        "medium" => Ok(Confidence::Medium),
        "high" => Ok(Confidence::High),
        "confirmed" => Ok(Confidence::Confirmed),
        other => Err(format!(
            "confidence must be low, medium, high or confirmed, got '{}'",
            other
        )),
    }
}

/// Validate a pack before it is stored or used.
pub fn validate_pack(pack: &IocPack) -> Result<(), String> {
    if pack.schema != IOC_PACK_SCHEMA {
        return Err(format!(
            "unsupported schema '{}' (expected '{}')",
            pack.schema, IOC_PACK_SCHEMA
        ));
    }
    if pack.name.trim().is_empty() || pack.name.len() > 120 {
        return Err("pack name is required (1-120 characters)".into());
    }
    if pack.version.trim().is_empty()
        || !pack
            .version
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
        || !pack.version.contains('.')
    {
        return Err("pack version must look like a version number, e.g. 1.0.0".into());
    }
    if pack.author.trim().is_empty() {
        return Err("pack author is required".into());
    }
    if pack.provenance.trim().is_empty() || pack.provenance.len() > 500 {
        return Err("pack provenance is required (where the rules came from)".into());
    }
    if pack.rules.is_empty() || pack.rules.len() > 500 {
        return Err("a pack must contain between 1 and 500 rules".into());
    }
    let mut ids = std::collections::HashSet::new();
    for rule in &pack.rules {
        if rule.id.trim().is_empty()
            || rule.id.len() > 80
            || !rule
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(format!(
                "rule id '{}' is invalid (use letters, digits, '-', '_' or '.')",
                rule.id
            ));
        }
        if !ids.insert(rule.id.to_ascii_lowercase()) {
            return Err(format!("duplicate rule id '{}'", rule.id));
        }
        if rule.name.trim().is_empty() {
            return Err(format!("rule '{}' needs a name", rule.id));
        }
        parse_severity(&rule.severity).map_err(|e| format!("rule '{}': {}", rule.id, e))?;
        parse_confidence(&rule.confidence).map_err(|e| format!("rule '{}': {}", rule.id, e))?;
        for h in &rule.hashes_sha256 {
            if !is_hex64(h) {
                return Err(format!(
                    "rule '{}': hash '{}' is not a 64-character SHA-256 hex digest",
                    rule.id, h
                ));
            }
        }
        for n in &rule.file_names {
            if n.trim().is_empty() || n.contains(['\\', '/']) || n.len() > 120 {
                return Err(format!(
                    "rule '{}': file name '{}' must be a bare file name",
                    rule.id, n
                ));
            }
        }
        for p in &rule.path_contains {
            if p.trim().len() < 3 {
                return Err(format!(
                    "rule '{}': path fragment '{}' is too short",
                    rule.id, p
                ));
            }
        }
        if let Some(y) = &rule.yara {
            crate::yara::parse_yara(y)
                .map_err(|e| format!("rule '{}': YARA subset error: {}", rule.id, e))?;
        }
        if rule.hashes_sha256.is_empty()
            && rule.file_names.is_empty()
            && rule.path_contains.is_empty()
            && rule.yara.is_none()
        {
            return Err(format!(
                "rule '{}' has no matcher (hash, file name, path or yara)",
                rule.id
            ));
        }
    }
    Ok(())
}

/// Parse and validate a pack JSON document, returning the pack and its SHA-256 fingerprint.
pub fn parse_pack(json: &str) -> Result<(IocPack, String), String> {
    let pack: IocPack =
        serde_json::from_str(json).map_err(|e| format!("invalid IOC pack JSON: {}", e))?;
    validate_pack(&pack)?;
    let sha = crate::sha256_hex(json.as_bytes());
    Ok((pack, sha))
}

impl LoadedPack {
    pub fn from_pack(pack: IocPack, sha256: String, path: Option<String>) -> Self {
        let info = RulePackInfo {
            id: format!("{}@{}", pack.name, pack.version),
            name: pack.name.clone(),
            version: pack.version.clone(),
            author: pack.author.clone(),
            provenance: pack.provenance.clone(),
            sha256,
            rule_count: pack.rules.len(),
            built_in: false,
            path,
            loaded_at: darkac_core_now(),
            notes: pack.description.clone(),
        };
        Self { info, pack }
    }
}

fn darkac_core_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pack() -> String {
        let hash = crate::sha256_hex(b"dark-ac-test-fixture-bytes");
        format!(
            r#"{{
              "schema": "darkac.ioc-pack.v1",
              "name": "Test Pack",
              "version": "1.0.0",
              "author": "QA",
              "provenance": "synthetic test fixture",
              "rules": [
                {{
                  "id": "TEST-HASH-1",
                  "name": "Synthetic fixture hash",
                  "description": "Hash of a benign synthetic fixture file created by the test suite.",
                  "severity": "detection",
                  "confidence": "confirmed",
                  "category": "cheat_loader",
                  "hashesSha256": ["{}"],
                  "fileNames": ["fixture_cheat.exe"],
                  "pathContains": ["\\\\DarkACFixtures\\\\"],
                  "yara": "rule FixtureMarker {{ strings: $a = \"DARKAC_SYNTHETIC_MARKER\" condition: any of them }}"
                }}
              ]
            }}"#,
            hash
        )
    }

    #[test]
    fn valid_pack_parses_and_hashes() {
        let json = sample_pack();
        let (pack, sha) = parse_pack(&json).unwrap();
        assert_eq!(pack.rules.len(), 1);
        assert_eq!(sha.len(), 64);
        validate_pack(&pack).unwrap();
    }

    #[test]
    fn rejects_bad_schema_and_hashes() {
        let mut json = sample_pack();
        json = json.replace("darkac.ioc-pack.v1", "darkac.ioc-pack.v9");
        assert!(parse_pack(&json).unwrap_err().contains("schema"));
        // Corrupt only the hash digest so the error is about the hash, not about other fields.
        let base = sample_pack();
        let marker = "\"hashesSha256\": [\"";
        let start = base.find(marker).expect("hash field present") + marker.len();
        let mut bytes = base.into_bytes();
        bytes[start] = b'z';
        bytes[start + 1] = b'z';
        let json2 = String::from_utf8(bytes).unwrap();
        let err = parse_pack(&json2).unwrap_err();
        assert!(
            err.contains("SHA-256") || err.contains("hex"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn rejects_information_severity_for_ioc() {
        let json = sample_pack().replace(
            "\"severity\": \"detection\"",
            "\"severity\": \"information\"",
        );
        assert!(parse_pack(&json).unwrap_err().contains("severity"));
    }

    #[test]
    fn rejects_rule_without_matcher() {
        let hash = crate::sha256_hex(b"x");
        let json = sample_pack().replace(&hash, &"0".repeat(64)).replace("fixture_cheat.exe", "").replace("\\\\DarkACFixtures\\\\", "").replace("rule FixtureMarker { strings: $a = \"DARKAC_SYNTHETIC_MARKER\" condition: any of them }", "rule FixtureMarker { strings: $a = \"\" condition: any of them }");
        assert!(parse_pack(&json).is_err());
    }
}
