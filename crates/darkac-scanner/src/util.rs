use darkac_core::*;
use darkac_rules::builtin_finding_with;

/// Build a finding from the built-in catalog. Panics only if a rule id is mistyped;
/// the unit test `all_scanner_rule_ids_exist` guards this.
pub fn mk(rule_id: &str, severity: Severity, confidence: Confidence) -> Finding {
    builtin_finding_with(rule_id, severity, confidence)
        .unwrap_or_else(|| panic!("rule id '{}' is not in the built-in catalog", rule_id))
}

pub fn ev(
    kind: &str,
    label: impl Into<String>,
    value: impl Into<String>,
    source: impl Into<String>,
) -> Evidence {
    Evidence::new(kind, label, value, source)
}

/// Add the legitimate-software explanation (when one exists) to a finding.
pub fn with_legit_note(mut f: Finding, file_or_process_name: &str) -> Finding {
    if let Some(expl) = darkac_rules::legitimate::explanation_for(file_or_process_name) {
        f.why_flagged = format!("{} {}", f.why_flagged.trim(), expl);
        f.explanation = format!(
            "{} Legitimate explanation included: {}",
            f.explanation.trim(),
            expl
        );
        if !f.tags.iter().any(|t| t == "legit-explanation") {
            f.tags.push("legit-explanation".into());
        }
    }
    f
}

/// Emit hash-based IOC findings for a SHA-256. Detection-grade packs produce
/// T-HASH-IOC-MATCH (Detection, confirmed); warning-grade packs produce W-IOC-HASH.
pub fn hash_ioc_findings(
    rules: &darkac_rules::RuleSet,
    sha256: &str,
    path: Option<&str>,
    source: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for m in rules.hash_matches(sha256) {
        let detection = m.severity == Severity::Detection;
        let rule_id = if detection {
            "T-HASH-IOC-MATCH"
        } else {
            "W-IOC-HASH"
        };
        let mut f = mk(
            rule_id,
            if detection {
                Severity::Detection
            } else {
                Severity::Warning
            },
            m.confidence,
        );
        f.name = format!(
            "{}: {}",
            if detection {
                "Known file hash match"
            } else {
                "IOC hash match"
            },
            m.name
        );
        f.description = format!(
            "{} (rule {} from pack {} v{}).",
            m.description, m.ioc_rule_id, m.pack_name, m.pack_version
        );
        f.why_flagged = format!(
            "The SHA-256 hash of this file matches a {} rule in the imported IOC pack '{}' (provenance: {}). A hash match is exact: the file content is the one the pack describes.",
            if detection { "Detection-grade" } else { "Warning-grade" },
            m.pack_name,
            m.provenance
        );
        f.explanation = if detection {
            format!(
                "Classified as Detection with {} confidence: a cryptographic SHA-256 match against a Detection-grade rule from a provenance-recorded pack. Reliability depends on the pack author; DARK AC does not ship built-in cheat hashes.",
                m.confidence.as_str()
            )
        } else {
            format!("Classified as Warning with {} confidence: the hash matches a rule whose pack author chose warning severity, or the pack is not marked for confirmed detections.", m.confidence.as_str())
        };
        f.recommendation = m.recommendation.clone();
        f.limitations = format!(
            "{} {}",
            m.limitations, "Hash matches prove file identity, not who ran it or why."
        );
        f.file_path = path.map(|p| p.to_string());
        f.sha256 = Some(sha256.to_string());
        f.evidence
            .push(ev("hash", "SHA-256", sha256.to_string(), source));
        f.evidence.push(ev(
            "rule_pack",
            "Imported rule pack",
            format!(
                "{} v{} by {} | rule {} | provenance: {}",
                m.pack_name, m.pack_version, m.author, m.ioc_rule_id, m.provenance
            ),
            "local IOC pack",
        ));
        if let Some(p) = path {
            f.evidence.push(ev("path", "File", p.to_string(), source));
        }
        f.tags.push("ioc".into());
        f.tags.push(m.category.id().to_string());
        out.push(f);
    }
    out
}

/// File-name / path IOC findings for a single file.
pub fn name_path_ioc_findings(
    rules: &darkac_rules::RuleSet,
    path: Option<&str>,
    name: &str,
    source: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for m in rules.filename_matches(name) {
        let mut f = mk("W-IOC-FILENAME", Severity::Warning, m.confidence);
        f.name = format!("IOC file name match: {}", m.name);
        f.description = format!(
            "{} (rule {} from pack {} v{}).",
            m.description, m.ioc_rule_id, m.pack_name, m.pack_version
        );
        f.why_flagged = format!(
            "The file name '{}' matches a rule in the imported IOC pack '{}' (provenance: {}). File names are not unique, so a name match stays a warning even when the pack rule is Detection-grade; confirm with a hash match.",
            name, m.pack_name, m.provenance
        );
        f.explanation = format!("Classified as Warning with {} confidence: name-based IOC match. Names are weak evidence; only an exact hash or specific content rule justifies a detection.", m.confidence.as_str());
        f.recommendation = m.recommendation.clone();
        f.limitations = m.limitations.clone();
        f.file_path = path.map(|p| p.to_string());
        f.evidence.push(ev(
            "ioc",
            "Matched rule",
            format!("{} ({})", m.ioc_rule_id, m.name),
            format!("pack {} v{}", m.pack_name, m.pack_version),
        ));
        f.evidence
            .push(ev("heuristic", "File name", name.to_string(), source));
        f.tags.push("ioc".into());
        out.push(f);
    }
    if let Some(p) = path {
        for m in rules.path_matches(p) {
            let mut f = mk("W-IOC-PATH", Severity::Warning, m.confidence);
            f.name = format!("IOC path match: {}", m.name);
            f.description = format!(
                "{} (rule {} from pack {} v{}).",
                m.description, m.ioc_rule_id, m.pack_name, m.pack_version
            );
            f.why_flagged = format!(
                "The path '{}' matches '{}' from the imported IOC pack '{}' (provenance: {}). Path fragments can also match legitimate software folders, so this stays a warning.",
                p, m.matcher, m.pack_name, m.provenance
            );
            f.explanation = format!(
                "Classified as Warning with {} confidence: path-fragment IOC match.",
                m.confidence.as_str()
            );
            f.file_path = Some(p.to_string());
            f.evidence.push(ev(
                "path",
                "Matched path",
                p.to_string(),
                format!("pack {} v{}", m.pack_name, m.pack_version),
            ));
            f.tags.push("ioc".into());
            out.push(f);
        }
    }
    out
}
