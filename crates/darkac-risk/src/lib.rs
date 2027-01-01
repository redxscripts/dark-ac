//! Evidence correlation, allowlist handling and system-integrity assessment.
//!
//! Rules here never turn weak indicators into a Detection. Correlation can only
//! raise *confidence* (with an explicit explanation) when independent rules flag
//! the same file or process.

use darkac_core::{
    AllowlistEntry, Confidence, Finding, IntegrityFactor, IntegrityReport, Severity,
};
use darkac_rules::match_allowlist;
use std::collections::HashMap;

fn step_up(c: Confidence) -> Confidence {
    match c {
        Confidence::Low => Confidence::Medium,
        Confidence::Medium => Confidence::High,
        Confidence::High | Confidence::Confirmed => c,
    }
}

fn next_confidence(c: Confidence) -> Option<Confidence> {
    match c {
        Confidence::Low => Some(Confidence::Medium),
        Confidence::Medium => Some(Confidence::High),
        _ => None,
    }
}

/// Downgrade allowlisted findings to Information and record why.
/// Allowlisted items stay in the report so the decision is transparent.
pub fn apply_allowlist(findings: &mut [Finding], allowlist: &[AllowlistEntry]) -> usize {
    let mut changed = 0;
    for f in findings.iter_mut() {
        if let Some(entry) = match_allowlist(
            allowlist,
            f.sha256.as_deref(),
            f.file_path.as_deref(),
            f.process_name.as_deref().or(Some(f.name.as_str())),
        ) {
            if f.severity != Severity::Information || !f.tags.iter().any(|t| t == "allowlisted") {
                let old = f.severity.as_str().to_string();
                f.severity = Severity::Information;
                if !f.tags.iter().any(|t| t == "allowlisted") {
                    f.tags.push("allowlisted".into());
                }
                let note = if entry.note.is_empty() {
                    String::new()
                } else {
                    format!(" Note: {}.", entry.note)
                };
                f.explanation = format!(
                    "{} Downgraded from {} to information because it matches the local allowlist entry {}:{} (created {}).{} Allowlist decisions are local and can be removed in Settings.",
                    f.explanation.trim(),
                    old,
                    entry.kind,
                    entry.value,
                    entry.created_at,
                    note
                );
                f.explanation = f.explanation.trim().to_string();
                changed += 1;
            }
        }
    }
    changed
}

/// Link related findings and raise confidence when independent rules agree on the
/// same file path or hash. Severity is never raised by correlation.
pub fn correlate(findings: &mut [Finding]) {
    let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_hash: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_process: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        if let Some(p) = &f.file_path {
            if !p.is_empty() {
                by_path.entry(p.to_ascii_lowercase()).or_default().push(i);
            }
        }
        if let Some(h) = &f.sha256 {
            if !h.is_empty() {
                by_hash.entry(h.to_ascii_lowercase()).or_default().push(i);
            }
        }
        if let Some(name) = &f.process_name {
            if !name.is_empty() {
                by_process
                    .entry(name.to_ascii_lowercase())
                    .or_default()
                    .push(i);
            }
        }
    }

    // Compute related IDs per finding.
    let ids: Vec<String> = findings.iter().map(|f| f.id.clone()).collect();
    let mut related: Vec<Vec<String>> = vec![Vec::new(); findings.len()];
    let add_related = |group: &[usize], related: &mut Vec<Vec<String>>| {
        if group.len() < 2 || group.len() > 64 {
            return;
        }
        for &i in group {
            for &j in group {
                if i == j {
                    continue;
                }
                if findings[i].rule_id.is_some() && findings[i].rule_id == findings[j].rule_id {
                    continue;
                }
                if related[i].len() < 6 && !related[i].contains(&ids[j]) {
                    related[i].push(ids[j].clone());
                }
            }
        }
    };
    for group in by_path.values() {
        add_related(group, &mut related);
    }
    for group in by_hash.values() {
        add_related(group, &mut related);
    }
    for group in by_process.values() {
        if group.len() <= 12 {
            add_related(group, &mut related);
        }
    }

    // Corroboration: same hash with >=2 distinct warning-level rules, or same path with
    // >=2 distinct rules where every rule has high confidence.
    let mut upgrades: HashMap<usize, (Confidence, Vec<String>)> = HashMap::new();
    for group in by_hash.values().chain(by_path.values()) {
        let mut rules: Vec<&str> = Vec::new();
        for &i in group {
            if let Some(r) = &findings[i].rule_id {
                if !rules.contains(&r.as_str()) {
                    rules.push(r.as_str());
                }
            }
        }
        if rules.len() < 2 || group.len() > 64 {
            continue;
        }
        for &i in group {
            if findings[i].severity == Severity::Warning {
                if let Some(next) = next_confidence(findings[i].confidence) {
                    let entry = upgrades
                        .entry(i)
                        .or_insert((next, rules.iter().map(|s| s.to_string()).collect()));
                    if next > entry.0 {
                        entry.0 = next;
                    }
                }
            }
        }
    }

    for (i, f) in findings.iter_mut().enumerate() {
        if !related[i].is_empty() {
            for r in related[i].drain(..) {
                if !f.related_findings.contains(&r) && f.related_findings.len() < 8 {
                    f.related_findings.push(r);
                }
            }
        }
    }
    for (i, (new_conf, rules)) in upgrades {
        let f = &mut findings[i];
        let old = f.confidence;
        f.confidence = step_up(old).max(new_conf);
        if f.confidence != old {
            f.explanation = format!(
                "{} Confidence raised from {} to {} because {} independent rules ({}) flagged the same file or hash. Severity was not raised: correlation alone never turns warnings into a detection.",
                f.explanation.trim(),
                old.as_str(),
                f.confidence.as_str(),
                rules.len(),
                rules.join(", ")
            );
        }
    }
}

/// Compute the system-integrity score (0-100) from findings.
///
/// Formula: 100 minus 18 per Detection and 5 per Warning, floored at 0.
/// Information findings and allowlisted items have weight 0. This is a measure of
/// how many verified integrity problems exist, not a probability of cheating.
pub fn assess(findings: &[Finding]) -> IntegrityReport {
    let mut score: i32 = 100;
    let mut counts = (0usize, 0usize, 0usize);
    for f in findings {
        match f.severity {
            Severity::Detection => {
                counts.0 += 1;
                score -= 18;
            }
            Severity::Warning => {
                counts.1 += 1;
                score -= 5;
            }
            Severity::Information => counts.2 += 1,
        }
    }
    let score = score.clamp(0, 100) as u8;
    let grade = match score {
        90..=100 => "Excellent",
        75..=89 => "Good",
        55..=74 => "Fair",
        30..=54 => "Poor",
        _ => "Critical",
    };

    let mut sorted: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity != Severity::Information)
        .collect();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.confidence.as_str().cmp(a.confidence.as_str()))
    });
    let factors: Vec<IntegrityFactor> = sorted
        .iter()
        .take(8)
        .map(|f| IntegrityFactor {
            label: f.name.clone(),
            severity: f.severity,
            impact: f.severity.weight(),
            detail: f.why_flagged.clone(),
        })
        .collect();

    let explanation = if findings.is_empty() {
        "No findings were recorded. The score is 100 because no checks produced warnings or detections; see the collection notes to confirm every check ran.".to_string()
    } else {
        format!(
            "Score = 100 - (18 x detections) - (5 x warnings), floor 0. This scan recorded {} detection(s) and {} warning(s); {} information finding(s) and allowlisted items do not change the score. The score measures system integrity evidence, not the probability that someone cheated.",
            counts.0, counts.1, counts.2
        )
    };

    IntegrityReport {
        score,
        grade: grade.to_string(),
        explanation,
        factors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkac_core::Category;

    fn finding(rule: &str, sev: Severity, conf: Confidence, path: Option<&str>) -> Finding {
        let mut f = Finding::new(rule, rule, sev, Category::SuspiciousFiles);
        f.confidence = conf;
        f.file_path = path.map(|s| s.to_string());
        f.why_flagged = "test".into();
        f
    }

    #[test]
    fn score_formula_is_deterministic() {
        let findings = vec![
            finding("T-A", Severity::Detection, Confidence::High, None),
            finding("W-A", Severity::Warning, Confidence::Medium, None),
            finding("INFO-A", Severity::Information, Confidence::High, None),
        ];
        let report = assess(&findings);
        assert_eq!(report.score, 100 - 18 - 5);
        assert_eq!(report.grade, "Good");
        assert!(report.explanation.contains("not the probability"));
        assert_eq!(report.factors.len(), 2);
        assert_eq!(assess(&[]).score, 100);
        let heavy: Vec<Finding> = (0..10)
            .map(|i| {
                finding(
                    &format!("T-{}", i),
                    Severity::Detection,
                    Confidence::High,
                    None,
                )
            })
            .collect();
        assert_eq!(assess(&heavy).score, 0);
    }

    #[test]
    fn allowlist_downgrades_and_explains() {
        let mut findings = vec![finding(
            "W-A",
            Severity::Warning,
            Confidence::Medium,
            Some("C:\\Tools\\bench.exe"),
        )];
        let entries = vec![AllowlistEntry {
            id: "1".into(),
            kind: "path".into(),
            value: "C:\\Tools\\bench.exe".into(),
            note: "known good".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
        }];
        let changed = apply_allowlist(&mut findings, &entries);
        assert_eq!(changed, 1);
        assert_eq!(findings[0].severity, Severity::Information);
        assert!(findings[0].explanation.contains("allowlist"));
        assert!(findings[0].tags.contains(&"allowlisted".to_string()));
        assert_eq!(assess(&findings).score, 100);
    }

    #[test]
    fn correlation_links_and_raises_confidence_but_not_severity() {
        let mut a = finding(
            "W-A",
            Severity::Warning,
            Confidence::Medium,
            Some("C:\\Users\\x\\tool.exe"),
        );
        a.sha256 = Some("A".repeat(64));
        let mut b = finding(
            "W-B",
            Severity::Warning,
            Confidence::Low,
            Some("C:\\Users\\x\\tool.exe"),
        );
        b.sha256 = Some("A".repeat(64));
        let mut findings = vec![a, b];
        correlate(&mut findings);
        assert!(!findings[0].related_findings.is_empty());
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].confidence, Confidence::High);
        assert_eq!(findings[1].severity, Severity::Warning);
        assert!(findings[0]
            .explanation
            .contains("never turns warnings into a detection"));
    }

    #[test]
    fn single_finding_is_not_escalated() {
        let mut findings = vec![finding(
            "W-A",
            Severity::Warning,
            Confidence::Medium,
            Some("C:\\Users\\x\\tool.exe"),
        )];
        correlate(&mut findings);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].confidence, Confidence::Medium);
    }
}
