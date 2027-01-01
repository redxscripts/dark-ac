//! Live read-only inspection used by the GUI (File Analysis, Registry Analysis,
//! Game Detection) and by the live monitor. Nothing here executes a suspect file.

use crate::checks::files::analyze_file;
use crate::checks::persistence::registry_overview;
use crate::ctx::{base_name, LocalSink};
use darkac_core::*;
use darkac_rules::RuleSet;
use darkac_windows::files::{attributes_of, created_rfc3339, modified_rfc3339};
use darkac_windows::processes::enumerate_processes;
use darkac_windows::signature;
use std::path::Path;

/// Inspect one file: metadata, SHA-256, embedded signature, heuristics, IOC/YARA-subset
/// rules and historical execution evidence (BAM + Prefetch). The file is never executed.
pub fn inspect_file(path: &str, rules: &RuleSet, settings: &Settings) -> FileInspection {
    let p = Path::new(path);
    let mut note = String::new();
    let meta = match std::fs::metadata(p) {
        Ok(m) => m,
        Err(e) => {
            return FileInspection {
                path: path.to_string(),
                exists: false,
                is_file: false,
                size: None,
                created: None,
                modified: None,
                attributes: vec![],
                extension: String::new(),
                sha256: None,
                signature: None,
                heuristic_findings: vec![],
                execution_evidence: vec![],
                note: format!("Path is not accessible: {}", e),
            }
        }
    };
    let is_file = meta.is_file();
    let attrs = attributes_of(p);
    let extension = p
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut sha256 = None;
    let mut signature_info = None;
    let mut heuristic_findings = Vec::new();
    if is_file {
        let size = meta.len();
        if size <= settings.max_hash_size_mb * 1024 * 1024 {
            match darkac_forensics::hash_file_sha256(p, settings.max_hash_size_mb * 1024 * 1024) {
                Ok(h) => sha256 = Some(h),
                Err(e) => note.push_str(&format!("SHA-256 not computed: {}. ", e)),
            }
        } else {
            note.push_str(&format!(
                "File is larger than the {} MB hashing limit; SHA-256 not computed. ",
                settings.max_hash_size_mb
            ));
        }
        if darkac_rules::heuristics::is_executable_ext(&extension) {
            signature_info = Some(signature::verify_cached(path));
        }
        let analyzed = analyze_file(p, rules, settings, true, "manual file inspection");
        for issue in &analyzed.issues {
            note.push_str(&issue.reason);
            note.push(' ');
        }
        heuristic_findings = analyzed.findings;
        if sha256.is_none() {
            sha256 = analyzed.sha256;
        }
    } else {
        note.push_str("Path is a directory, not a file. ");
    }

    // Execution evidence from BAM.
    let mut execution_evidence = Vec::new();
    if is_file {
        let name_lower = p
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let path_lower = path.replace('/', "\\").to_ascii_lowercase();
        let bam = crate::checks::artifacts::collect_bam();
        for e in &bam.entries {
            if e.path.replace('/', "\\").to_ascii_lowercase() == path_lower
                || base_name(&e.path).to_ascii_lowercase() == name_lower
            {
                execution_evidence.push(format!(
                    "BAM: last run {} ({})",
                    e.last_run.clone().unwrap_or_else(|| "unknown".into()),
                    e.path
                ));
                if execution_evidence.len() >= 4 {
                    break;
                }
            }
        }
        // Execution evidence from Prefetch.
        let prefetch_dir = std::path::PathBuf::from(
            std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()),
        )
        .join("Prefetch");
        if let Ok(rd) = std::fs::read_dir(&prefetch_dir) {
            let mut scanned = 0usize;
            for entry in rd.flatten().take(900) {
                let ep = entry.path();
                if ep
                    .extension()
                    .and_then(|x| x.to_str())
                    .map(|x| x.eq_ignore_ascii_case("pf"))
                    != Some(true)
                {
                    continue;
                }
                scanned += 1;
                let Ok(bytes) = std::fs::read(&ep) else {
                    continue;
                };
                let Ok(info) = darkac_forensics::prefetch::parse_prefetch(&bytes) else {
                    continue;
                };
                if info.executable_name.to_ascii_lowercase() == name_lower {
                    execution_evidence.push(format!(
                        "Prefetch: {} last run {} (run count {})",
                        info.executable_name,
                        info.last_run_times
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "unknown".into()),
                        info.run_count
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "unknown".into())
                    ));
                }
            }
            if scanned >= 900 {
                note.push_str("Prefetch search stopped after 900 files. ");
            }
        }
    }
    if note.is_empty() {
        note = "Inspection is read-only. The file was not executed or modified.".into();
    }

    FileInspection {
        path: path.to_string(),
        exists: true,
        is_file,
        size: Some(meta.len()),
        created: created_rfc3339(&meta),
        modified: modified_rfc3339(&meta),
        attributes: attrs,
        extension,
        sha256,
        signature: signature_info,
        heuristic_findings,
        execution_evidence,
        note: note.trim().to_string(),
    }
}

/// Registry overview used by the Registry Analysis page.
pub fn inspect_registry() -> RegistryOverview {
    registry_overview()
}

/// Game adapter snapshots for the Game Detection page.
pub fn list_games_live() -> Vec<GameAdapterInfo> {
    let processes: Vec<ProcessInfo> = enumerate_processes();
    darkac_games::all_adapters()
        .iter()
        .map(|a| darkac_games::scan::adapter_info(a.as_ref(), &processes))
        .collect()
}

/// Evaluate one live process for the monitor (process creation events). Produces only
/// findings for strong, name/location-based indicators, with the same rules as a scan.
pub fn evaluate_process_creation(
    rules: &RuleSet,
    proc: &ProcessInfo,
    settings: &Settings,
) -> Vec<Finding> {
    use crate::util::{ev, hash_ioc_findings, mk, with_legit_note};
    use darkac_rules::heuristics::name_hits;
    use darkac_rules::legitimate::lookup_name;

    let mut out: Vec<Finding> = Vec::new();
    if proc.pid <= 4 {
        return out;
    }
    let name = proc.name.clone();
    let legit = lookup_name(&name).is_some();
    let hits = name_hits(&name);
    let sig_valid = proc
        .signature
        .as_ref()
        .map(|s| s.is_valid())
        .unwrap_or(false);
    let sig_bad = proc
        .signature
        .as_ref()
        .map(|s| s.status == "unsigned" || s.status == "invalid")
        .unwrap_or(false);
    if hits.is_empty() && !proc.in_user_writable_location {
        return out;
    }
    if !hits.is_empty() && !legit {
        let conf = if sig_valid {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        let mut f = mk("W-SUSPICIOUS-FILENAME", Severity::Warning, conf);
        f.process_id = Some(proc.pid);
        f.process_name = Some(name.clone());
        f.file_path = proc.path.clone();
        f.why_flagged = format!(
            "New process '{}' (PID {}) has cheat-related keywords in its name: {}.",
            name,
            proc.pid,
            hits.join(", ")
        );
        f.evidence.push(ev(
            "process",
            "Process",
            format!("{} (PID {})", name, proc.pid),
            "live process monitor",
        ));
        f.evidence.push(ev(
            "heuristic",
            "Name keywords",
            hits.join(", "),
            "process name analysis",
        ));
        if let Some(path) = &proc.path {
            f.evidence.push(ev(
                "path",
                "Image path",
                path.clone(),
                "QueryFullProcessImageNameW",
            ));
        }
        out.push(with_legit_note(f, &name));
    }
    if proc.in_user_writable_location && !legit && !hits.is_empty() {
        let mut f = mk("W-EXEC-FROM-USER-DIR", Severity::Warning, Confidence::High);
        f.process_id = Some(proc.pid);
        f.process_name = Some(name.clone());
        f.file_path = proc.path.clone();
        f.why_flagged = format!("New process '{}' (PID {}) runs from a user-writable location and has a suspicious name ({}).", name, proc.pid, hits.join(", "));
        f.evidence.push(ev(
            "process",
            "Process",
            format!("{} (PID {})", name, proc.pid),
            "live process monitor",
        ));
        if let Some(path) = &proc.path {
            f.evidence.push(ev(
                "path",
                "Image path",
                path.clone(),
                "QueryFullProcessImageNameW",
            ));
        }
        out.push(with_legit_note(f, &name));
    } else if proc.in_user_writable_location && !legit && sig_bad && !hits.is_empty() {
        let mut f = mk("W-UNSIGNED-PROCESS", Severity::Warning, Confidence::High);
        f.process_id = Some(proc.pid);
        f.process_name = Some(name.clone());
        f.file_path = proc.path.clone();
        f.why_flagged = format!("New unsigned process '{}' (PID {}) runs from a user-writable location with a suspicious name.", name, proc.pid);
        out.push(f);
    }
    if let Some(path) = &proc.path {
        if settings.hash_candidates {
            if let Ok(sha) = darkac_forensics::hash_file_sha256(
                std::path::Path::new(path),
                settings.max_hash_size_mb * 1024 * 1024,
            ) {
                for mut hf in hash_ioc_findings(rules, &sha, Some(path), "live process monitor") {
                    hf.process_id = Some(proc.pid);
                    hf.process_name = Some(name.clone());
                    out.push(hf);
                }
            }
        }
    }
    out
}

/// Live file-change evaluation for the monitor: only executable/script files are examined.
pub fn evaluate_new_file(rules: &RuleSet, settings: &Settings, path: &Path) -> Vec<Finding> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !darkac_rules::heuristics::is_executable_ext(&ext)
        && !darkac_rules::heuristics::is_script_ext(&ext)
    {
        return Vec::new();
    }
    let origin = "live file monitor";
    let analyzed = analyze_file(path, rules, settings, settings.hash_candidates, origin);
    analyzed.findings
}

/// Temporary sink helper for monitor code that needs to collect findings without a scan.
pub fn sink_findings(sink: LocalSink) -> Vec<Finding> {
    sink.findings
}
