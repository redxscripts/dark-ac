//! Shared, data-driven game inspection used by all adapters.

use crate::{GameAdapter, GameContext, GameSpec};
use darkac_core::{
    CollectionIssue, Confidence, Evidence, Finding, GameAdapterInfo, ProcessInfo, Severity,
};
use darkac_rules::heuristics::{
    double_extension, extension_of, is_executable_ext, is_script_ext, name_hits,
};
use darkac_rules::legitimate::{explanation_for, lookup_name};
use darkac_rules::{builtin_finding, builtin_finding_with, RuleSet};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct GameScanResult {
    pub id: String,
    pub name: String,
    pub installed: bool,
    pub running: bool,
    pub running_pids: Vec<u32>,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

pub fn running_pids(spec: &GameSpec, processes: &[ProcessInfo]) -> Vec<u32> {
    processes
        .iter()
        .filter(|p| {
            spec.process_names
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&p.name))
        })
        .map(|p| p.pid)
        .collect()
}

/// Snapshot for the Game Detection page (no findings generated).
pub fn adapter_info(adapter: &dyn GameAdapter, processes: &[ProcessInfo]) -> GameAdapterInfo {
    let spec = adapter.spec();
    let installs = adapter.install_locations();
    let pids = running_pids(spec, processes);
    let install_paths: Vec<String> = installs
        .iter()
        .map(|l| l.path.to_string_lossy().to_string())
        .collect();
    GameAdapterInfo {
        id: spec.id.into(),
        name: spec.name.into(),
        publisher: spec.publisher.into(),
        anti_cheat: spec.anti_cheat.iter().map(|s| s.to_string()).collect(),
        launchers: spec.launchers.iter().map(|s| s.to_string()).collect(),
        process_names: spec.process_names.iter().map(|s| s.to_string()).collect(),
        install_dirs: install_paths.clone(),
        installed: !installs.is_empty(),
        install_paths,
        running: !pids.is_empty(),
        running_pids: pids,
        support_level: spec.support_level,
        capabilities: crate::base_capabilities(spec),
        limitations: spec.limitations.iter().map(|s| s.to_string()).collect(),
        detection_notes: spec.detection_notes.into(),
    }
}

fn with_game(mut f: Finding, spec: &GameSpec) -> Finding {
    f.game = Some(spec.name.to_string());
    f
}

fn walk_files(root: &Path, depth: u32, max_depth: u32, budget: &mut usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth || *budget == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        if *budget == 0 {
            return;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            if depth < max_depth {
                // Skip common huge non-content directories.
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if matches!(
                    name.as_str(),
                    "cache"
                        | "logs"
                        | "log"
                        | "screenshots"
                        | "videos"
                        | "movies"
                        | "crashdumps"
                        | "shadercache"
                ) {
                    continue;
                }
                walk_files(&path, depth + 1, max_depth, budget, out);
            }
        } else if ft.is_file() {
            out.push(path);
            *budget -= 1;
        }
    }
}

fn read_baseline(dir: &Path, game_id: &str) -> Result<Option<HashMap<String, String>>, String> {
    let path = dir.join(format!("{}.json", game_id));
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read baseline {}: {}", path.display(), e))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid baseline JSON: {}", e))?;
    let files = value
        .get("files")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "baseline is missing the 'files' object".to_string())?;
    let mut out = HashMap::new();
    for (rel, hash) in files {
        let rel_norm = rel
            .replace('/', "\\")
            .trim_start_matches('\\')
            .to_ascii_lowercase();
        let h = hash
            .as_str()
            .ok_or_else(|| format!("baseline hash for '{}' is not a string", rel))?
            .to_ascii_lowercase();
        if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "baseline hash for '{}' is not a SHA-256 digest",
                rel
            ));
        }
        if rel_norm
            .split('\\')
            .any(|seg| seg == ".." || seg.is_empty())
        {
            return Err(format!(
                "baseline path '{}' is not a safe relative path",
                rel
            ));
        }
        out.insert(rel_norm, h);
    }
    Ok(Some(out))
}

fn relative_lower(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn emit_ioc_hash(
    spec: &GameSpec,
    match_: &darkac_rules::IocMatch,
    path: &str,
    sha: &str,
    findings: &mut Vec<Finding>,
) {
    let severity = if match_.severity == Severity::Detection {
        Severity::Detection
    } else {
        Severity::Warning
    };
    let rule_id = if severity == Severity::Detection {
        "T-HASH-IOC-MATCH"
    } else {
        "W-IOC-HASH"
    };
    let Some(mut f) = builtin_finding_with(rule_id, severity, match_.confidence) else {
        return;
    };
    f.name = format!(
        "{}: {}",
        if severity == Severity::Detection {
            "Known file hash match"
        } else {
            "IOC hash match"
        },
        match_.name
    );
    f.description = format!(
        "{} (rule {} from pack {} v{}).",
        match_.description, match_.ioc_rule_id, match_.pack_name, match_.pack_version
    );
    f.why_flagged = format!(
        "SHA-256 of this file matches a hash in the imported IOC pack '{}' (provenance: {}).",
        match_.pack_name, match_.provenance
    );
    f.recommendation = match_.recommendation.clone();
    f.limitations = match_.limitations.clone();
    f.file_path = Some(path.to_string());
    f.sha256 = Some(sha.to_string());
    f.evidence.push(Evidence::new("hash", "SHA-256", sha, path));
    f.evidence.push(Evidence::new(
        "rule_pack",
        "Rule pack",
        format!(
            "{} v{} by {} ({}) sha256 {}",
            match_.pack_name,
            match_.pack_version,
            match_.author,
            match_.provenance,
            match_.ioc_rule_id
        ),
        "local IOC pack",
    ));
    f.evidence
        .push(Evidence::new("game", "Game", spec.name, "game adapter"));
    f.tags.push("ioc".into());
    findings.push(with_game(f, spec));
}

fn annotate_legit(mut f: Finding, name: &str) -> Finding {
    if let Some(expl) = explanation_for(name) {
        f.why_flagged = format!("{} {}", f.why_flagged.trim(), expl);
        f.explanation = format!(
            "{} Legitimate-software note: {}",
            f.explanation.trim(),
            expl
        );
        f.tags.push("legit-explanation".into());
    }
    f
}

/// Run one game adapter: detect install, inspect running process modules, scan game
/// files, apply mod/plugin checks, IOC rules, YARA-subset rules and an optional
/// trusted baseline, then run adapter-specific checks.
pub fn scan_game(
    adapter: &dyn GameAdapter,
    ctx: &mut GameContext,
    rules: &RuleSet,
) -> GameScanResult {
    let spec = adapter.spec();
    let installs = adapter.install_locations();
    let installed = !installs.is_empty();
    let pids = running_pids(spec, ctx.processes);
    let running = !pids.is_empty();
    let mut findings: Vec<Finding> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    if installed {
        let mut f = builtin_finding("INFO-GAME-DETECTED").expect("catalog");
        f.description = format!(
            "{} ({}) was found on this PC. Anti-cheat: {}.",
            spec.name,
            spec.publisher,
            spec.anti_cheat.join(", ")
        );
        f.why_flagged = format!(
            "Installation or launcher metadata for {} was found in a known location.",
            spec.name
        );
        f.explanation = format!("Information finding: this only records that {} is installed. It is context for other checks.", spec.name);
        f.game = Some(spec.name.to_string());
        for loc in &installs {
            f.evidence.push(Evidence::new(
                "path",
                format!("Install location ({})", loc.launcher),
                loc.path.to_string_lossy().to_string(),
                loc.path.to_string_lossy().to_string(),
            ));
        }
        f.tags.push("game".into());
        findings.push(f);
        notes.push(format!("{} install location(s) found.", installs.len()));
    }

    if running {
        let mut f = builtin_finding("INFO-GAME-RUNNING").expect("catalog");
        f.why_flagged = format!(
            "Running process name matches {}.",
            spec.process_names.join(", ")
        );
        f.explanation = "Information finding: the game process is running and its loaded modules were inspected.".into();
        f.game = Some(spec.name.to_string());
        let proc_names: Vec<String> = ctx
            .processes
            .iter()
            .filter(|p| pids.contains(&p.pid))
            .map(|p| format!("{} (PID {})", p.name, p.pid))
            .collect();
        f.process_id = pids.first().copied();
        f.process_name = ctx
            .processes
            .iter()
            .find(|p| pids.contains(&p.pid))
            .map(|p| p.name.clone());
        f.evidence.push(Evidence::new(
            "process",
            "Running process",
            proc_names.join(", "),
            "process enumeration",
        ));
        findings.push(f);

        // Inspect loaded modules of the running game process.
        for pid in &pids {
            let modules = match ctx
                .processes
                .iter()
                .find(|p| p.pid == *pid)
                .filter(|p| !p.modules.is_empty())
            {
                Some(p) => Ok(p.modules.clone()),
                None => darkac_windows::processes::enumerate_modules(*pid),
            };
            match modules {
                Ok(modules) => {
                    let proc_name = ctx
                        .processes
                        .iter()
                        .find(|p| p.pid == *pid)
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| spec.name.to_string());
                    for m in modules {
                        if lookup_name(&m.name).is_some() || lookup_name(&proc_name).is_some() {
                            continue; // known legitimate overlay/capture modules
                        }
                        let hits = name_hits(&m.name);
                        if m.in_user_writable_location || !hits.is_empty() {
                            let Some(mut f) = builtin_finding("W-GAME-UNEXPECTED-MODULE") else {
                                continue;
                            };
                            f.process_id = Some(*pid);
                            f.process_name = Some(proc_name.clone());
                            f.file_path = Some(m.path.clone());
                            f.confidence = if !hits.is_empty() {
                                Confidence::Medium
                            } else {
                                Confidence::Low
                            };
                            f.why_flagged = format!(
                                "Module {} is loaded into {} (PID {}). {}",
                                m.name,
                                proc_name,
                                pid,
                                if !hits.is_empty() {
                                    format!("The module name contains: {}.", hits.join(", "))
                                } else {
                                    "The module is loaded from a user-writable folder.".to_string()
                                }
                            );
                            f.explanation = format!("Warning with {} confidence: a module in a running game process comes from a user-writable location or has a suspicious name. Overlays (OBS, Discord, Steam, Overwolf) legitimately inject DLLs, so this is not proof of cheating by itself.", f.confidence.as_str());
                            f.evidence.push(Evidence::new(
                                "module",
                                "Loaded module",
                                m.path.clone(),
                                format!("module list of PID {}", pid),
                            ));
                            if m.in_user_writable_location {
                                f.evidence.push(Evidence::new(
                                    "location",
                                    "Module location",
                                    "user-writable folder",
                                    m.path.clone(),
                                ));
                            }
                            findings.push(with_game(f, spec));
                        }
                    }
                }
                Err(e) => {
                    ctx.issues.push(CollectionIssue::degraded(
                        "game_adapter",
                        &format!("modules of PID {}", pid),
                        format!(
                            "Module list unavailable (protected process or anti-cheat): {}",
                            e
                        ),
                        true,
                    ));
                    notes.push(format!("Module enumeration for PID {} failed: {}", pid, e));
                }
            }
        }
    }

    // Shared directory inspection for each install location.
    let baseline = if ctx.scan_files {
        match &ctx.baseline_dir {
            Some(dir) => match read_baseline(dir, spec.id) {
                Ok(b) => b,
                Err(e) => {
                    ctx.issues.push(CollectionIssue::degraded(
                        "game_baseline",
                        &dir.join(format!("{}.json", spec.id)).to_string_lossy(),
                        e.clone(),
                        false,
                    ));
                    notes.push(format!("Trusted baseline ignored: {}", e));
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };
    if let Some(b) = &baseline {
        notes.push(format!("Trusted baseline loaded: {} files.", b.len()));
    }

    for install in if ctx.scan_files { &installs[..] } else { &[] } {
        for sub in &install.data_subdirs {
            let root = if sub == "." {
                install.path.clone()
            } else {
                install.path.join(sub)
            };
            if !root.is_dir() {
                continue;
            }
            let root_str = root.to_string_lossy().to_string();
            if ctx.is_excluded(&root_str) {
                notes.push(format!("Skipped excluded directory {}", root_str));
                continue;
            }
            let mut budget = 6000usize;
            let mut files = Vec::new();
            walk_files(&root, 0, 6, &mut budget, &mut files);
            if budget == 0 {
                ctx.issues.push(CollectionIssue::degraded(
                    "game_adapter",
                    &root_str,
                    "File listing stopped at the 6000-file safety limit.",
                    false,
                ));
            }
            for path in &files {
                let ps = path.to_string_lossy().to_string();
                if ctx.is_excluded(&ps) {
                    continue;
                }
                let name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                let ext = extension_of(&name);
                let hits = name_hits(&name);
                let dbl = double_extension(&name);
                let attrs = darkac_windows::files::attributes_of(path);
                let hidden_exec =
                    is_executable_ext(&ext) && attrs.iter().any(|a| a == "hidden" || a == "system");
                let ioc_names = rules.filename_matches(&name);
                let ioc_paths = rules.path_matches(&ps);
                let suspicious =
                    !hits.is_empty() || dbl.is_some() || hidden_exec || !ioc_names.is_empty();
                let mut sha256: Option<String> = None;

                if !hits.is_empty() || dbl.is_some() || hidden_exec {
                    let Some(mut f) = builtin_finding("W-GAME-SUSPICIOUS-FILE") else {
                        continue;
                    };
                    let mut reasons = Vec::new();
                    if !hits.is_empty() {
                        reasons.push(format!("name contains {}", hits.join(", ")));
                    }
                    if let Some(d) = &dbl {
                        reasons.push(format!("double extension {}", d));
                    }
                    if hidden_exec {
                        reasons.push("hidden/system executable attribute".into());
                    }
                    f.why_flagged = format!(
                        "File '{}' in the {} directory: {}.",
                        name,
                        spec.name,
                        reasons.join("; ")
                    );
                    f.explanation = format!("Warning with medium confidence: a file inside the {} installation matches a name/extension heuristic. Mods and community tools can legitimately add files, so this is an indicator only.", spec.name);
                    f.file_path = Some(ps.clone());
                    if let Ok(meta) = std::fs::metadata(path) {
                        f.first_seen = darkac_windows::files::created_rfc3339(&meta);
                        f.last_seen = darkac_windows::files::modified_rfc3339(&meta);
                    }
                    f.evidence
                        .push(Evidence::new("path", "File", ps.clone(), root_str.clone()));
                    f.evidence.push(Evidence::new(
                        "heuristic",
                        "Heuristic match",
                        reasons.join("; "),
                        "file name analysis",
                    ));
                    if !attrs.is_empty() {
                        f.evidence.push(Evidence::new(
                            "attributes",
                            "File attributes",
                            attrs.join(", "),
                            ps.clone(),
                        ));
                    }
                    let f = annotate_legit(with_game(f, spec), &name);
                    findings.push(f);
                }

                for m in &ioc_names {
                    let Some(mut f) =
                        builtin_finding_with("W-IOC-FILENAME", Severity::Warning, m.confidence)
                    else {
                        continue;
                    };
                    f.name = format!("IOC file name match: {}", m.name);
                    f.description = format!(
                        "{} (rule {} from pack {} v{}).",
                        m.description, m.ioc_rule_id, m.pack_name, m.pack_version
                    );
                    f.why_flagged = format!("File name '{}' matches a rule in imported IOC pack '{}' (provenance: {}). A file name alone is not unique, so this stays a warning even if the pack rule is Detection-grade.", name, m.pack_name, m.provenance);
                    f.explanation = format!("Warning with {} confidence: file name matched an imported IOC rule. Names are weak evidence; confirm with a hash match before treating it as a detection.", m.confidence.as_str());
                    f.file_path = Some(ps.clone());
                    f.recommendation = m.recommendation.clone();
                    f.limitations = m.limitations.clone();
                    f.evidence.push(Evidence::new(
                        "ioc",
                        "Matched rule",
                        format!("{} ({})", m.ioc_rule_id, m.name),
                        format!("pack {} v{}", m.pack_name, m.pack_version),
                    ));
                    f.evidence
                        .push(Evidence::new("path", "File", ps.clone(), root_str.clone()));
                    f.tags.push("ioc".into());
                    findings.push(with_game(f, spec));
                }
                for m in &ioc_paths {
                    let Some(mut f) =
                        builtin_finding_with("W-IOC-PATH", Severity::Warning, m.confidence)
                    else {
                        continue;
                    };
                    f.name = format!("IOC path match: {}", m.name);
                    f.description = format!(
                        "{} (rule {} from pack {} v{}).",
                        m.description, m.ioc_rule_id, m.pack_name, m.pack_version
                    );
                    f.why_flagged = format!("Path '{}' matches '{}' from imported IOC pack '{}' (provenance: {}). Path fragments can match legitimate folders, so this stays a warning.", ps, m.matcher, m.pack_name, m.provenance);
                    f.file_path = Some(ps.clone());
                    f.evidence.push(Evidence::new(
                        "path",
                        "Matched path",
                        ps.clone(),
                        format!("pack {} v{}", m.pack_name, m.pack_version),
                    ));
                    f.tags.push("ioc".into());
                    findings.push(with_game(f, spec));
                }

                // YARA-subset content scan (bounded).
                if !rules.yara.is_empty()
                    && (is_executable_ext(&ext) || is_script_ext(&ext) || suspicious)
                {
                    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    if size > 0 && size <= 8 * 1024 * 1024 {
                        if let Ok(data) = std::fs::read(path) {
                            for m in rules.yara_matches(&data) {
                                let (rule_id, sev) = if m.severity == Severity::Detection {
                                    ("T-YARA-IOC-MATCH", Severity::Detection)
                                } else {
                                    ("W-YARA-MATCH", Severity::Warning)
                                };
                                let Some(mut f) = builtin_finding_with(rule_id, sev, m.confidence)
                                else {
                                    continue;
                                };
                                f.name = format!(
                                    "{}: {}",
                                    if sev == Severity::Detection {
                                        "YARA rule match"
                                    } else {
                                        "YARA-style rule match"
                                    },
                                    m.name
                                );
                                f.description = format!(
                                    "{} (rule {} / {} from pack {} v{}).",
                                    m.name, m.ioc_rule_id, m.yara_rule, m.pack_name, m.pack_version
                                );
                                f.why_flagged = format!("File content of '{}' matched YARA-subset rule '{}' from pack '{}' (provenance: {}).", ps, m.yara_rule, m.pack_name, m.provenance);
                                f.file_path = Some(ps.clone());
                                f.recommendation = m.recommendation.clone();
                                f.limitations = m.limitations.clone();
                                f.evidence.push(Evidence::new(
                                    "yara",
                                    "Matched rule",
                                    format!("{} ({})", m.yara_rule, m.ioc_rule_id),
                                    format!(
                                        "pack {} v{} sha256-of-rule-source recorded in pack info",
                                        m.pack_name, m.pack_version
                                    ),
                                ));
                                f.evidence.push(Evidence::new(
                                    "path",
                                    "File",
                                    ps.clone(),
                                    root_str.clone(),
                                ));
                                f.tags.push("ioc".into());
                                findings.push(with_game(f, spec));
                            }
                        }
                    }
                }
                // Script command heuristic for script files in game folders.
                if is_script_ext(&ext) && ext != "lnk" {
                    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    if size > 0 && size <= 512 * 1024 {
                        if let Ok(text) = std::fs::read(path) {
                            let text = String::from_utf8_lossy(&text);
                            if let Some(reason) = text.lines().find_map(|l| {
                                darkac_windows::registry_artifacts::suspicious_script_reason(l)
                            }) {
                                if let Some(mut f) = builtin_finding("W-SUSPICIOUS-SCRIPT") {
                                    f.why_flagged = format!(
                                        "Script '{}' contains a line that matches: {}.",
                                        ps, reason
                                    );
                                    f.file_path = Some(ps.clone());
                                    f.evidence.push(Evidence::new(
                                        "path",
                                        "Script",
                                        ps.clone(),
                                        root_str.clone(),
                                    ));
                                    f.evidence.push(Evidence::new(
                                        "content",
                                        "Matched pattern",
                                        reason,
                                        "script line analysis",
                                    ));
                                    findings.push(with_game(f, spec));
                                }
                            }
                        }
                    }
                }

                // Hashing for hash-based rules and trusted baseline.
                let need_hash = ctx.hash_candidates && (suspicious || baseline.is_some());
                if need_hash && size_ok_for_hash(path, ctx.max_hash_bytes) {
                    if let Ok(h) = darkac_forensics::hash_file_sha256(path, ctx.max_hash_bytes) {
                        sha256 = Some(h.clone());
                        for m in rules.hash_matches(&h) {
                            emit_ioc_hash(spec, &m, &ps, &h, &mut findings);
                        }
                    }
                }
                let _ = sha256;
            }

            // Trusted baseline verification.
            if let Some(base) = &baseline {
                if ctx.hash_candidates {
                    let mut checked = 0usize;
                    let mut mismatches = 0usize;
                    let mut extras = 0usize;
                    for (rel, expected) in base {
                        let full = root.join(rel.replace('\\', "/"));
                        checked += 1;
                        if !full.is_file() {
                            mismatches += 1;
                            if let Some(mut f) = builtin_finding("T-GAME-BASELINE-MISMATCH") {
                                f.name = "Game File Missing Against Trusted Baseline".into();
                                f.why_flagged = format!(
                                    "Baseline file '{}' is missing from {}.",
                                    rel, root_str
                                );
                                f.explanation = "Detection with confirmed confidence: the file was listed in the trusted baseline imported by the user and is no longer present. A game update or manual change can cause this.".into();
                                f.file_path = Some(full.to_string_lossy().to_string());
                                f.game = Some(spec.name.to_string());
                                f.evidence.push(Evidence::new(
                                    "baseline",
                                    "Expected SHA-256",
                                    expected.clone(),
                                    "trusted baseline",
                                ));
                                f.evidence.push(Evidence::new(
                                    "path",
                                    "Missing file",
                                    full.to_string_lossy().to_string(),
                                    root_str.clone(),
                                ));
                                findings.push(f);
                            }
                            continue;
                        }
                        let size = std::fs::metadata(&full).map(|m| m.len()).unwrap_or(0);
                        if size > ctx.max_hash_bytes {
                            ctx.issues.push(CollectionIssue::degraded("game_baseline", &full.to_string_lossy(), format!("File is {} MB, above the hashing limit of {} MB; baseline check skipped for this file.", size / (1024 * 1024), ctx.max_hash_bytes / (1024 * 1024)), false));
                            continue;
                        }
                        match darkac_forensics::hash_file_sha256(&full, ctx.max_hash_bytes) {
                            Ok(actual) => {
                                if actual != *expected {
                                    mismatches += 1;
                                    if let Some(mut f) = builtin_finding("T-GAME-BASELINE-MISMATCH")
                                    {
                                        f.why_flagged = format!("File '{}' in the {} installation has a different SHA-256 than the trusted baseline.", rel, spec.name);
                                        f.explanation = "Detection with confirmed confidence: the file content differs from the baseline the user imported from a known-clean installation. Game updates change files legitimately; a corrupted or manually modified file produces the same result, so check the game version and the baseline date.".into();
                                        f.file_path = Some(full.to_string_lossy().to_string());
                                        f.sha256 = Some(actual.clone());
                                        f.game = Some(spec.name.to_string());
                                        f.evidence.push(Evidence::new(
                                            "hash",
                                            "Baseline SHA-256",
                                            expected.clone(),
                                            "trusted baseline",
                                        ));
                                        f.evidence.push(Evidence::new(
                                            "hash",
                                            "Current SHA-256",
                                            actual,
                                            full.to_string_lossy().to_string(),
                                        ));
                                        findings.push(f);
                                    }
                                }
                            }
                            Err(e) => {
                                ctx.issues.push(CollectionIssue::degraded(
                                    "game_baseline",
                                    &full.to_string_lossy(),
                                    format!("Could not hash baseline file: {}", e),
                                    false,
                                ));
                            }
                        }
                    }
                    for path in &files {
                        let rel = relative_lower(&root, path);
                        if base.contains_key(&rel) {
                            continue;
                        }
                        let name = path
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_default();
                        let ext = extension_of(&name);
                        if !(is_executable_ext(&ext)
                            || is_script_ext(&ext)
                            || matches!(ext.as_str(), "asi" | "jar" | "zip" | "pak" | "lua"))
                        {
                            continue;
                        }
                        extras += 1;
                        if extras > 25 {
                            break;
                        }
                        if let Some(mut f) = builtin_finding("T-GAME-BASELINE-EXTRA") {
                            f.why_flagged = format!("File '{}' exists in the {} installation but is not listed in the trusted baseline.", rel, spec.name);
                            f.explanation = "Detection with confirmed confidence: the file is an executable, library, script or archive that was not part of the user-imported trusted baseline. Save files and caches are not flagged; check whether a game update added the file.".into();
                            f.file_path = Some(path.to_string_lossy().to_string());
                            f.game = Some(spec.name.to_string());
                            f.evidence.push(Evidence::new(
                                "baseline",
                                "Not in baseline",
                                rel.clone(),
                                "trusted baseline",
                            ));
                            f.evidence.push(Evidence::new(
                                "path",
                                "File",
                                path.to_string_lossy().to_string(),
                                root_str.clone(),
                            ));
                            findings.push(f);
                        }
                    }
                    notes.push(format!("Trusted baseline checked in {}: {} files verified, {} mismatch(es), {} extra executable/script/archive file(s).", root_str, checked, mismatches, extras));
                } else {
                    notes.push("A trusted baseline exists, but hashing is disabled in Settings; baseline verification was skipped.".into());
                }
            }
        }
    }

    // Mods / plugins (adapter-specific directories).
    for mod_dir in if ctx.scan_files {
        adapter.mod_directories(&installs)
    } else {
        Vec::new()
    } {
        if !mod_dir.is_dir() {
            continue;
        }
        let is_minecraft = spec.id == "minecraft";
        let Ok(rd) = std::fs::read_dir(&mod_dir) else {
            ctx.issues.push(CollectionIssue::degraded(
                "game_adapter",
                &mod_dir.to_string_lossy(),
                "Mod/plugin directory could not be read.",
                false,
            ));
            continue;
        };
        let mut count = 0usize;
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            count += 1;
            let name = entry.file_name().to_string_lossy().to_string();
            let hits = name_hits(&name);
            if hits.is_empty() {
                continue;
            }
            if is_minecraft {
                if let Some(mut f) = builtin_finding("W-MINECRAFT-MOD-KEYWORD") {
                    f.why_flagged = format!(
                        "Minecraft mod file '{}' has a name containing: {}.",
                        name,
                        hits.join(", ")
                    );
                    f.explanation = "Warning with medium confidence: the mod file name contains a cheat-related keyword. Mod file names alone are not proof; confirm the file's source and hash.".into();
                    f.file_path = Some(path.to_string_lossy().to_string());
                    f.game = Some(spec.name.to_string());
                    f.evidence.push(Evidence::new(
                        "path",
                        "Mod file",
                        path.to_string_lossy().to_string(),
                        mod_dir.to_string_lossy().to_string(),
                    ));
                    f.evidence.push(Evidence::new(
                        "heuristic",
                        "Name keywords",
                        hits.join(", "),
                        "file name analysis",
                    ));
                    findings.push(f);
                }
            } else if let Some(mut f) = builtin_finding("W-GAME-SUSPICIOUS-FILE") {
                f.why_flagged = format!(
                    "Plugin file '{}' in the {} plugin folder has a name containing: {}.",
                    name,
                    spec.name,
                    hits.join(", ")
                );
                f.file_path = Some(path.to_string_lossy().to_string());
                f.game = Some(spec.name.to_string());
                f.evidence.push(Evidence::new(
                    "path",
                    "Plugin file",
                    path.to_string_lossy().to_string(),
                    mod_dir.to_string_lossy().to_string(),
                ));
                findings.push(f);
            }
        }
        notes.push(format!(
            "{}: {} file(s) reviewed.",
            mod_dir.to_string_lossy(),
            count
        ));
    }

    // Adapter-specific checks.
    adapter.custom_checks(&installs, ctx, &mut findings);

    // Deduplicate findings with the same rule + path + name (a location can be listed once).
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| {
        let key = format!(
            "{}|{}|{}|{}",
            f.rule_id.clone().unwrap_or_default(),
            f.file_path.clone().unwrap_or_default().to_ascii_lowercase(),
            f.process_id.map(|p| p.to_string()).unwrap_or_default(),
            f.name
        );
        seen.insert(key)
    });

    GameScanResult {
        id: spec.id.to_string(),
        name: spec.name.to_string(),
        installed,
        running,
        running_pids: pids,
        findings,
        notes,
    }
}

fn size_ok_for_hash(path: &Path, max: u64) -> bool {
    std::fs::metadata(path)
        .map(|m| max == 0 || m.len() <= max)
        .unwrap_or(false)
}
