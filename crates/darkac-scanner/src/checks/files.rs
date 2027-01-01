use crate::ctx::{FindingSink, ScanCtx};
use crate::util::{ev, hash_ioc_findings, mk, name_path_ioc_findings, with_legit_note};
use darkac_core::*;
use darkac_rules::heuristics::{
    double_extension, extension_of, is_executable_ext, is_script_ext, name_hits,
};
use darkac_rules::legitimate::lookup_name;
use darkac_rules::RuleSet;
use darkac_windows::files::{attributes_of, created_rfc3339, modified_rfc3339};
use darkac_windows::registry_artifacts::suspicious_script_reason;
use darkac_windows::signature;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const NOISE_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "cache",
    "code cache",
    "gpucache",
    "packages",
    "microsoft",
    "google",
    "mozilla",
    "service worker",
];
const MAX_FINDINGS_FROM_FILES: usize = 400;

pub struct AnalyzedFile {
    pub findings: Vec<Finding>,
    pub sha256: Option<String>,
    /// Non-fatal collection problems (for example alternate data streams that
    /// could not be enumerated). Findings are valid even when this is non-empty.
    pub issues: Vec<CollectionIssue>,
    /// Static PE parser budget was exhausted before this executable was parsed.
    pub pe_skipped_budget: bool,
    /// Executable exceeded the static PE parser size cap.
    pub pe_skipped_size: bool,
}

/// Alternate data stream names that are normal metadata and should not be
/// reported: the unnamed default stream, download-origin markers, EFS metadata
/// and Office/OLE structured-storage streams. Comparison is case-insensitive
/// and ignores the trailing `:$DATA` type suffix.
pub fn is_benign_ads_name(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    let without_type = lower.strip_suffix(":$data").unwrap_or(&lower);
    let name = without_type.trim_start_matches(':');
    if name.is_empty() {
        return true;
    }
    const BENIGN: &[&str] = &[
        "zone.identifier",
        "encryptable",
        "ole",
        "objectpool",
        "msodatastore",
        "summaryinformation",
        "documentsummaryinformation",
        "{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}",
    ];
    name.starts_with('\u{5}')
        || name.starts_with("{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}")
        || BENIGN.contains(&name)
}

fn extract_ascii_strings(bytes: &[u8], min_len: usize, max_strings: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if (0x20..0x7f).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len && out.len() < max_strings {
                out.push(String::from_utf8_lossy(&cur).to_string());
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len && out.len() < max_strings {
        out.push(String::from_utf8_lossy(&cur).to_string());
    }
    out
}

fn extract_utf16_strings(bytes: &[u8], min_len: usize, max_strings: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<u16> = Vec::new();
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if (0x20..0x7f).contains(&u) {
            cur.push(u);
        } else {
            if cur.len() >= min_len && out.len() < max_strings {
                out.push(String::from_utf16_lossy(&cur));
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len && out.len() < max_strings {
        out.push(String::from_utf16_lossy(&cur));
    }
    out
}

/// Look for script-host launch strings inside a .lnk file (never opened or executed).
fn analyze_lnk(bytes: &[u8]) -> Option<String> {
    let strings = extract_ascii_strings(bytes, 5, 2000)
        .into_iter()
        .chain(extract_utf16_strings(bytes, 5, 2000));
    for s in strings {
        if let Some(reason) = suspicious_script_reason(&s) {
            return Some(format!(
                "{} (string: '{}')",
                reason,
                s.chars().take(140).collect::<String>()
            ));
        }
    }
    None
}

/// Apply file-level heuristics, IOC rules, YARA-subset rules and hashing to one file.
/// The file is only read; it is never executed.
pub fn analyze_file(
    path: &Path,
    rules: &RuleSet,
    settings: &Settings,
    allow_hash: bool,
    origin: &str,
) -> AnalyzedFile {
    let mut pe_budget = crate::checks::extended::pe_file_budget();
    analyze_file_with_budget(path, rules, settings, allow_hash, origin, &mut pe_budget)
}

/// Shared-budget variant used by directory scans so static PE parsing is bounded
/// across the whole scan, not per file.
#[allow(clippy::too_many_arguments)]
pub fn analyze_file_with_budget(
    path: &Path,
    rules: &RuleSet,
    settings: &Settings,
    allow_hash: bool,
    origin: &str,
    pe_budget: &mut usize,
) -> AnalyzedFile {
    let mut findings: Vec<Finding> = Vec::new();
    let Ok(meta) = std::fs::metadata(path) else {
        return AnalyzedFile {
            findings,
            sha256: None,
            issues: Vec::new(),
            pe_skipped_budget: false,
            pe_skipped_size: false,
        };
    };
    if !meta.is_file() {
        return AnalyzedFile {
            findings,
            sha256: None,
            issues: Vec::new(),
            pe_skipped_budget: false,
            pe_skipped_size: false,
        };
    }
    let ps = path.to_string_lossy().to_string();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let ext = extension_of(&name);
    let size = meta.len();
    let attrs = attributes_of(path);
    let created = created_rfc3339(&meta);
    let modified = modified_rfc3339(&meta);
    let hits = name_hits(&name);
    let dbl = double_extension(&name);
    let hidden_exec =
        is_executable_ext(&ext) && attrs.iter().any(|a| a == "hidden" || a == "system");

    let sig = if is_executable_ext(&ext) && (!hits.is_empty() || dbl.is_some() || hidden_exec) {
        Some(signature::verify_cached(&ps))
    } else {
        None
    };
    let sig_valid = sig.as_ref().map(|s| s.is_valid()).unwrap_or(false);

    if !hits.is_empty() {
        let conf = if sig_valid {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        let mut f = mk("W-SUSPICIOUS-FILENAME", Severity::Warning, conf);
        f.file_path = Some(ps.clone());
        f.first_seen = created.clone();
        f.last_seen = modified.clone();
        f.why_flagged = format!(
            "File '{}' has a cheat-related keyword in its name: {}.{}",
            name,
            hits.join(", "),
            if sig_valid {
                " The file has a valid embedded signature, which lowers suspicion."
            } else {
                ""
            }
        );
        f.explanation = format!("Warning with {} confidence: file names are weak evidence. A single suspicious name never becomes a detection.", conf.as_str());
        f.evidence
            .push(ev("path", "File", ps.clone(), origin.to_string()));
        f.evidence.push(ev(
            "heuristic",
            "Name keywords",
            hits.join(", "),
            "file name analysis",
        ));
        f.evidence.push(ev(
            "file",
            "Size / extension",
            format!("{} bytes, .{}", size, ext),
            ps.clone(),
        ));
        if let Some(s) = &sig {
            f.evidence.push(ev(
                "signature",
                "Embedded signature",
                format!("{} - {}", s.status, s.note),
                ps.clone(),
            ));
        }
        findings.push(with_legit_note(f, &name));
    }

    if let Some(d) = &dbl {
        let mut f = mk("W-DOUBLE-EXTENSION", Severity::Warning, Confidence::Medium);
        f.file_path = Some(ps.clone());
        f.first_seen = created.clone();
        f.last_seen = modified.clone();
        f.why_flagged = format!("File name '{}' uses a double extension ({}): an executable or script is disguised behind a document extension.", name, d);
        f.evidence
            .push(ev("path", "File", ps.clone(), origin.to_string()));
        f.evidence.push(ev(
            "heuristic",
            "Double extension",
            d.clone(),
            "file name analysis",
        ));
        findings.push(f);
    }

    if hidden_exec {
        let mut f = mk("W-HIDDEN-EXECUTABLE", Severity::Warning, Confidence::Medium);
        f.file_path = Some(ps.clone());
        f.first_seen = created.clone();
        f.last_seen = modified.clone();
        f.why_flagged = format!(
            "Executable '{}' has the hidden and/or system attribute set ({}).",
            name,
            attrs.join(", ")
        );
        f.evidence
            .push(ev("path", "File", ps.clone(), origin.to_string()));
        f.evidence
            .push(ev("attributes", "Attributes", attrs.join(", "), ps.clone()));
        findings.push(f);
    }

    // Alternate data streams (read-only enumeration; stream contents are never read).
    let mut issues: Vec<CollectionIssue> = Vec::new();
    match darkac_windows::files::list_alternate_data_streams(path) {
        Ok(streams) => {
            let notable: Vec<_> = streams
                .into_iter()
                .filter(|s| !is_benign_ads_name(&s.name))
                .collect();
            if !notable.is_empty() {
                let mut f = mk("W-ADS-DETECTED", Severity::Warning, Confidence::Medium);
                f.file_path = Some(ps.clone());
                f.first_seen = created.clone();
                f.last_seen = modified.clone();
                f.why_flagged = format!(
                    "File '{}' has {} alternate data stream(s) other than the default stream or common benign markers: {}.",
                    name,
                    notable.len(),
                    notable
                        .iter()
                        .take(6)
                        .map(|s| s.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                f.explanation = "Warning with medium confidence: alternate data streams can hide data or mark a file, but some legitimate applications store metadata in custom streams. Only stream names and sizes are read; stream contents are not read or executed.".into();
                f.evidence
                    .push(ev("path", "File", ps.clone(), origin.to_string()));
                for s in notable.iter().take(12) {
                    f.evidence.push(ev(
                        "ads",
                        "Alternate data stream",
                        format!("{} ({} bytes)", s.name, s.size),
                        ps.clone(),
                    ));
                }
                if notable.len() > 12 {
                    f.evidence.push(ev(
                        "note",
                        "More streams",
                        format!("{} more stream(s) not listed.", notable.len() - 12),
                        ps.clone(),
                    ));
                }
                findings.push(f);
            }
        }
        Err(e) => issues.push(CollectionIssue::degraded(
            "files",
            &ps,
            format!("Alternate data streams could not be enumerated: {}", e),
            false,
        )),
    }

    // Magic-vs-extension contradiction (cheap leading-bytes read).
    if let Some(mm) = crate::checks::extended::detect_magic_mismatch(path, ext.as_str(), size) {
        let mut f = mk(
            "W-FILE-MAGIC-MISMATCH",
            Severity::Warning,
            Confidence::Medium,
        );
        f.file_path = Some(ps.clone());
        f.first_seen = created.clone();
        f.last_seen = modified.clone();
        f.why_flagged = format!("File '{}': {}.", name, mm.why);
        f.explanation = "Warning with medium confidence: a file whose content signature contradicts its extension can be a disguised executable or a renamed/corrupt download. Legitimate installers and a few wrappers can also use unusual magic bytes.".into();
        f.evidence
            .push(ev("path", "File", ps.clone(), origin.to_string()));
        f.evidence
            .push(ev("magic", "Leading bytes", mm.header, ps.clone()));
        f.tags.push("magic".into());
        findings.push(f);
    }

    // Static PE structure/import/export/overlay analysis (reads file bytes only).
    let mut pe_skipped_budget = false;
    let mut pe_skipped_size = false;
    if is_executable_ext(&ext) {
        let pe_out = crate::checks::extended::analyze_pe_file(path, pe_budget);
        findings.extend(pe_out.findings);
        pe_skipped_budget = pe_out.skipped_budget;
        pe_skipped_size = pe_out.skipped_size;
    }

    // Script content heuristics.
    if is_script_ext(&ext) && ext != "lnk" && size > 0 && size <= 512 * 1024 {
        if let Ok(bytes) = std::fs::read(path) {
            let text = String::from_utf8_lossy(&bytes);
            let mut reasons: Vec<String> = Vec::new();
            for line in text.lines() {
                if let Some(r) = suspicious_script_reason(line) {
                    let short: String = line.trim().chars().take(160).collect();
                    reasons.push(format!("{} [{}]", r, short));
                    if reasons.len() >= 3 {
                        break;
                    }
                }
            }
            if let Some(_first) = reasons.first() {
                let mut f = mk("W-SUSPICIOUS-SCRIPT", Severity::Warning, Confidence::Medium);
                f.file_path = Some(ps.clone());
                f.first_seen = created.clone();
                f.last_seen = modified.clone();
                f.why_flagged = format!("Script '{}' contains commands commonly used for hiding activity, downloading code or changing system protections.", name);
                f.explanation = "Warning with medium confidence: script files can be legitimate administration or modding tools; read the script before deciding.".into();
                f.evidence
                    .push(ev("path", "Script", ps.clone(), origin.to_string()));
                for r in &reasons {
                    f.evidence.push(ev(
                        "content",
                        "Matched command",
                        r.clone(),
                        "script line analysis",
                    ));
                }
                findings.push(f);
            }
        }
    }

    // Shortcut inspection (string scan only).
    if ext == "lnk" && size > 0 && size <= 128 * 1024 {
        if let Ok(bytes) = std::fs::read(path) {
            if let Some(reason) = analyze_lnk(&bytes) {
                let mut f = mk("W-SUSPICIOUS-LNK", Severity::Warning, Confidence::Medium);
                f.file_path = Some(ps.clone());
                f.first_seen = created.clone();
                f.last_seen = modified.clone();
                f.why_flagged = format!(
                    "Shortcut '{}' points to a script host or hidden command: {}.",
                    name, reason
                );
                f.evidence
                    .push(ev("path", "Shortcut", ps.clone(), origin.to_string()));
                f.evidence.push(ev(
                    "content",
                    "Target string",
                    reason,
                    "LNK string analysis",
                ));
                findings.push(f);
            }
        }
    }

    // Imported IOC rules by file name and path.
    let ioc = name_path_ioc_findings(rules, Some(&ps), &name, origin);
    let had_name_ioc = !ioc.is_empty();
    findings.extend(ioc);

    // Hashing.
    let mut sha256: Option<String> = None;
    let suspicious = !findings.is_empty();
    if allow_hash && (suspicious || had_name_ioc) && size > 0 {
        match darkac_forensics::hash_file_sha256(path, settings.max_hash_size_mb * 1024 * 1024) {
            Ok(h) => {
                sha256 = Some(h.clone());
                let hash_findings = hash_ioc_findings(rules, &h, Some(&ps), origin);
                findings.extend(hash_findings);
                for f in findings.iter_mut() {
                    if f.sha256.is_none() {
                        f.sha256 = Some(h.clone());
                    }
                    if !f.evidence.iter().any(|e| e.kind == "hash" && e.value == h) {
                        f.evidence
                            .push(ev("hash", "SHA-256", h.clone(), ps.clone()));
                    }
                }
            }
            Err(e) => {
                if let Some(first) = findings.first_mut() {
                    first.evidence.push(ev(
                        "hash",
                        "SHA-256 not computed",
                        e.to_string(),
                        ps.clone(),
                    ));
                    first.limitations =
                        format!("{} File was not hashed: {}.", first.limitations.trim(), e);
                }
            }
        }
    }

    // YARA-subset content rules (bounded to 8 MB).
    if !rules.yara.is_empty()
        && size > 0
        && size <= 8 * 1024 * 1024
        && (suspicious || is_executable_ext(&ext) || is_script_ext(&ext))
    {
        if let Ok(data) = std::fs::read(path) {
            for m in rules.yara_matches(&data) {
                let detection = m.severity == Severity::Detection;
                let rule_id = if detection {
                    "T-YARA-IOC-MATCH"
                } else {
                    "W-YARA-MATCH"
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
                        "YARA rule match"
                    } else {
                        "YARA-style rule match"
                    },
                    m.name
                );
                f.description = format!(
                    "{} (rule {}/{} from pack {} v{}).",
                    m.name, m.ioc_rule_id, m.yara_rule, m.pack_name, m.pack_version
                );
                f.why_flagged = format!("File content of '{}' matched YARA-subset rule '{}' from the imported pack '{}' (provenance: {}).", ps, m.yara_rule, m.pack_name, m.provenance);
                f.recommendation = m.recommendation.clone();
                f.limitations = m.limitations.clone();
                f.file_path = Some(ps.clone());
                f.sha256 = sha256.clone();
                f.evidence.push(ev(
                    "yara",
                    "Matched rule",
                    format!("{} ({})", m.yara_rule, m.ioc_rule_id),
                    format!("pack {} v{}", m.pack_name, m.pack_version),
                ));
                f.evidence
                    .push(ev("path", "File", ps.clone(), origin.to_string()));
                f.tags.push("ioc".into());
                findings.push(f);
            }
        }
    }

    AnalyzedFile {
        findings,
        sha256,
        issues,
        pe_skipped_budget,
        pe_skipped_size,
    }
}

fn should_skip_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    NOISE_DIRS.iter().any(|n| lower == *n)
}

#[allow(clippy::too_many_arguments)]
fn walk_files(
    root: &Path,
    depth: u32,
    max_depth: u32,
    recursive: bool,
    skip_noise: bool,
    exclusions: &[String],
    budget: &mut usize,
    out: &mut Vec<PathBuf>,
    unreadable: &mut usize,
) {
    if *budget == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(root) else {
        *unreadable += 1;
        return;
    };
    for entry in rd.flatten() {
        if *budget == 0 {
            return;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        let lower = path
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        if exclusions.iter().any(|e| {
            let e = e.replace('/', "\\").to_ascii_lowercase();
            let e = e.trim_end_matches('\\');
            !e.is_empty() && (lower == e || lower.starts_with(&format!("{}\\", e)))
        }) {
            continue;
        }
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if !recursive || depth >= max_depth {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if skip_noise && should_skip_dir(&name) {
                continue;
            }
            // Skip junctions/reparse points to avoid loops.
            if let Ok(md) = std::fs::symlink_metadata(&path) {
                if std::os::windows::fs::MetadataExt::file_attributes(&md) & 0x400 != 0 {
                    continue;
                }
            }
            walk_files(
                &path,
                depth + 1,
                max_depth,
                recursive,
                skip_noise,
                exclusions,
                budget,
                out,
                unreadable,
            );
        } else if ft.is_file() {
            out.push(path);
            *budget -= 1;
        }
    }
}

struct Target {
    path: PathBuf,
    depth: u32,
    recursive: bool,
    skip_noise: bool,
}

fn default_targets(deep: bool, settings: &Settings) -> Vec<Target> {
    let mut out = Vec::new();
    let mut push = |p: PathBuf, depth: u32, recursive: bool, skip_noise: bool| {
        if p.is_dir() && !out.iter().any(|t: &Target| t.path == p) {
            out.push(Target {
                path: p,
                depth,
                recursive,
                skip_noise,
            });
        }
    };
    let temp = std::env::var("TEMP").unwrap_or_default();
    if !temp.is_empty() {
        push(PathBuf::from(&temp), 0, deep, true);
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        push(Path::new(&local).join("Temp"), 0, deep, true);
        if deep {
            push(PathBuf::from(&local), 0, true, true);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        push(
            Path::new(&appdata).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            0,
            false,
            false,
        );
        if deep {
            push(PathBuf::from(&appdata), 0, true, true);
        }
    }
    if let Ok(pd) = std::env::var("PROGRAMDATA") {
        push(
            Path::new(&pd).join("Microsoft\\Windows\\Start Menu\\Programs\\StartUp"),
            0,
            false,
            false,
        );
        if deep {
            push(PathBuf::from(&pd), 0, true, true);
        }
    }
    if settings.deep_scan_user_dirs {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            push(Path::new(&profile).join("Downloads"), 0, deep, true);
            if deep {
                push(Path::new(&profile).join("Desktop"), 0, true, true);
                push(Path::new(&profile).join("Documents"), 0, true, true);
            }
        }
    }
    if deep {
        if let Ok(public) = std::env::var("PUBLIC") {
            push(PathBuf::from(public), 0, true, true);
        }
    }
    let d = settings.deep_scan_max_depth.clamp(1, 12);
    for t in out.iter_mut() {
        if t.recursive {
            t.depth = d;
        }
    }
    out
}

/// File system stage: default suspicious locations (Quick/Deep) or user-selected
/// files, directories and drives (Custom).
pub fn run(ctx: &mut ScanCtx) {
    ctx.start_phase("files", "Scanning suspicious file locations");
    let mode = ctx.request.mode;
    let settings = ctx.settings.clone();
    let exclusions = settings.exclusions.clone();
    let custom_targets = !ctx.request.drives.is_empty()
        || !ctx.request.directories.is_empty()
        || !ctx.request.files.is_empty();
    let mut targets: Vec<Target> = Vec::new();
    let mut explicit_files: Vec<PathBuf> = Vec::new();
    let deep = mode == ScanMode::Deep || (mode == ScanMode::Custom && !custom_targets);

    if custom_targets {
        for f in &ctx.request.files {
            let p = PathBuf::from(f);
            if p.is_file() {
                explicit_files.push(p);
            }
        }
        let depth = settings.deep_scan_max_depth.clamp(1, 12);
        for d in &ctx.request.directories {
            let p = PathBuf::from(d);
            if p.is_dir() {
                targets.push(Target {
                    path: p,
                    depth,
                    recursive: true,
                    skip_noise: false,
                });
            }
        }
        for drive in &ctx.request.drives {
            let root = if drive.ends_with(":\\") || drive.ends_with(":/") {
                drive.clone()
            } else if drive.ends_with(':') {
                format!("{}\\", drive)
            } else {
                drive.clone()
            };
            let p = PathBuf::from(&root);
            if p.is_dir() {
                targets.push(Target {
                    path: p,
                    depth: 3,
                    recursive: true,
                    skip_noise: true,
                });
            }
        }
    } else {
        targets = default_targets(deep, &settings);
    }

    // Enumerate files.
    let mut budget: usize = if mode == ScanMode::Quick {
        4000
    } else {
        40_000
    };
    let mut unreadable = 0usize;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for f in explicit_files {
        let key = f.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            files.push(f);
        }
    }
    for t in &targets {
        let mut found = Vec::new();
        walk_files(
            &t.path,
            0,
            t.depth,
            t.recursive,
            t.skip_noise,
            &exclusions,
            &mut budget,
            &mut found,
            &mut unreadable,
        );
        for f in found {
            let key = f.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                files.push(f);
            }
        }
    }
    if unreadable > 0 {
        ctx.issue(CollectionIssue::degraded("files", "file locations", format!("{} folder(s) could not be listed during the file scan (access denied or disappeared).", unreadable), false));
    }
    ctx.add_total(files.len() as u32);
    // Progress: stage unit already reserved; convert the directory walk into one completed unit.
    ctx.advance(
        "File locations enumerated",
        &format!("{} candidate files", files.len()),
    );

    let rules = ctx.rules;
    let mut emitted = 0usize;
    let mut capped = false;
    let mut ads_unreadable = 0usize;
    let mut pe_skipped_budget = 0usize;
    let mut pe_skipped_size = 0usize;
    let mut pe_budget = crate::checks::extended::pe_file_budget();
    for path in &files {
        if ctx.is_cancelled() {
            break;
        }
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        ctx.advance("Examining file", &name);
        if emitted >= MAX_FINDINGS_FROM_FILES {
            capped = true;
            continue;
        }
        let analyzed = analyze_file_with_budget(
            path,
            rules,
            &settings,
            settings.hash_candidates,
            "file system scan",
            &mut pe_budget,
        );
        ads_unreadable += analyzed.issues.len();
        if analyzed.pe_skipped_budget {
            pe_skipped_budget += 1;
        }
        if analyzed.pe_skipped_size {
            pe_skipped_size += 1;
        }
        for f in analyzed.findings {
            if emitted >= MAX_FINDINGS_FROM_FILES {
                capped = true;
                break;
            }
            emitted += 1;
            ctx.push(f);
        }
    }
    if capped {
        ctx.issue(CollectionIssue::degraded("files", "file heuristics", format!("File heuristic findings were capped at {} items; the remaining files were listed but not reported as findings.", MAX_FINDINGS_FROM_FILES), false));
    }
    if ads_unreadable > 0 {
        ctx.issue(CollectionIssue::degraded(
            "files",
            "alternate data streams",
            format!(
                "Alternate data streams could not be enumerated for {} file(s) (access denied or other error); those files were checked for other indicators only.",
                ads_unreadable
            ),
            false,
        ));
    }
    if pe_skipped_budget > 0 {
        ctx.issue(CollectionIssue::degraded(
            "files",
            "static PE analysis",
            format!(
                "Static PE parser budget ({} files per scan) was exhausted; {} remaining executable(s) were checked with filename, magic and IOC heuristics only.",
                crate::checks::extended::pe_file_budget(),
                pe_skipped_budget
            ),
            false,
        ));
    }
    if pe_skipped_size > 0 {
        ctx.issue(CollectionIssue::degraded(
            "files",
            "static PE analysis",
            format!(
                "{} executable(s) exceeded the {} MB static PE parser size cap and were checked with filename, magic and IOC heuristics only.",
                pe_skipped_size,
                darkac_windows::pe::MAX_PE_PARSE_BYTES / (1024 * 1024)
            ),
            false,
        ));
    }
    // Stage completion adds the final unit; the stage's own reserved unit was replaced by the advance above.
    ctx.completed = ctx.completed.saturating_sub(0);
    let _ = lookup_name("");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_strings_from_binary() {
        let mut bytes = b"\x00\x00powershell.exe -w hidden\x00\x00".to_vec();
        for u in "mshta http://x".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let ascii = extract_ascii_strings(&bytes, 5, 100);
        assert!(ascii.iter().any(|s| s.contains("powershell.exe")));
        let wide = extract_utf16_strings(&bytes, 5, 100);
        assert!(wide.iter().any(|s| s.contains("mshta")));
    }

    #[test]
    fn analyzes_synthetic_benign_and_suspicious_fixtures() {
        let dir = std::env::temp_dir().join(format!("darkac-files-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rules = RuleSet::empty();
        let settings = Settings::default();
        let benign = dir.join("notes.txt");
        std::fs::write(&benign, b"hello world").unwrap();
        let res = analyze_file(&benign, &rules, &settings, true, "test");
        assert!(
            res.findings.is_empty(),
            "benign file must not produce findings"
        );

        let suspicious = dir.join("aimbot_loader.exe");
        std::fs::write(&suspicious, b"MZ synthetic fixture, not a real executable").unwrap();
        let res = analyze_file(&suspicious, &rules, &settings, true, "test");
        assert!(res
            .findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("W-SUSPICIOUS-FILENAME")));
        assert!(
            res.findings.iter().all(|f| f.severity == Severity::Warning),
            "name heuristic must not produce a detection"
        );
        assert!(res.findings[0].sha256.is_some());

        let double = dir.join("invoice.pdf.scr");
        std::fs::write(&double, b"fixture").unwrap();
        let res = analyze_file(&double, &rules, &settings, false, "test");
        assert!(res
            .findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("W-DOUBLE-EXTENSION")));

        let script = dir.join("clean.ps1");
        std::fs::write(&script, b"Get-ChildItem C:\\Users\n").unwrap();
        let res = analyze_file(&script, &rules, &settings, true, "test");
        assert!(res.findings.is_empty());
        let bad_script = dir.join("bad.ps1");
        std::fs::write(&bad_script, b"powershell -w hidden -enc AAA\n").unwrap();
        let res = analyze_file(&bad_script, &rules, &settings, true, "test");
        assert!(res
            .findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("W-SUSPICIOUS-SCRIPT")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn filters_benign_alternate_data_streams() {
        for benign in [
            ":$DATA",
            "::$DATA",
            ":Zone.Identifier:$DATA",
            ":encryptable:$DATA",
            ":Ole:$DATA",
            ":ObjectPool:$DATA",
            ":\u{5}SummaryInformation:$DATA",
            ":SummaryInformation:$DATA",
            ":{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}:$DATA",
        ] {
            assert!(is_benign_ads_name(benign), "{} should be ignored", benign);
        }
        for notable in [
            ":secret:$DATA",
            ":cheat_payload:$DATA",
            ":Zone.Identifier.alt:$DATA",
        ] {
            assert!(
                !is_benign_ads_name(notable),
                "{} should be notable",
                notable
            );
        }
    }

    #[test]
    fn detects_alternate_data_streams_on_scanned_file() {
        let dir = std::env::temp_dir().join(format!("darkac-ads-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rules = RuleSet::empty();
        let settings = Settings::default();
        let file = dir.join("notes.txt");
        std::fs::write(&file, b"plain text").unwrap();
        // NTFS supports alternate data streams; other filesystems do not.
        if std::fs::write(format!("{}:darkac_stream", file.display()), b"hidden").is_ok() {
            let res = analyze_file(&file, &rules, &settings, false, "test");
            assert!(res
                .findings
                .iter()
                .any(|f| f.rule_id.as_deref() == Some("W-ADS-DETECTED")));
            assert!(res.issues.is_empty());

            // A lone Zone.Identifier marker (created by browsers for downloads) must not be flagged.
            let downloaded = dir.join("downloaded.txt");
            std::fs::write(&downloaded, b"plain text").unwrap();
            let _ = std::fs::write(
                format!("{}:Zone.Identifier", downloaded.display()),
                b"[ZoneTransfer]\r\nZoneId=3\r\n",
            );
            let res = analyze_file(&downloaded, &rules, &settings, false, "test");
            assert!(!res
                .findings
                .iter()
                .any(|f| f.rule_id.as_deref() == Some("W-ADS-DETECTED")));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
