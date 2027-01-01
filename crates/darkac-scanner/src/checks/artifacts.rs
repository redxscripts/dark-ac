use crate::ctx::{FindingSink, ScanCtx};
use crate::util::{ev, mk, with_legit_note};
use chrono::{DateTime, Utc};
use darkac_core::*;
use darkac_rules::heuristics::name_hits;
use darkac_rules::legitimate::lookup_name;
use darkac_windows::events::query_events;
use darkac_windows::helpers::{
    hklm, reg_enum_subkeys, reg_enum_values, reg_get_u32, reg_key_exists, VIEW_64,
};
use darkac_windows::usn::query_usn_journals;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct BamEntry {
    pub path: String,
    pub last_run: Option<String>,
}

#[derive(Debug, Default)]
pub struct BamCollection {
    pub entries: Vec<BamEntry>,
    pub key_present: bool,
    pub service_start: Option<u32>,
    pub sources: Vec<String>,
}

/// Read Background Activity Moderator execution records from the registry (read-only).
pub fn collect_bam() -> BamCollection {
    let mut out = BamCollection {
        service_start: darkac_windows::drivers::service_reg_u32("bam", "Start")
            .or_else(|| darkac_windows::drivers::service_reg_u32("dam", "Start")),
        ..Default::default()
    };
    for root in [
        "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\dam\\UserSettings",
    ] {
        if !reg_key_exists(hklm(), root) {
            continue;
        }
        out.key_present = true;
        for sid in reg_enum_subkeys(hklm(), root) {
            let sid_path = format!("{}\\{}", root, sid);
            for (name, _ty, data) in reg_enum_values(hklm(), &sid_path, VIEW_64) {
                if name.is_empty() || out.entries.len() >= 5000 {
                    continue;
                }
                let last_run = darkac_forensics::prefetch::filetime_from_bytes(&data)
                    .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
                out.entries.push(BamEntry {
                    path: name,
                    last_run,
                });
            }
        }
        out.sources.push(root.to_string());
    }
    out.entries.sort_by(|a, b| b.last_run.cmp(&a.last_run));
    out
}

fn parse_event_time(t: &Option<String>) -> Option<DateTime<Utc>> {
    t.as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn boot_time_estimate(system: &SystemInfo) -> Option<DateTime<Utc>> {
    system
        .boot_time
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

/// Event log checks: cleared logs during/after boot, Defender threat history.
pub fn run_logs(ctx: &mut ScanCtx, system: &SystemInfo) {
    ctx.start_phase(
        "logs",
        "Checking event logs for clearing and Defender history",
    );
    let boot = boot_time_estimate(system);
    let now = Utc::now();

    // Security log cleared (1102). Requires elevation; absence of access is recorded.
    match query_events("Security", "*[System[(EventID=1102)]]", 10) {
        Ok(events) => {
            for evn in events {
                let when = parse_event_time(&evn.time);
                let during_session = match (when, boot) {
                    (Some(w), Some(b)) => w >= b,
                    _ => false,
                };
                let _wildcard = format!(
                    "{}\\*",
                    std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())
                );
                if during_session {
                    let mut f = mk(
                        "T-EVENTLOG-CLEARED-SESSION",
                        Severity::Detection,
                        Confidence::High,
                    );
                    f.why_flagged = format!("Windows Security event log was cleared at {} (event 1102), which is after the current boot time ({}).", when.map(|w| w.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).unwrap_or_default(), system.boot_time.clone().unwrap_or_default());
                    f.explanation = "Detection with high confidence: the audit log was cleared during the current session. Windows does not clear this log as part of normal maintenance.".into();
                    f.evidence.push(ev(
                        "event_log",
                        "Security event 1102",
                        format!(
                            "record {}, time {}",
                            evn.record_id,
                            evn.time.clone().unwrap_or_default()
                        ),
                        "Windows Event Log: Security",
                    ));
                    for (k, v) in evn.data.iter().take(6) {
                        f.evidence.push(ev(
                            "event_data",
                            if k.is_empty() { "Data" } else { k },
                            v.clone(),
                            "Windows Event Log: Security",
                        ));
                    }
                    ctx.push(f);
                } else {
                    let mut f = mk("W-EVENTLOG-CLEARED-OLD", Severity::Warning, Confidence::Low);
                    f.why_flagged = format!("Windows Security event log was cleared at {} (event 1102), before the current boot.", when.map(|w| w.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).unwrap_or_else(|| "unknown time".into()));
                    f.evidence.push(ev(
                        "event_log",
                        "Security event 1102",
                        format!(
                            "record {}, time {}",
                            evn.record_id,
                            evn.time.clone().unwrap_or_default()
                        ),
                        "Windows Event Log: Security",
                    ));
                    f.evidence.push(ev(
                        "reference",
                        "Current boot time",
                        system.boot_time.clone().unwrap_or_default(),
                        "GetTickCount64",
                    ));
                    ctx.push(f);
                }
            }
        }
        Err(e) => {
            ctx.issue(CollectionIssue::degraded("event_logs", "Security log (1102)", format!("The Security event log could not be read (administrator rights are normally required): {}", e), true));
        }
    }
    ctx.advance("Security log checked", "event 1102");

    // System log cleared (104).
    match query_events("System", "*[System[(EventID=104)]]", 10) {
        Ok(events) => {
            for evn in events {
                let when = parse_event_time(&evn.time);
                let during_session = match (when, boot) {
                    (Some(w), Some(b)) => w >= b,
                    _ => false,
                };
                let rule = if during_session {
                    (
                        "T-EVENTLOG-CLEARED-SESSION",
                        Severity::Detection,
                        Confidence::High,
                    )
                } else {
                    ("W-EVENTLOG-CLEARED-OLD", Severity::Warning, Confidence::Low)
                };
                let mut f = mk(rule.0, rule.1, rule.2);
                f.why_flagged = format!(
                    "The System event log was cleared at {} (event 104). {}",
                    when.map(|w| w.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                        .unwrap_or_else(|| "unknown time".into()),
                    if during_session {
                        "This is after the current boot time."
                    } else {
                        "This happened before the current boot."
                    }
                );
                if during_session {
                    f.explanation = "Detection with high confidence: the System log was cleared during the current session, which hides recent system activity.".into();
                }
                f.evidence.push(ev(
                    "event_log",
                    "System event 104",
                    format!(
                        "record {}, time {}",
                        evn.record_id,
                        evn.time.clone().unwrap_or_default()
                    ),
                    "Windows Event Log: System",
                ));
                for (k, v) in evn.data.iter().take(5) {
                    f.evidence.push(ev(
                        "event_data",
                        if k.is_empty() { "Data" } else { k },
                        v.clone(),
                        "Windows Event Log: System",
                    ));
                }
                ctx.push(f);
            }
        }
        Err(e) => ctx.issue(CollectionIssue::degraded(
            "event_logs",
            "System log (104)",
            format!("The System event log could not be read: {}", e),
            false,
        )),
    }
    ctx.advance("System log checked", "event 104");

    // Defender Operational log: 1116 (detected) and 1117 (action taken).
    match query_events(
        "Microsoft-Windows-Windows Defender/Operational",
        "*[System[(EventID=1116 or EventID=1117)]]",
        20,
    ) {
        Ok(events) => {
            let mut listed = 0usize;
            for evn in &events {
                let get = |name: &str| {
                    evn.data
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.clone())
                };
                let path = get("Path")
                    .or_else(|| get("Threat_File"))
                    .unwrap_or_default();
                let threat = get("Threat Name")
                    .or_else(|| get("ThreatName"))
                    .or_else(|| get("Threat Name").or_else(|| get("ThreatName")))
                    .unwrap_or_else(|| "unknown threat".into());
                let action = get("Action Name")
                    .or_else(|| get("ActionName"))
                    .unwrap_or_default();
                if path.is_empty() && threat == "unknown threat" {
                    continue;
                }
                listed += 1;
                if let Some(mut f) = darkac_rules::builtin_finding("INFO-DEFENDER-HISTORY") {
                    f.name = format!("Defender History: {}", threat);
                    f.why_flagged = format!(
                        "Microsoft Defender recorded event {} at {} for '{}'{} {} (event {})",
                        evn.event_id,
                        evn.time.clone().unwrap_or_else(|| "unknown time".into()),
                        path,
                        if action.is_empty() { "" } else { " - action:" },
                        action,
                        evn.record_id
                    );
                    f.explanation = "Information only: Defender history shows past detections. Many cheats and bypass loaders are detected by Defender first, but old detections are not proof of current activity.".into();
                    f.file_path = if path.is_empty() {
                        None
                    } else {
                        Some(path.clone())
                    };
                    f.evidence.push(ev(
                        "event_log",
                        "Defender event",
                        format!("EventID {} (record {})", evn.event_id, evn.record_id),
                        "Windows Defender/Operational",
                    ));
                    f.evidence.push(ev(
                        "event_data",
                        "Threat",
                        threat.clone(),
                        "Windows Defender/Operational",
                    ));
                    if !path.is_empty() {
                        let still = Path::new(&path).exists();
                        f.evidence.push(ev(
                            "path",
                            "Path",
                            format!("{} (on disk now: {})", path, still),
                            "Windows Defender/Operational",
                        ));
                    }
                    if let Some(t) = &evn.time {
                        f.evidence.push(ev(
                            "time",
                            "Detected",
                            t.clone(),
                            "Windows Defender/Operational",
                        ));
                    }
                    ctx.push(f);
                }
                if listed >= 10 {
                    break;
                }
            }
        }
        Err(e) => ctx.issue(CollectionIssue::degraded(
            "event_logs",
            "Windows Defender/Operational",
            format!("Defender history could not be read: {}", e),
            false,
        )),
    }
    ctx.advance("Defender history checked", "events 1116/1117");
    let _ = now;
}

/// Prefetch: recording configuration, folder presence, and suspicious executed programs.
pub fn run_prefetch(ctx: &mut ScanCtx) {
    ctx.start_phase("prefetch", "Analysing Prefetch execution records");
    let prefetch_dir = ctx.prefetch_dir.clone();
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let params = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters";
    let enable_prefetch = reg_get_u32(hklm(), params, "EnablePrefetcher");
    let sysmain_start = darkac_windows::drivers::service_reg_u32("SysMain", "Start");

    if enable_prefetch == Some(0) || sysmain_start == Some(4) {
        let mut f = mk("T-PREFETCH-DISABLED", Severity::Detection, Confidence::High);
        f.why_flagged = match (enable_prefetch, sysmain_start) {
            (Some(0), _) => "PrefetchParameters\\EnablePrefetcher is 0, so Windows does not record executed programs in Prefetch.".into(),
            (_, Some(4)) => "The SysMain service Start value is 4 (disabled), so Prefetch recording is disabled.".into(),
            _ => "Prefetch recording is disabled.".into(),
        };
        f.explanation = "Detection with high confidence: Prefetch/SysMain was deliberately disabled. Some SSD tuning guides and optimizers do this on purpose, so confirm with the user.".into();
        f.evidence.push(ev(
            "registry",
            "EnablePrefetcher",
            format!("{:?}", enable_prefetch),
            format!("HKLM\\{}", params),
        ));
        f.evidence.push(ev(
            "service",
            "SysMain Start",
            format!("{:?}", sysmain_start),
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SysMain",
        ));
        ctx.push(f);
    }

    if !prefetch_dir.is_dir() {
        let mut f = mk(
            "T-PREFETCH-FOLDER-MISSING",
            Severity::Detection,
            Confidence::Medium,
        );
        f.why_flagged = format!(
            "The Prefetch folder '{}' does not exist.",
            prefetch_dir.display()
        );
        f.explanation = "Detection with medium confidence: the folder that records executed programs is missing. It can be absent on stripped or tuned systems; combined with disabled Prefetch it is stronger evidence of deliberate removal.".into();
        f.evidence.push(ev(
            "path",
            "Prefetch folder",
            prefetch_dir.to_string_lossy().to_string(),
            "filesystem",
        ));
        ctx.push(f);
        ctx.issue(CollectionIssue::unavailable(
            "prefetch",
            &prefetch_dir.to_string_lossy(),
            "Prefetch folder does not exist; execution history is unavailable.",
        ));
        ctx.advance("Prefetch folder missing", "unavailable");
        return;
    }

    let bam = collect_bam();
    let bam_by_name: HashMap<String, String> = bam
        .entries
        .iter()
        .map(|e| {
            (
                crate::ctx::base_name(&e.path).to_ascii_lowercase(),
                e.path.clone(),
            )
        })
        .collect();

    let rd = match std::fs::read_dir(&prefetch_dir) {
        Ok(r) => r,
        Err(e) => {
            ctx.issue(CollectionIssue::degraded(
                "prefetch",
                &prefetch_dir.to_string_lossy(),
                format!("Prefetch folder could not be listed: {}", e),
                false,
            ));
            ctx.advance("Prefetch folder unreadable", "access denied");
            return;
        }
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|x| x.to_str())
                .map(|x| x.eq_ignore_ascii_case("pf"))
                == Some(true)
        })
        .collect();
    files.sort();
    let mut parsed = 0usize;
    let mut failed = 0usize;
    let mut recent: Vec<(String, String, Option<u32>)> = Vec::new();
    let mut suspicious_findings: Vec<Finding> = Vec::new();

    ctx.add_total(files.len().min(600) as u32);
    for path in files.iter().take(600) {
        ctx.advance(
            "Reading prefetch entries",
            &path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default(),
        );
        if ctx.is_cancelled() {
            break;
        }
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(_) => {
                failed += 1;
                continue;
            }
        };
        let info = match darkac_forensics::prefetch::parse_prefetch(&bytes) {
            Ok(i) => i,
            Err(_) => {
                failed += 1;
                continue;
            }
        };
        parsed += 1;
        let exe = info.executable_name.clone();
        if !exe.is_empty() {
            if let Some(first) = info.last_run_times.first() {
                recent.push((exe.clone(), first.clone(), info.run_count));
            }
        }
        let hits = name_hits(&exe);
        if hits.is_empty() {
            continue;
        }
        let exe_lower = exe.to_ascii_lowercase();
        let bam_path = bam_by_name.get(&exe_lower).cloned();
        let still_on_disk = bam_path.as_deref().map(|p| Path::new(p).is_file());
        let legit = lookup_name(&exe).is_some();
        if ctx.has_finding("W-EXECUTED-SUSPICIOUS-FILE", &exe_lower) {
            // BAM already reported this executable with a full path; do not duplicate it.
            continue;
        }
        let mut f = mk(
            "W-EXECUTED-SUSPICIOUS-FILE",
            Severity::Warning,
            if legit {
                Confidence::Low
            } else {
                Confidence::Medium
            },
        );
        f.name = format!("Suspicious Program Executed Recently: {}", exe);
        f.why_flagged = format!(
            "Prefetch records that '{}' ran. Last run: {}. Run count: {}. Name keywords: {}. On disk now: {}.",
            exe,
            info.last_run_times.first().cloned().unwrap_or_else(|| "unknown".into()),
            info.run_count.map(|c| c.to_string()).unwrap_or_else(|| "unknown".into()),
            hits.join(", "),
            match still_on_disk {
                Some(true) => format!("yes ({})", bam_path.clone().unwrap_or_default()),
                Some(false) => format!("no (BAM path {} no longer exists)", bam_path.clone().unwrap_or_default()),
                None => "not determined (no BAM path for this name)".into(),
            }
        );
        f.explanation = format!("Warning with {} confidence: an execution record exists for a program whose name contains cheat-related keywords. Execution records do not show what the program did.", if legit { "low" } else { "medium" });
        f.file_path = bam_path.clone();
        f.first_seen = info.last_run_times.last().cloned();
        f.last_seen = info.last_run_times.first().cloned();
        f.evidence.push(ev(
            "prefetch",
            "Prefetch entry",
            path.to_string_lossy().to_string(),
            prefetch_dir.to_string_lossy().to_string(),
        ));
        f.evidence.push(ev(
            "prefetch",
            "Executable",
            format!(
                "{} (version {}, hash {})",
                exe, info.version, info.prefetch_hash
            ),
            path.to_string_lossy().to_string(),
        ));
        for t in info.last_run_times.iter().take(8) {
            f.evidence
                .push(ev("time", "Last run", t.clone(), "Prefetch FILETIME"));
        }
        if let Some(c) = info.run_count {
            f.evidence.push(ev(
                "count",
                "Run count",
                c.to_string(),
                "Prefetch file information",
            ));
        }
        f.evidence.push(ev(
            "heuristic",
            "Name keywords",
            hits.join(", "),
            "executable name analysis",
        ));
        if let Some(p) = &bam_path {
            f.evidence.push(ev(
                "execution",
                "BAM record",
                format!("{} (on disk now: {:?})", p, still_on_disk),
                "BAM registry",
            ));
        }
        f.tags.push("execution-history".into());
        suspicious_findings.push(with_legit_note(f, &exe));
    }

    // Prefetch entries holding the Windows directory only (skip for the informational sample).
    let mut info_f = mk(
        "INFO-PREFETCH-EXECUTION",
        Severity::Information,
        Confidence::High,
    );
    info_f.why_flagged = format!(
        "{} Prefetch entries parsed from {}{}.",
        parsed,
        prefetch_dir.display(),
        if failed > 0 {
            format!(" ({} unreadable or unsupported)", failed)
        } else {
            String::new()
        }
    );
    info_f.explanation = "Information only: Prefetch is a record of recently executed programs. It can be disabled or cleaned, and SSDs may keep fewer entries.".into();
    info_f.evidence.push(ev(
        "count",
        "Parsed entries",
        parsed.to_string(),
        prefetch_dir.to_string_lossy().to_string(),
    ));
    if failed > 0 {
        info_f.evidence.push(ev(
            "count",
            "Unreadable entries",
            failed.to_string(),
            prefetch_dir.to_string_lossy().to_string(),
        ));
    }
    recent.sort_by(|a, b| b.1.cmp(&a.1));
    for (exe, t, count) in recent.iter().take(10) {
        info_f.evidence.push(ev(
            "prefetch",
            exe.clone(),
            format!(
                "last run {} | run count {}",
                t,
                count
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "unknown".into())
            ),
            "Prefetch",
        ));
    }
    ctx.push(info_f);
    for f in suspicious_findings {
        ctx.push(f);
    }
    if failed > 0 && parsed == 0 {
        ctx.issue(CollectionIssue::degraded(
            "prefetch",
            &prefetch_dir.to_string_lossy(),
            format!(
                "{} Prefetch files could not be parsed (newer format or access denied).",
                failed
            ),
            false,
        ));
    }
    let _ = root;
}

/// BAM: disabled service, empty history (possible cleaning) and suspicious executions.
pub fn run_bam(ctx: &mut ScanCtx) {
    ctx.start_phase("bam", "Reading Background Activity Moderator records");
    let bam = collect_bam();
    if bam.service_start == Some(4) {
        let mut f = mk("W-BAM-DISABLED", Severity::Warning, Confidence::High);
        f.why_flagged = "The Background Activity Moderator service (bam/dam) Start value is 4 (disabled), so Windows stops recording executed programs.".into();
        f.evidence.push(ev(
            "service",
            "bam/dam Start",
            "4 (disabled)",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam",
        ));
        ctx.push(f);
    } else if bam.key_present && bam.entries.is_empty() {
        let mut f = mk("W-BAM-EMPTY", Severity::Warning, Confidence::Low);
        f.why_flagged = format!("BAM registry keys exist ({}), but no execution records were found while the service is not disabled.", bam.sources.join("; "));
        f.explanation = "Warning with low confidence: BAM history can be empty on a new user profile or after a clean-up tool. It is listed because wiping BAM is a known anti-forensic step.".into();
        f.evidence.push(ev(
            "registry",
            "BAM roots",
            if bam.sources.is_empty() {
                "none".into()
            } else {
                bam.sources.join("; ")
            },
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam",
        ));
        ctx.push(f);
    }
    ctx.advance(
        "BAM state checked",
        &format!("{} records", bam.entries.len()),
    );

    let mut suspicious = 0usize;
    let mut info_items: Vec<String> = Vec::new();
    for e in &bam.entries {
        let name = crate::ctx::base_name(&e.path);
        if info_items.len() < 10 {
            info_items.push(format!(
                "{} (last run {})",
                e.path,
                e.last_run.clone().unwrap_or_else(|| "unknown".into())
            ));
        }
        let hits = name_hits(&name);
        if hits.is_empty() || suspicious >= 20 {
            continue;
        }
        let legit = lookup_name(&name).is_some();
        if ctx.has_finding("W-EXECUTED-SUSPICIOUS-FILE", &name.to_ascii_lowercase()) {
            continue;
        }
        suspicious += 1;
        let exists = Path::new(&e.path).is_file();
        let mut f = mk(
            "W-EXECUTED-SUSPICIOUS-FILE",
            Severity::Warning,
            if legit {
                Confidence::Low
            } else {
                Confidence::Medium
            },
        );
        f.name = format!("Suspicious Program Executed Recently: {}", name);
        f.why_flagged = format!(
            "BAM records that '{}' ran (last run: {}). Name keywords: {}. The file is {} on disk now.",
            e.path,
            e.last_run.clone().unwrap_or_else(|| "unknown".into()),
            hits.join(", "),
            if exists { "still" } else { "no longer" }
        );
        f.explanation = format!("Warning with {} confidence: BAM is a Windows record of executed programs. The file name contains cheat-related keywords; the record does not show what the program did.", if legit { "low" } else { "medium" });
        f.file_path = Some(e.path.clone());
        f.last_seen = e.last_run.clone();
        f.evidence.push(ev(
            "bam",
            "Execution record",
            format!(
                "{} (last run {})",
                e.path,
                e.last_run.clone().unwrap_or_else(|| "unknown".into())
            ),
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
        ));
        f.evidence.push(ev(
            "heuristic",
            "Name keywords",
            hits.join(", "),
            "executable name analysis",
        ));
        f.evidence
            .push(ev("path", "On disk now", exists.to_string(), "filesystem"));
        f.tags.push("execution-history".into());
        ctx.push(with_legit_note(f, &name));
    }

    if !bam.entries.is_empty() {
        let mut f = mk(
            "INFO-BAM-EXECUTION",
            Severity::Information,
            Confidence::High,
        );
        f.why_flagged = format!(
            "{} BAM execution records read from {}.",
            bam.entries.len(),
            if bam.sources.is_empty() {
                "the registry".to_string()
            } else {
                bam.sources.join("; ")
            }
        );
        f.explanation =
            "Information only: BAM keeps a limited list of recently executed programs per user."
                .into();
        for item in &info_items {
            f.evidence
                .push(ev("bam", "Recent execution", item.clone(), "BAM registry"));
        }
        ctx.push(f);
    }
    if !bam.key_present {
        ctx.issue(CollectionIssue::unavailable(
            "bam",
            "BAM registry keys",
            "BAM/DAM registry keys were not found on this Windows build.",
        ));
    }
}

/// Amcache: inventory summary and suspicious names recorded by Application Compatibility.
pub fn run_amcache(ctx: &mut ScanCtx) {
    ctx.start_phase("amcache", "Reading Amcache application inventory");
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let path = PathBuf::from(root).join("AppCompat\\Programs\\Amcache.hve");
    if !path.is_file() {
        ctx.issue(CollectionIssue::unavailable(
            "amcache",
            &path.to_string_lossy(),
            "Amcache.hve was not found on this system.",
        ));
        ctx.advance("Amcache hive missing", "unavailable");
        return;
    }
    ctx.advance("Opening Amcache.hve", "Amcache.hve");
    let inventory = match darkac_forensics::amcache::Hive::read_file(&path, 512 * 1024 * 1024) {
        Ok(hive) => darkac_forensics::amcache::parse_amcache(&hive),
        Err(e) => {
            ctx.issue(CollectionIssue::degraded(
                "amcache",
                &path.to_string_lossy(),
                format!("Amcache could not be read: {}", e),
                true,
            ));
            ctx.advance("Amcache unreadable", "access denied");
            return;
        }
    };
    ctx.advance(
        "Amcache parsed",
        &format!("{} file entries", inventory.file_entries.len()),
    );

    let mut f = mk(
        "INFO-AMCACHE-INVENTORY",
        Severity::Information,
        Confidence::High,
    );
    f.why_flagged = format!(
        "Amcache inventory: {} file entries and {} application records. {}",
        inventory.file_entries.len(),
        inventory.application_names.len(),
        inventory.note
    );
    f.explanation = "Information only: Amcache is Windows' application compatibility inventory. FileId values are SHA-1 hashes of inventoried files.".into();
    f.evidence.push(ev(
        "count",
        "File entries",
        inventory.file_entries.len().to_string(),
        path.to_string_lossy().to_string(),
    ));
    f.evidence.push(ev(
        "count",
        "Applications",
        inventory.application_names.len().to_string(),
        path.to_string_lossy().to_string(),
    ));
    if !inventory.note.is_empty() {
        f.evidence.push(ev(
            "note",
            "Parser note",
            inventory.note.clone(),
            "Amcache parser",
        ));
    }
    for e in inventory.file_entries.iter().take(8) {
        let p = e.path.clone().unwrap_or_else(|| e.key_name.clone());
        let id = e
            .sha1
            .clone()
            .map(|s| format!(" (SHA-1 {})", s))
            .unwrap_or_default();
        f.evidence.push(ev(
            "amcache",
            "Inventoried file",
            format!("{}{}", p, id),
            path.to_string_lossy().to_string(),
        ));
    }
    ctx.push(f);

    // Suspicious names recorded by Amcache (file may no longer exist).
    let mut count = 0usize;
    for e in &inventory.file_entries {
        if count >= 15 {
            break;
        }
        let Some(p) = &e.path else { continue };
        let name = crate::ctx::base_name(p);
        let hits = name_hits(&name);
        if hits.is_empty() || lookup_name(&name).is_some() {
            continue;
        }
        count += 1;
        let exists = Path::new(p).is_file();
        let mut f = mk("W-SUSPICIOUS-FILENAME", Severity::Warning, Confidence::Low);
        f.name = format!("Suspicious Name In Amcache Inventory: {}", name);
        f.why_flagged = format!(
            "Amcache inventoried '{}' (name keywords: {}). The file is {} on disk now.{}",
            p,
            hits.join(", "),
            if exists { "still" } else { "no longer" },
            e.sha1
                .as_ref()
                .map(|s| format!(" Recorded SHA-1: {}.", s))
                .unwrap_or_default()
        );
        f.explanation = "Warning with low confidence: Amcache remembers files that existed or ran on this PC even after deletion. A suspicious name alone is weak evidence; the file is not present now or its name is only suggestive.".into();
        f.file_path = Some(p.clone());
        f.evidence.push(ev(
            "amcache",
            "Inventory entry",
            p.clone(),
            path.to_string_lossy().to_string(),
        ));
        if let Some(s) = &e.sha1 {
            f.evidence.push(ev(
                "hash",
                "Amcache SHA-1 (FileId)",
                s.clone(),
                path.to_string_lossy().to_string(),
            ));
        }
        f.evidence.push(ev(
            "heuristic",
            "Name keywords",
            hits.join(", "),
            "inventory file name analysis",
        ));
        f.evidence
            .push(ev("path", "On disk now", exists.to_string(), "filesystem"));
        ctx.push(f);
    }
}

/// USN journal state per fixed volume (read-only query; no modification).
pub fn run_usn(ctx: &mut ScanCtx) {
    ctx.start_phase("usn", "Querying NTFS USN journal state");
    let states = query_usn_journals();
    if states.is_empty() {
        ctx.issue(CollectionIssue::unavailable(
            "usn",
            "volume enumeration",
            "No volumes were returned by FindFirstVolumeW.",
        ));
        ctx.advance("No volumes found", "unavailable");
        return;
    }
    let mut summary = mk(
        "INFO-USN-JOURNAL-STATE",
        Severity::Information,
        Confidence::High,
    );
    summary.why_flagged = format!("USN journal state queried on {} volume(s).", states.len());
    summary.explanation = "Information only: DARK AC reports USN journal state. It does not modify the journal and cannot prove that a journal was deleted or cleared without a baseline.".into();
    let mut unavailable_admin = 0usize;
    let mut unavailable_other = 0usize;
    for s in &states {
        ctx.advance("USN volume", &s.volume);
        if s.available {
            summary.evidence.push(ev(
                "usn",
                "Active journal",
                format!(
                    "{} | journal id {} | first USN {} | next USN {} | max size {} MB | allocation delta {} MB",
                    s.volume,
                    s.journal_id.unwrap_or(0),
                    s.first_usn.unwrap_or(0),
                    s.next_usn.unwrap_or(0),
                    s.maximum_size.unwrap_or(0) / (1024 * 1024),
                    s.allocation_delta.unwrap_or(0) / (1024 * 1024)
                ),
                "FSCTL_QUERY_USN_JOURNAL",
            ));
        } else {
            if s.access_denied {
                unavailable_admin += 1;
            } else {
                unavailable_other += 1;
            }
            let reason = s.error.clone().unwrap_or_else(|| "unknown error".into());
            summary.evidence.push(ev(
                "usn",
                "Unavailable volume",
                format!("{} | {}", s.volume, reason),
                "FSCTL_QUERY_USN_JOURNAL",
            ));
            ctx.issue(CollectionIssue::degraded(
                "usn",
                &s.volume,
                format!("USN journal state unavailable: {}", reason),
                s.access_denied,
            ));
        }
    }
    ctx.push(summary);
    if unavailable_admin > 0 && unavailable_admin == states.len() {
        ctx.limitations.push("USN journal state could not be read because the scan is not elevated. Run DARK AC as administrator to collect it.".into());
    }
    let _ = unavailable_other;
}
