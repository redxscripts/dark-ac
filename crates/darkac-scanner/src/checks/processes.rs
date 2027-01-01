use crate::ctx::{FindingSink, ScanCtx};
use crate::util::{ev, hash_ioc_findings, mk, with_legit_note};
use darkac_core::*;
use darkac_rules::heuristics::name_hits;
use darkac_rules::legitimate::lookup_name;
use darkac_windows::drivers::{driver_file_name, enumerate_drivers};
use darkac_windows::network::TcpConnection;
use darkac_windows::processes::{enumerate_modules, snapshot_modules};
use darkac_windows::signature;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const OVERLAY_WORDS: &[&str] = &["overlay", "streamproof", "stream-proof", "stream proof"];
const DEBUGGER_NAMES: &[&str] = &[
    "x64dbg.exe",
    "x32dbg.exe",
    "ollydbg.exe",
    "windbg.exe",
    "cheatengine-x86_64.exe",
    "cheatengine-i386.exe",
    "processhacker.exe",
    "systeminformer.exe",
    "procexp64.exe",
    "ida64.exe",
    "ida.exe",
];

fn is_under_windows_dir(path: &str) -> bool {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    lower.starts_with("c:\\windows\\")
        || lower.contains("\\windows\\system32\\")
        || lower.contains("\\windows\\syswow64\\")
}

fn overlay_hits(name: &str) -> Vec<String> {
    let lower = name.to_ascii_lowercase();
    OVERLAY_WORDS
        .iter()
        .filter(|w| lower.contains(**w))
        .map(|w| w.to_string())
        .collect()
}

/// Process-level checks: location, signature, suspicious names, debuggers, overlays,
/// loaded modules (DLL injection indicators) and network peers.
pub fn run_processes(ctx: &mut ScanCtx, processes: &[ProcessInfo], tcp: &[TcpConnection]) {
    ctx.start_phase("processes", "Inspecting running processes");
    let mut endpoints: HashMap<u32, Vec<String>> = HashMap::new();
    for c in tcp {
        if c.is_loopback || c.state != "ESTABLISHED" {
            continue;
        }
        let entry = endpoints.entry(c.pid).or_default();
        if entry.len() < 8 {
            entry.push(format!("{} <- {} ({})", c.local, c.remote, c.state));
        }
    }

    let mut flagged_pids: HashSet<u32> = HashSet::new();
    let mut module_errors = 0usize;
    let mut module_denied_examples: Vec<String> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();

    for p in processes {
        ctx.advance(
            &format!("Process {}", p.name),
            &format!("{} (PID {})", p.name, p.pid),
        );
        if p.pid == 0 || p.pid == 4 {
            continue;
        }
        let name = p.name.clone();
        let path = p.path.clone();
        let legit = lookup_name(&name);
        let hits = name_hits(&name);
        let overlays = overlay_hits(&name);
        let sig_valid = p.signature.as_ref().map(|s| s.is_valid()).unwrap_or(false);
        let sig_unsigned = p
            .signature
            .as_ref()
            .map(|s| s.status == "unsigned" || s.status == "invalid")
            .unwrap_or(false);
        let mut local: Vec<Finding> = Vec::new();
        let mut exe_sha: Option<String> = None;

        // 1. Process running from a user-writable location.
        if p.in_user_writable_location && legit.is_none() {
            let conf = if !hits.is_empty() {
                Confidence::High
            } else if sig_valid {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            let mut f = mk("W-EXEC-FROM-USER-DIR", Severity::Warning, conf);
            f.process_id = Some(p.pid);
            f.process_name = Some(name.clone());
            f.file_path = path.clone();
            f.start_or_first(p);
            f.why_flagged = format!(
                "Process '{}' (PID {}) runs from a user-writable location: {}. {}",
                name,
                p.pid,
                path.clone().unwrap_or_else(|| "path unknown".into()),
                if !hits.is_empty() {
                    format!(
                        "The file name contains suspicious keywords: {}.",
                        hits.join(", ")
                    )
                } else if sig_valid {
                    "The file has a valid embedded signature, which lowers suspicion.".to_string()
                } else {
                    "The file has no valid embedded signature.".to_string()
                }
            );
            f.explanation = format!(
                "Warning with {} confidence: legitimate portable apps and some launchers also run from these folders. A valid signature lowers confidence; suspicious name keywords raise it.",
                conf.as_str()
            );
            f.evidence.push(ev(
                "process",
                "Process",
                format!("{} (PID {})", name, p.pid),
                "toolhelp process list",
            ));
            if let Some(path) = &path {
                f.evidence.push(ev(
                    "path",
                    "Image path",
                    path.clone(),
                    "QueryFullProcessImageNameW",
                ));
            }
            if let Some(st) = &p.start_time {
                f.evidence.push(ev(
                    "time",
                    "Process start time",
                    st.clone(),
                    "GetProcessTimes",
                ));
            }
            if let Some(sig) = &p.signature {
                f.evidence.push(ev(
                    "signature",
                    "Embedded signature",
                    format!("{} - {}", sig.status, sig.note),
                    path.clone().unwrap_or_default(),
                ));
            }
            if let Some(parent) = processes.iter().find(|x| x.pid == p.parent_pid) {
                f.evidence.push(ev(
                    "process",
                    "Parent process",
                    format!("{} (PID {})", parent.name, parent.pid),
                    "toolhelp process list",
                ));
            }
            local.push(with_legit_note(f, &name));
        }

        // 2. Unsigned process in a user-writable location (independent rule).
        if p.in_user_writable_location && sig_unsigned && legit.is_none() {
            let conf = if !hits.is_empty() {
                Confidence::High
            } else {
                Confidence::Medium
            };
            let mut f = mk("W-UNSIGNED-PROCESS", Severity::Warning, conf);
            f.process_id = Some(p.pid);
            f.process_name = Some(name.clone());
            f.file_path = path.clone();
            f.why_flagged = format!("Process '{}' runs from a user-writable folder and has no valid embedded Authenticode signature.", name);
            f.evidence.push(ev(
                "process",
                "Process",
                format!("{} (PID {})", name, p.pid),
                "toolhelp process list",
            ));
            if let Some(sig) = &p.signature {
                f.evidence.push(ev(
                    "signature",
                    "Signature status",
                    format!("{} - {}", sig.status, sig.note),
                    path.clone().unwrap_or_default(),
                ));
            }
            local.push(f);
        }

        // 3. Suspicious name on a running process (any location).
        if !hits.is_empty() && legit.is_none() && !p.in_user_writable_location {
            let conf = if sig_valid {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            let mut f = mk("W-SUSPICIOUS-FILENAME", Severity::Warning, conf);
            f.process_id = Some(p.pid);
            f.process_name = Some(name.clone());
            f.file_path = path.clone();
            f.why_flagged = format!(
                "Running process '{}' has a cheat-related keyword in its name: {}.",
                name,
                hits.join(", ")
            );
            f.explanation = format!(
                "Warning with {} confidence: a process name is a weak indicator. {} ",
                conf.as_str(),
                if sig_valid {
                    "The file has a valid embedded signature, so confidence is lowered."
                } else {
                    "The file is not validly signed."
                }
            );
            f.evidence.push(ev(
                "process",
                "Process",
                format!("{} (PID {})", name, p.pid),
                "toolhelp process list",
            ));
            f.evidence.push(ev(
                "heuristic",
                "Name keywords",
                hits.join(", "),
                "process name analysis",
            ));
            if let Some(path) = &path {
                f.evidence.push(ev(
                    "path",
                    "Image path",
                    path.clone(),
                    "QueryFullProcessImageNameW",
                ));
            }
            local.push(f);
        }

        // 4. Debugger / memory tool running.
        let is_debugger = DEBUGGER_NAMES.contains(&name.to_ascii_lowercase().as_str())
            || legit
                .map(|l| l.category == "Debugger" || l.category == "Memory scanner")
                .unwrap_or(false);
        if is_debugger {
            let mut f = mk("W-DEBUGGER-RUNNING", Severity::Warning, Confidence::Low);
            f.process_id = Some(p.pid);
            f.process_name = Some(name.clone());
            f.file_path = path.clone();
            f.why_flagged = format!(
                "Debugging or process-memory tool '{}' (PID {}) is running.",
                name, p.pid
            );
            f.evidence.push(ev(
                "process",
                "Process",
                format!("{} (PID {})", name, p.pid),
                "toolhelp process list",
            ));
            if let Some(path) = &path {
                f.evidence.push(ev(
                    "path",
                    "Image path",
                    path.clone(),
                    "QueryFullProcessImageNameW",
                ));
            }
            local.push(with_legit_note(f, &name));
        }

        // 5. Overlay / stream-proof keyword in a running process name.
        if !overlays.is_empty() {
            let conf = if legit.is_some() {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            let mut f = mk("W-OVERLAY-INDICATOR", Severity::Warning, conf);
            f.process_id = Some(p.pid);
            f.process_name = Some(name.clone());
            f.file_path = path.clone();
            f.why_flagged = format!(
                "Running process '{}' contains overlay/capture-blocking keywords: {}.",
                name,
                overlays.join(", ")
            );
            f.evidence.push(ev(
                "process",
                "Process",
                format!("{} (PID {})", name, p.pid),
                "toolhelp process list",
            ));
            f.evidence.push(ev(
                "heuristic",
                "Name keywords",
                overlays.join(", "),
                "process name analysis",
            ));
            local.push(with_legit_note(f, &name));
        }

        // 6. Loaded modules of third-party processes (DLL injection indicators).
        let third_party = path
            .as_deref()
            .map(|x| !is_under_windows_dir(x))
            .unwrap_or(false);
        if third_party && legit.is_none() {
            let modules_result = match enumerate_modules(p.pid) {
                Ok(m) if !m.is_empty() => Ok(m),
                Ok(_) => Ok(Vec::new()),
                Err(e) => {
                    // Fall back to a toolhelp module snapshot before giving up.
                    let snap = snapshot_modules(p.pid);
                    if snap.is_empty() {
                        Err(e)
                    } else {
                        Ok(snap
                            .into_iter()
                            .map(|(name, path)| ModuleInfo {
                                in_user_writable_location:
                                    darkac_windows::helpers::is_user_writable_path(&path),
                                name,
                                path,
                                size: 0,
                                signature: None,
                            })
                            .collect())
                    }
                }
            };
            match modules_result {
                Ok(modules) => {
                    for m in modules {
                        if lookup_name(&m.name).is_some() {
                            continue; // known legitimate overlay/capture modules
                        }
                        let mhits = name_hits(&m.name);
                        if mhits.is_empty() && !m.in_user_writable_location {
                            continue;
                        }
                        let msig = if m.in_user_writable_location {
                            Some(signature::verify_cached(&m.path))
                        } else {
                            None
                        };
                        if !mhits.is_empty() {
                            let unsigned = msig.as_ref().map(|s| !s.is_valid()).unwrap_or(false);
                            let conf = if unsigned {
                                Confidence::High
                            } else {
                                Confidence::Medium
                            };
                            let mut f = mk("W-SUSPICIOUS-MODULE", Severity::Warning, conf);
                            f.process_id = Some(p.pid);
                            f.process_name = Some(name.clone());
                            f.file_path = Some(m.path.clone());
                            f.why_flagged = format!("Process '{}' (PID {}) has module '{}' loaded with cheat-related name keywords: {}.", name, p.pid, m.name, mhits.join(", "));
                            f.evidence.push(ev(
                                "module",
                                "Loaded module",
                                format!("{} ({})", m.name, m.path),
                                format!("module list of PID {}", p.pid),
                            ));
                            f.evidence.push(ev(
                                "heuristic",
                                "Name keywords",
                                mhits.join(", "),
                                "module name analysis",
                            ));
                            if let Some(sig) = &msig {
                                f.evidence.push(ev(
                                    "signature",
                                    "Module signature",
                                    format!("{} - {}", sig.status, sig.note),
                                    m.path.clone(),
                                ));
                            }
                            local.push(with_legit_note(f, &m.name));
                        } else if m.in_user_writable_location
                            && !p.in_user_writable_location
                            && msig.as_ref().map(|s| !s.is_valid()).unwrap_or(false)
                        {
                            let mut f =
                                mk("W-UNSIGNED-MODULE", Severity::Warning, Confidence::Medium);
                            f.process_id = Some(p.pid);
                            f.process_name = Some(name.clone());
                            f.file_path = Some(m.path.clone());
                            f.why_flagged = format!("Process '{}' (PID {}) has an unsigned module loaded from a user-writable folder: {}.", name, p.pid, m.path);
                            f.evidence.push(ev(
                                "module",
                                "Loaded module",
                                format!("{} ({})", m.name, m.path),
                                format!("module list of PID {}", p.pid),
                            ));
                            if let Some(sig) = &msig {
                                f.evidence.push(ev(
                                    "signature",
                                    "Module signature",
                                    format!("{} - {}", sig.status, sig.note),
                                    m.path.clone(),
                                ));
                            }
                            local.push(f);
                        }
                    }
                }
                Err(e) => {
                    module_errors += 1;
                    if module_denied_examples.len() < 5 {
                        module_denied_examples.push(format!("{} (PID {}): {}", name, p.pid, e));
                    }
                }
            }
        }

        // 7. Network peers for processes that already have a warning or detection.
        let flagged = local.iter().any(|f| f.severity >= Severity::Warning);
        if flagged {
            flagged_pids.insert(p.pid);
            if let Some(eps) = endpoints.get(&p.pid) {
                let mut f = mk(
                    "W-SUSPICIOUS-NETWORK",
                    Severity::Warning,
                    Confidence::Medium,
                );
                f.process_id = Some(p.pid);
                f.process_name = Some(name.clone());
                f.file_path = path.clone();
                f.why_flagged = format!("Process '{}' (PID {}) has a warning-level finding and an established connection to a remote address.", name, p.pid);
                f.explanation = "Warning with medium confidence: the process already has an indicator, and its remote network connection is additional context. Network connections alone are not evidence of cheating.".into();
                for ep in eps {
                    f.evidence.push(ev(
                        "network",
                        "TCP connection",
                        ep.clone(),
                        "GetExtendedTcpTable",
                    ));
                }
                local.push(f);
            }
        }

        // 8. Hash suspicious executables and check hash-based IOC rules.
        if ctx.settings.hash_candidates && flagged {
            if let Some(path) = &path {
                if let Ok(sha) = darkac_forensics::hash_file_sha256(
                    Path::new(path),
                    ctx.settings.max_hash_size_mb * 1024 * 1024,
                ) {
                    exe_sha = Some(sha.clone());
                    let hf = hash_ioc_findings(
                        ctx.rules,
                        &sha,
                        Some(path),
                        "running process executable",
                    );
                    for mut f in hf {
                        f.process_id = Some(p.pid);
                        f.process_name = Some(name.clone());
                        local.push(f);
                    }
                }
            }
        }
        if let Some(sha) = &exe_sha {
            for f in local.iter_mut() {
                if f.file_path == path && f.sha256.is_none() {
                    f.sha256 = Some(sha.clone());
                }
            }
        }

        for f in local {
            findings.push(f);
        }
    }

    if module_errors > 0 {
        ctx.issue(CollectionIssue::degraded(
            "dll_injection",
            "process module lists",
            format!("{} process(es) had unreadable module lists (protected process or access denied), for example: {}.", module_errors, module_denied_examples.join("; ")),
            true,
        ));
    }
    // Dashboard helper: the set of suspicious PIDs is stored as a single hidden tag summary
    // through the findings themselves; nothing else is needed here.
    let _ = flagged_pids;
    for f in findings {
        ctx.push(f);
    }
}

trait ProcessStartExt {
    fn start_or_first(&mut self, p: &ProcessInfo);
}
impl ProcessStartExt for Finding {
    fn start_or_first(&mut self, p: &ProcessInfo) {
        if let Some(t) = &p.start_time {
            self.first_seen = Some(t.clone());
        }
    }
}

/// Driver inventory checks: vulnerable names, user-writable locations, unsigned drivers
/// outside System32, and hash-based IOC rules for suspicious drivers.
pub fn run_drivers(ctx: &mut ScanCtx) {
    ctx.start_phase("drivers", "Inspecting registered kernel drivers");
    let drivers = enumerate_drivers();
    let mut findings: Vec<Finding> = Vec::new();
    let mut vuln_count = 0usize;
    for d in &drivers {
        ctx.advance(&format!("Driver {}", d.service_name), &d.service_name);
        let file_name = driver_file_name(d);
        let is_system32 = d
            .resolved_path
            .as_deref()
            .map(|p| p.to_ascii_lowercase().contains("\\windows\\system32\\"))
            .unwrap_or(false);
        let mut suspicious = false;

        if let Some((vendor, note)) = darkac_rules::drivers::lookup_driver(&file_name) {
            if vuln_count < 40 && !(d.start_type == "disabled" && !d.running) {
                vuln_count += 1;
                suspicious = true;
                let mut f = mk("W-VULNERABLE-DRIVER", Severity::Warning, Confidence::Medium);
                f.name = format!("Known Vulnerable Driver Present: {}", file_name);
                f.file_path = d.resolved_path.clone();
                f.why_flagged = format!(
                    "Driver '{}' (service '{}') is on the public vulnerable-driver list. Vendor/product: {}. {}. Running: {}. Start type: {}. File present on disk: {}.",
                    file_name, d.service_name, vendor, note, d.running, d.start_type, d.file_exists
                );
                f.explanation = "Warning with medium confidence: the match is by file name. These drivers are shipped by legitimate hardware, monitoring and tuning tools and are also abused by cheats, so the driver alone is not proof of cheating.".into();
                f.evidence.push(ev(
                    "driver",
                    "Service",
                    format!("{} ({})", d.service_name, d.display_name),
                    "HKLM\\SYSTEM\\CurrentControlSet\\Services",
                ));
                f.evidence.push(ev(
                    "path",
                    "Image path",
                    d.resolved_path
                        .clone()
                        .unwrap_or_else(|| d.image_path.clone()),
                    "registry ImagePath resolved",
                ));
                f.evidence.push(ev(
                    "state",
                    "State",
                    format!(
                        "running={}, start={}, type={}",
                        d.running, d.start_type, d.driver_type
                    ),
                    "service status / registry",
                ));
                if let Some(sig) = &d.signature {
                    f.evidence.push(ev(
                        "signature",
                        "Embedded signature",
                        format!("{} - {}", sig.status, sig.note),
                        d.resolved_path.clone().unwrap_or_default(),
                    ));
                }
                f.tags.push("legit-explanation".into());
                findings.push(f);
            }
        }

        if d.in_user_writable_location && d.start_type != "disabled" && (d.running || d.file_exists)
        {
            suspicious = true;
            let mut f = mk(
                "W-USER-DIR-DRIVER",
                Severity::Warning,
                if d.running {
                    Confidence::High
                } else {
                    Confidence::Medium
                },
            );
            f.file_path = d.resolved_path.clone();
            f.why_flagged = format!(
                "Driver service '{}' points to a file in a user-writable location: {} (running: {}, start: {}).",
                d.service_name,
                d.resolved_path.clone().unwrap_or_else(|| d.image_path.clone()),
                d.running,
                d.start_type
            );
            f.evidence.push(ev(
                "driver",
                "Service",
                format!("{} ({})", d.service_name, d.display_name),
                "HKLM\\SYSTEM\\CurrentControlSet\\Services",
            ));
            f.evidence.push(ev(
                "path",
                "Image path",
                d.resolved_path
                    .clone()
                    .unwrap_or_else(|| d.image_path.clone()),
                "registry ImagePath resolved",
            ));
            if let Some(sig) = &d.signature {
                f.evidence.push(ev(
                    "signature",
                    "Embedded signature",
                    format!("{} - {}", sig.status, sig.note),
                    d.resolved_path.clone().unwrap_or_default(),
                ));
            }
            findings.push(f);
        }

        let unsigned = d
            .signature
            .as_ref()
            .map(|s| s.status == "unsigned" || s.status == "invalid")
            .unwrap_or(false);
        if (d.running || d.start_type == "boot" || d.start_type == "system")
            && unsigned
            && !is_system32
            && d.file_exists
        {
            suspicious = true;
            let mut f = mk("W-UNSIGNED-DRIVER", Severity::Warning, Confidence::Medium);
            f.file_path = d.resolved_path.clone();
            f.why_flagged = format!("Driver service '{}' loads '{}' from outside System32 and the file has no valid embedded signature.", d.service_name, d.resolved_path.clone().unwrap_or_else(|| d.image_path.clone()));
            f.explanation = "Warning with medium confidence: catalog-signed drivers appear unsigned because only embedded signatures are checked. Verify the driver publisher before drawing a conclusion.".into();
            f.evidence.push(ev(
                "driver",
                "Service",
                format!("{} ({})", d.service_name, d.display_name),
                "HKLM\\SYSTEM\\CurrentControlSet\\Services",
            ));
            f.evidence.push(ev(
                "path",
                "Image path",
                d.resolved_path
                    .clone()
                    .unwrap_or_else(|| d.image_path.clone()),
                "registry ImagePath resolved",
            ));
            if let Some(sig) = &d.signature {
                f.evidence.push(ev(
                    "signature",
                    "Embedded signature",
                    format!("{} - {}", sig.status, sig.note),
                    d.resolved_path.clone().unwrap_or_default(),
                ));
            }
            findings.push(f);
        }

        if suspicious && ctx.settings.hash_candidates {
            if let Some(path) = &d.resolved_path {
                if let Ok(sha) = darkac_forensics::hash_file_sha256(
                    Path::new(path),
                    ctx.settings.max_hash_size_mb * 1024 * 1024,
                ) {
                    let hf = hash_ioc_findings(ctx.rules, &sha, Some(path), "driver file");
                    findings.extend(hf);
                }
            }
        }
    }
    for f in findings {
        ctx.push(f);
    }
}
