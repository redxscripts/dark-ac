use crate::ctx::{command_user_writable_path, first_command_path, FindingSink, LocalSink, ScanCtx};
use crate::util::{ev, mk, with_legit_note};
use chrono::{DateTime, Duration, Utc};
use darkac_core::*;
use darkac_rules::heuristics::{name_hits, obfuscation_reason};
use darkac_rules::legitimate::lookup_name;
use darkac_windows::drivers::{
    resolve_driver_path, service_reg_string, service_reg_u32, service_state,
};
use darkac_windows::events::query_events;
use darkac_windows::helpers::{hklm, reg_enum_subkeys_view, VIEW_64};
use darkac_windows::registry_artifacts::{
    collect_associations, collect_autoruns, collect_com_entries, collect_eventlog_config,
    collect_powershell_info, collect_run_mru, suspicious_script_reason,
};
use darkac_windows::signature;
use darkac_windows::tasks::collect_scheduled_tasks;
use std::path::Path;

pub struct PersistenceData {
    pub autoruns: Vec<AutorunEntry>,
    pub tasks: Vec<ScheduledTaskInfo>,
    pub com: Vec<ComEntryInfo>,
    pub associations: Vec<AssociationInfo>,
    pub powershell: PowerShellInfo,
    pub eventlog_config: Vec<EventLogConfigInfo>,
    pub run_mru: Vec<String>,
}

fn file_evidence(sink_ev: &mut Vec<Evidence>, path: &str) {
    if Path::new(path).is_file() {
        let sig = signature::verify_cached(path);
        sink_ev.push(ev(
            "signature",
            "Embedded signature",
            format!("{} - {}", sig.status, sig.note),
            path.to_string(),
        ));
    } else {
        sink_ev.push(ev(
            "path",
            "Target file",
            format!("{} (file not present on disk)", path),
            path.to_string(),
        ));
    }
}

fn target_exe_from_command(command: &str) -> Option<String> {
    let first = first_command_path(command)?;
    let p = Path::new(&first);
    if p.extension().is_some() || first.contains('\\') {
        Some(first)
    } else {
        None
    }
}

pub fn analyze_autoruns(sink: &mut dyn FindingSink, entries: &[AutorunEntry]) {
    let mut count = 0usize;
    for e in entries {
        if count >= 80 {
            break;
        }
        let cmd = e.command.trim();
        if cmd.is_empty() {
            continue;
        }
        let is_default = e.flags.iter().any(|f| f == "default");
        let disabled = e.flags.iter().any(|f| f.contains("not enabled"));
        match e.kind.as_str() {
            "winlogon" if !is_default => {
                count += 1;
                let mut f = mk("W-WINLOGON-MODIFIED", Severity::Warning, Confidence::High);
                f.why_flagged = format!(
                    "Winlogon value '{}' is '{}' instead of the Windows default.",
                    e.name, cmd
                );
                f.evidence
                    .push(ev("registry", "Location", e.location.clone(), "registry"));
                f.evidence.push(ev(
                    "registry",
                    "Value",
                    format!("{} = {}", e.name, cmd),
                    e.location.clone(),
                ));
                if let Some(t) = target_exe_from_command(cmd) {
                    f.file_path = Some(t.clone());
                    f.evidence.push(ev(
                        "path",
                        "Referenced program",
                        t.clone(),
                        e.location.clone(),
                    ));
                    file_evidence(&mut f.evidence, &t);
                }
                sink.push(f);
            }
            "appinit" if !disabled => {
                count += 1;
                let mut f = mk("W-APPINIT-DLL", Severity::Warning, Confidence::Medium);
                f.why_flagged = format!("AppInit_DLLs is set to '{}'. Windows loads this DLL into most user-mode programs.", cmd);
                f.evidence
                    .push(ev("registry", "Location", e.location.clone(), "registry"));
                f.evidence.push(ev(
                    "registry",
                    "Value",
                    format!("AppInit_DLLs = {}", cmd),
                    e.location.clone(),
                ));
                sink.push(f);
            }
            "ifeo" => {
                count += 1;
                let target = target_exe_from_command(cmd).unwrap_or_else(|| cmd.to_string());
                let user_writable = darkac_windows::helpers::is_user_writable_path(&target);
                let hits = name_hits(&target);
                let (rule, sev, conf) = if user_writable || !hits.is_empty() {
                    ("T-IFEO-HIJACK", Severity::Detection, Confidence::High)
                } else {
                    ("W-IFEO-DEBUGGER", Severity::Warning, Confidence::High)
                };
                let mut f = mk(rule, sev, conf);
                f.file_path = Some(target.clone());
                f.why_flagged = if sev == Severity::Detection {
                    format!("Image File Execution Options for '{}' starts '{}' whenever that program starts; the debugger is in a user-writable location or has a suspicious name.", e.name, target)
                } else {
                    format!("Image File Execution Options for '{}' starts debugger '{}' whenever that program starts.", e.name, target)
                };
                f.evidence.push(ev(
                    "registry",
                    "IFEO entry",
                    format!("{} -> {}", e.name, target),
                    e.location.clone(),
                ));
                file_evidence(&mut f.evidence, &target);
                sink.push(f);
            }
            "run" | "run_once" | "startup_folder" | "winlogon" | "appinit" => {
                let script_reason =
                    suspicious_script_reason(cmd).or_else(|| obfuscation_reason(cmd));
                let user_path = command_user_writable_path(cmd);
                let exe = target_exe_from_command(cmd);
                let exe_hits = exe.as_deref().map(name_hits).unwrap_or_default();
                let name_hits_here = name_hits(&e.name);
                let legit = exe
                    .as_deref()
                    .and_then(|p| Path::new(p).file_name())
                    .map(|n| lookup_name(&n.to_string_lossy()).is_some())
                    .unwrap_or(false)
                    && script_reason.is_none();

                if let Some(reason) = &script_reason {
                    count += 1;
                    let mut f = mk("W-AUTORUN-SCRIPT", Severity::Warning, Confidence::High);
                    f.why_flagged = format!("Autorun '{}' at {} launches a script host or encoded/obfuscated command ({}): {}", e.name, e.location, reason, cmd);
                    f.evidence.push(ev(
                        "registry",
                        "Autorun entry",
                        format!("{} = {}", e.name, cmd),
                        e.location.clone(),
                    ));
                    f.evidence.push(ev(
                        "heuristic",
                        "Command pattern",
                        reason.to_string(),
                        "autorun command analysis",
                    ));
                    if let Some(t) = &exe {
                        f.file_path = Some(t.clone());
                        file_evidence(&mut f.evidence, t);
                    }
                    sink.push(f);
                } else if let Some(user) = &user_path {
                    count += 1;
                    let conf = if !exe_hits.is_empty() || !name_hits_here.is_empty() {
                        Confidence::High
                    } else if legit {
                        Confidence::Low
                    } else {
                        Confidence::Medium
                    };
                    let mut f = mk("W-AUTORUN-USER-DIR", Severity::Warning, conf);
                    f.why_flagged = format!("Autorun '{}' at {} starts a program from a user-writable location: {} (command: {}).", e.name, e.location, user, cmd);
                    f.evidence.push(ev(
                        "registry",
                        "Autorun entry",
                        format!("{} = {}", e.name, cmd),
                        e.location.clone(),
                    ));
                    f.evidence.push(ev(
                        "location",
                        "User-writable path",
                        user.clone(),
                        "autorun command analysis",
                    ));
                    if let Some(t) = &exe {
                        f.file_path = Some(t.clone());
                        file_evidence(&mut f.evidence, t);
                    }
                    if !exe_hits.is_empty() || !name_hits_here.is_empty() {
                        f.evidence.push(ev(
                            "heuristic",
                            "Name keywords",
                            exe_hits
                                .iter()
                                .chain(name_hits_here.iter())
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", "),
                            "autorun name analysis",
                        ));
                    }
                    let display = e.name.clone();
                    sink.push(with_legit_note(f, &display));
                }
                if !legit
                    && (!exe_hits.is_empty() || !name_hits_here.is_empty())
                    && (script_reason.is_none() && user_path.is_none())
                {
                    count += 1;
                    let mut f = mk(
                        "W-SUSPICIOUS-FILENAME",
                        Severity::Warning,
                        Confidence::Medium,
                    );
                    let keywords: Vec<String> = exe_hits
                        .iter()
                        .chain(name_hits_here.iter())
                        .cloned()
                        .collect();
                    f.why_flagged = format!("Autorun entry '{}' at {} references a name containing suspicious keywords: {}.", e.name, e.location, keywords.join(", "));
                    f.evidence.push(ev(
                        "registry",
                        "Autorun entry",
                        format!("{} = {}", e.name, cmd),
                        e.location.clone(),
                    ));
                    f.evidence.push(ev(
                        "heuristic",
                        "Name keywords",
                        keywords.join(", "),
                        "autorun name analysis",
                    ));
                    sink.push(f);
                }
                if e.kind == "startup_folder" && exe_hits.is_empty() && script_reason.is_none() {
                    // Plain files in startup folders are only reported through INFO-AUTORUNS.
                }
            }
            _ => {}
        }
    }
}

pub fn analyze_associations(sink: &mut dyn FindingSink, list: &[AssociationInfo]) {
    let expected = |ext: &str| match ext {
        ".cpl" => "rundll32.exe shell32.dll,Control_RunDLL (or shell32 Control_RunDLL)",
        ".msi" => "msiexec.exe",
        ".reg" => "regedit.exe",
        ".inf" => "notepad.exe",
        _ => "the Windows default",
    };
    for a in list {
        if !a.is_default && !a.command.trim().is_empty() {
            let mut f = mk("T-FILE-ASSOC-HIJACK", Severity::Detection, Confidence::High);
            f.why_flagged = format!(
                "The handler for '{}' files is '{}' and runs '{}' instead of the Windows default ({}).",
                a.extension, a.handler, a.command, expected(&a.extension)
            );
            f.explanation = "Detection with high confidence: a normal-looking .cpl/.msi/.reg/.inf file would launch a different program. Corporate images can change associations deliberately, so confirm with the user.".into();
            f.evidence.push(ev(
                "registry",
                "Extension",
                format!("{} -> {}", a.extension, a.handler),
                format!("HKCR\\{}", a.extension),
            ));
            f.evidence.push(ev(
                "registry",
                "Open command",
                a.command.clone(),
                format!("HKCR\\{}\\shell\\open\\command", a.handler),
            ));
            f.evidence.push(ev(
                "expected",
                "Windows default",
                expected(&a.extension).to_string(),
                "DARK AC built-in knowledge",
            ));
            if let Some(t) = target_exe_from_command(&a.command) {
                f.file_path = Some(t.clone());
                file_evidence(&mut f.evidence, &t);
            }
            sink.push(f);
        }
    }
}

pub fn analyze_com(sink: &mut dyn FindingSink, entries: &[ComEntryInfo]) {
    let mut count = 0usize;
    for c in entries {
        if count >= 40 {
            break;
        }
        if c.shadows_machine_key && c.in_user_writable_location {
            count += 1;
            let mut f = mk("T-COM-HIJACK", Severity::Detection, Confidence::High);
            f.file_path = Some(c.inproc_server.clone());
            f.why_flagged = format!("Per-user COM class {} ({}) shadows a machine-wide CLSID and loads its server from a user-writable location: {}.", c.clsid, if c.name.is_empty() { "unnamed" } else { &c.name }, c.inproc_server);
            f.evidence.push(ev(
                "registry",
                "CLSID",
                c.clsid.clone(),
                format!(
                    "HKCU\\Software\\Classes\\CLSID\\{}\\InprocServer32",
                    c.clsid
                ),
            ));
            f.evidence.push(ev(
                "registry",
                "InprocServer32",
                c.inproc_server.clone(),
                "HKCU\\Software\\Classes",
            ));
            f.evidence.push(ev(
                "registry",
                "Machine-wide CLSID",
                "exists under HKLM\\Software\\Classes\\CLSID",
                "registry comparison",
            ));
            file_evidence(&mut f.evidence, &c.inproc_server);
            sink.push(f);
        } else if c.shadows_machine_key || c.in_user_writable_location {
            count += 1;
            let mut f = mk("W-COM-SHADOW", Severity::Warning, Confidence::Medium);
            f.file_path = Some(c.inproc_server.clone());
            f.why_flagged = format!(
                "Per-user COM class {} ({}) is registered at HKCU{}. Server: {}. Shadows machine CLSID: {}; server in user-writable location: {}.",
                c.clsid,
                if c.name.is_empty() { "unnamed" } else { &c.name },
                if c.shadows_machine_key { " and shadows a machine-wide CLSID" } else { "" },
                c.inproc_server,
                c.shadows_machine_key,
                c.in_user_writable_location
            );
            f.evidence.push(ev(
                "registry",
                "CLSID",
                c.clsid.clone(),
                format!("HKCU\\Software\\Classes\\CLSID\\{}", c.clsid),
            ));
            f.evidence.push(ev(
                "registry",
                "InprocServer32",
                c.inproc_server.clone(),
                "HKCU\\Software\\Classes",
            ));
            sink.push(f);
        }
    }
}

pub fn analyze_tasks(sink: &mut dyn FindingSink, tasks: &[ScheduledTaskInfo]) {
    let mut count = 0usize;
    for t in tasks {
        if count >= 80 {
            break;
        }
        let full = format!("{} {}", t.command.trim(), t.arguments.trim())
            .trim()
            .to_string();
        if full.is_empty() {
            continue;
        }
        let script_reason = suspicious_script_reason(&full).or_else(|| obfuscation_reason(&full));
        let user_path = command_user_writable_path(&full);
        let exe = target_exe_from_command(&t.command);
        let exe_name = exe
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| t.command.clone());
        let exe_lower = exe_name.to_ascii_lowercase();
        let legit = lookup_name(&exe_name).is_some() && script_reason.is_none();
        let keywords: Vec<String> = name_hits(&exe_name)
            .into_iter()
            .chain(name_hits(&t.name))
            .collect();
        let script_host = [
            "powershell",
            "pwsh",
            "cmd.exe",
            "wscript",
            "cscript",
            "mshta",
            "regsvr32",
            "rundll32",
            "bitsadmin",
            "certutil",
        ]
        .iter()
        .any(|h| exe_lower.contains(h));

        if let Some(reason) = &script_reason {
            count += 1;
            let mut f = mk(
                "W-SCHED-TASK-SUSPICIOUS",
                Severity::Warning,
                Confidence::High,
            );
            f.why_flagged = format!(
                "Scheduled task '{}' runs '{}' ({}). Command: {}.",
                t.name, exe_name, reason, full
            );
            f.explanation = "Warning with high confidence: the task command matches a pattern used for hidden execution, defense evasion or downloads. Confirm the task owner before acting.".into();
            f.file_path = Some(t.path.clone());
            f.evidence.push(ev(
                "task",
                "Task",
                format!("{} ({})", t.name, t.path),
                "Task Scheduler store (System32\\Tasks)",
            ));
            f.evidence
                .push(ev("task", "Command", full.clone(), t.path.clone()));
            f.evidence.push(ev(
                "heuristic",
                "Command pattern",
                reason.to_string(),
                "task command analysis",
            ));
            if let Some(u) = &user_path {
                f.evidence.push(ev(
                    "location",
                    "User-writable path",
                    u.clone(),
                    "task command analysis",
                ));
            }
            for flag in &t.flags {
                f.evidence
                    .push(ev("task", "Flag", flag.clone(), t.path.clone()));
            }
            sink.push(f);
        } else if user_path.is_some() {
            count += 1;
            let mut f = mk(
                "W-SCHED-TASK-SUSPICIOUS",
                Severity::Warning,
                if t.hidden {
                    Confidence::High
                } else {
                    Confidence::Medium
                },
            );
            f.why_flagged = format!(
                "Scheduled task '{}' runs '{}' from a user-writable location: {}.",
                t.name,
                exe_name,
                user_path.clone().unwrap_or_default()
            );
            f.file_path = Some(t.path.clone());
            f.evidence.push(ev(
                "task",
                "Task",
                format!("{} ({})", t.name, t.path),
                "Task Scheduler store (System32\\Tasks)",
            ));
            f.evidence
                .push(ev("task", "Command", full.clone(), t.path.clone()));
            f.evidence.push(ev(
                "location",
                "User-writable path",
                user_path.clone().unwrap_or_default(),
                "task command analysis",
            ));
            sink.push(with_legit_note(f, &exe_name));
        } else if !keywords.is_empty() && !legit {
            count += 1;
            let mut f = mk(
                "W-SUSPICIOUS-FILENAME",
                Severity::Warning,
                Confidence::Medium,
            );
            f.why_flagged = format!(
                "Scheduled task '{}' uses a name containing suspicious keywords: {}.",
                t.name,
                keywords.join(", ")
            );
            f.file_path = Some(t.path.clone());
            f.evidence.push(ev(
                "task",
                "Task",
                format!("{} ({})", t.name, t.path),
                "Task Scheduler store (System32\\Tasks)",
            ));
            f.evidence.push(ev(
                "heuristic",
                "Name keywords",
                keywords.join(", "),
                "task name analysis",
            ));
            sink.push(f);
        }

        if t.hidden && (script_reason.is_some() || user_path.is_some() || script_host) && count < 80
        {
            count += 1;
            let mut f = mk("W-SCHED-TASK-HIDDEN", Severity::Warning, Confidence::Medium);
            f.why_flagged = format!("Scheduled task '{}' is hidden and runs '{}'.", t.name, full);
            f.file_path = Some(t.path.clone());
            f.evidence.push(ev(
                "task",
                "Task",
                format!("{} ({})", t.name, t.path),
                "Task Scheduler store (System32\\Tasks)",
            ));
            f.evidence
                .push(ev("task", "Command", full.clone(), t.path.clone()));
            f.evidence
                .push(ev("task", "Hidden", "true", t.path.clone()));
            sink.push(f);
        }
    }
}

pub fn analyze_services(sink: &mut dyn FindingSink) {
    let services_key = "SYSTEM\\CurrentControlSet\\Services";
    let mut count = 0usize;
    for name in reg_enum_subkeys_view(hklm(), services_key, VIEW_64) {
        if count >= 30 {
            break;
        }
        let Some(ty) = service_reg_u32(&name, "Type") else {
            continue;
        };
        if ty & 0x0f == 1 || ty & 0x0f == 2 || ty & 0x30 == 0 {
            continue;
        }
        let Some(image) = service_reg_string(&name, "ImagePath") else {
            continue;
        };
        let Some(resolved) = resolve_driver_path(&image) else {
            continue;
        };
        if !Path::new(&resolved).is_file()
            || !darkac_windows::helpers::is_user_writable_path(&resolved)
        {
            continue;
        }
        count += 1;
        let running = service_state(&name) == Some(4);
        let mut f = mk(
            "W-SERVICE-USER-DIR",
            Severity::Warning,
            if running {
                Confidence::High
            } else {
                Confidence::Medium
            },
        );
        f.file_path = Some(resolved.clone());
        f.why_flagged = format!(
            "Windows service '{}' runs '{}' from a user-writable location (running: {}).",
            name, resolved, running
        );
        f.explanation = "Warning: a service binary in a user-writable folder can be replaced by any user. Some portable and development tools do this legitimately.".into();
        f.evidence.push(ev(
            "service",
            "Service",
            name.clone(),
            format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}", name),
        ));
        f.evidence.push(ev(
            "path",
            "ImagePath",
            format!("{} -> {}", image, resolved),
            "registry ImagePath resolved",
        ));
        f.evidence.push(ev(
            "state",
            "Running",
            running.to_string(),
            "QueryServiceStatusEx",
        ));
        file_evidence(&mut f.evidence, &resolved);
        sink.push(f);
    }
}

pub fn analyze_service_events(sink: &mut dyn FindingSink) {
    match query_events("System", "*[System[(EventID=7045)]]", 40) {
        Ok(events) => {
            let now = Utc::now();
            let mut count = 0usize;
            for evn in events {
                if count >= 15 {
                    break;
                }
                let get = |name: &str| {
                    evn.data
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.clone())
                };
                let service = get("ServiceName").unwrap_or_else(|| "unknown service".into());
                let image = get("ImagePath").unwrap_or_default();
                let start_type = get("StartType").unwrap_or_default();
                let account = get("AccountName").unwrap_or_default();
                let when = evn
                    .time
                    .as_deref()
                    .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
                    .map(|d| d.with_timezone(&Utc));
                let recent = when
                    .map(|w| now.signed_duration_since(w) <= Duration::days(7))
                    .unwrap_or(true);
                if !recent {
                    continue;
                }
                let user_path = command_user_writable_path(&image);
                let keywords = name_hits(&image);
                if user_path.is_none() && keywords.is_empty() {
                    continue; // routine service installs appear in the evidence of nothing; keep noise low
                }
                count += 1;
                let mut f = mk(
                    "W-SERVICE-RECENT-INSTALL",
                    Severity::Warning,
                    if user_path.is_some() {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    },
                );
                f.why_flagged = format!(
                    "The System log records service '{}' installed within the last 7 days ({}). ImagePath: {}. Start type: {}. Account: {}.",
                    service,
                    when.map(|w| w.to_rfc3339()).unwrap_or_else(|| "time unknown".into()),
                    image,
                    start_type,
                    account
                );
                f.file_path = target_exe_from_command(&image);
                f.evidence.push(ev(
                    "event_log",
                    "System event 7045",
                    format!(
                        "ServiceName={}, ImagePath={}, StartType={}, Account={}",
                        service, image, start_type, account
                    ),
                    "Windows Event Log: System",
                ));
                if let Some(w) = when {
                    f.evidence.push(ev(
                        "time",
                        "Installed",
                        w.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                        "event timestamp",
                    ));
                }
                if let Some(u) = user_path {
                    f.evidence
                        .push(ev("location", "User-writable path", u, "event data"));
                }
                sink.push(f);
            }
        }
        Err(e) => sink.issue(CollectionIssue::degraded(
            "services",
            "System event log (7045)",
            format!("Service installation events could not be read: {}", e),
            false,
        )),
    }
}

pub fn analyze_powershell(sink: &mut dyn FindingSink, ps: &PowerShellInfo) {
    if ps.history_exists && !ps.history_suspicious.is_empty() {
        for (i, line) in ps.history_suspicious.iter().take(10).enumerate() {
            let mut f = mk("W-POWERSHELL-HISTORY", Severity::Warning, Confidence::High);
            f.file_path = Some(ps.history_path.clone());
            f.why_flagged = format!(
                "PowerShell history entry {} matches a suspicious command pattern: {}",
                i + 1,
                line
            );
            f.explanation = "Warning with high confidence: the command history contains commands commonly used to hide activity or download code. History can contain commands copied from guides, so confirm what was actually run.".into();
            f.evidence.push(ev(
                "history",
                "History entry",
                line.clone(),
                ps.history_path.clone(),
            ));
            if let Some(m) = &ps.history_modified {
                f.evidence.push(ev(
                    "time",
                    "History file modified",
                    m.clone(),
                    ps.history_path.clone(),
                ));
            }
            f.evidence.push(ev(
                "count",
                "Total history entries",
                ps.history_entries.to_string(),
                ps.history_path.clone(),
            ));
            sink.push(f);
        }
    }
    for prof in &ps.suspicious_profiles {
        let mut f = mk("W-POWERSHELL-PROFILE", Severity::Warning, Confidence::High);
        f.file_path = Some(prof.split(" (").next().unwrap_or(prof).to_string());
        f.why_flagged = format!("PowerShell profile contains suspicious commands: {}", prof);
        f.evidence.push(ev(
            "profile",
            "Profile file",
            prof.clone(),
            "PowerShell profile scan",
        ));
        sink.push(f);
    }
    if ps.script_block_logging == Some(false) {
        let mut f = mk(
            "W-POWERSHELL-LOGGING-OFF",
            Severity::Warning,
            Confidence::Medium,
        );
        f.why_flagged = "Policy EnableScriptBlockLogging is explicitly set to 0, so PowerShell script blocks are not logged.".into();
        f.evidence.push(ev(
            "registry",
            "EnableScriptBlockLogging",
            "0",
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",
        ));
        sink.push(f);
    }
    if let Some(max) = ps.powershell_log_max_size {
        if max > 0 && max < 15_728_640 {
            let conf = if max < 1_048_576 {
                Confidence::Medium
            } else {
                Confidence::Low
            };
            let mut f = mk("W-POWERSHELL-LOG-SHRUNK", Severity::Warning, conf);
            f.why_flagged = format!("The 'Windows PowerShell' event log maximum size is {} bytes ({} MB); the Windows default is 15 MB (15728640 bytes).", max, max / (1024 * 1024));
            f.evidence.push(ev(
                "registry",
                "MaxSize",
                max.to_string(),
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Windows PowerShell",
            ));
            sink.push(f);
        }
    }
}

pub fn analyze_runmru(sink: &mut dyn FindingSink, lines: &[String]) {
    let mut count = 0usize;
    for line in lines {
        if count >= 8 {
            break;
        }
        let cmd = line.split_once(": ").map(|(_, c)| c).unwrap_or(line);
        if let Some(reason) = suspicious_script_reason(cmd).or_else(|| obfuscation_reason(cmd)) {
            count += 1;
            let mut f = mk("W-RUNMRU-SUSPICIOUS", Severity::Warning, Confidence::Medium);
            f.why_flagged = format!(
                "A command typed into the Windows Run box matches a suspicious pattern ({}): {}",
                reason, cmd
            );
            f.evidence.push(ev(
                "registry",
                "RunMRU entry",
                line.clone(),
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
            ));
            sink.push(f);
        }
    }
}

pub fn analyze_eventlog_config(sink: &mut dyn FindingSink, cfg: &[EventLogConfigInfo]) {
    if let Some(state) = service_state("EventLog") {
        if state != 4 {
            let mut f = mk(
                "W-EVENTLOG-SERVICE-STOPPED",
                Severity::Warning,
                Confidence::High,
            );
            f.why_flagged = format!("The Windows Event Log service (EventLog) is not running (state code {}). New events are not recorded.", state);
            f.evidence.push(ev(
                "service",
                "EventLog state",
                state.to_string(),
                "QueryServiceStatusEx",
            ));
            sink.push(f);
        }
    }
    for c in cfg {
        if c.log == "Windows PowerShell" {
            if let Some(max) = c.max_size_bytes {
                if max > 0 && max < 15_728_640 {
                    let conf = if max < 1_048_576 {
                        Confidence::Medium
                    } else {
                        Confidence::Low
                    };
                    let mut f = mk("W-POWERSHELL-LOG-SHRUNK", Severity::Warning, conf);
                    f.why_flagged = format!("The 'Windows PowerShell' event log maximum size is {} bytes, below the Windows default of 15728640 bytes.", max);
                    f.evidence.push(ev(
                        "registry",
                        "MaxSize",
                        max.to_string(),
                        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Windows PowerShell",
                    ));
                    sink.push(f);
                }
            }
        }
    }
}

/// Collect persistence artifacts and run all persistence analyses into the sink.
/// Returns the raw artifacts so live views can display them.
pub fn analyze_all(sink: &mut dyn FindingSink) -> PersistenceData {
    let autoruns = collect_autoruns();
    let associations = collect_associations();
    let com = collect_com_entries();
    let (tasks, task_issues) = collect_scheduled_tasks();
    for i in task_issues {
        sink.issue(i);
    }
    let powershell = collect_powershell_info();
    let eventlog_config = collect_eventlog_config();
    let run_mru = collect_run_mru();

    let mut autorun_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for a in &autoruns {
        *autorun_counts.entry(a.kind.clone()).or_default() += 1;
    }
    let mut summary = mk("INFO-AUTORUNS", Severity::Information, Confidence::High);
    summary.why_flagged = format!(
        "{} autorun entries collected from Run keys, Winlogon, AppInit, startup folders and IFEO.",
        autoruns.len()
    );
    summary.evidence.push(ev(
        "count",
        "Total autoruns",
        autoruns.len().to_string(),
        "registry + startup folders",
    ));
    for (k, v) in &autorun_counts {
        summary.evidence.push(ev(
            "count",
            format!("Autorun kind: {}", k),
            v.to_string(),
            "autorun collector",
        ));
    }
    for a in autoruns
        .iter()
        .filter(|a| a.kind == "run" || a.kind == "run_once" || a.kind == "ifeo")
        .take(15)
    {
        summary.evidence.push(ev(
            "autorun",
            format!("{} ({})", a.name, a.kind),
            a.command.clone(),
            a.location.clone(),
        ));
    }
    sink.push(summary);

    let hidden = tasks.iter().filter(|t| t.hidden).count();
    let mut summary = mk(
        "INFO-SCHEDULED-TASKS",
        Severity::Information,
        Confidence::High,
    );
    summary.why_flagged = format!(
        "{} scheduled task definitions read from System32\\Tasks ({} hidden).",
        tasks.len(),
        hidden
    );
    summary.evidence.push(ev(
        "count",
        "Tasks",
        tasks.len().to_string(),
        "Task Scheduler store",
    ));
    summary.evidence.push(ev(
        "count",
        "Hidden tasks",
        hidden.to_string(),
        "Task Scheduler store",
    ));
    for t in tasks.iter().take(12) {
        summary.evidence.push(ev(
            "task",
            t.name.clone(),
            format!("{} {}", t.command, t.arguments).trim().to_string(),
            t.path.clone(),
        ));
    }
    sink.push(summary);

    analyze_autoruns(sink, &autoruns);
    analyze_associations(sink, &associations);
    analyze_com(sink, &com);
    analyze_tasks(sink, &tasks);
    analyze_services(sink);
    analyze_service_events(sink);
    analyze_powershell(sink, &powershell);
    analyze_runmru(sink, &run_mru);
    analyze_eventlog_config(sink, &eventlog_config);

    PersistenceData {
        autoruns,
        tasks,
        com,
        associations,
        powershell,
        eventlog_config,
        run_mru,
    }
}

pub fn run(ctx: &mut ScanCtx) {
    ctx.start_phase(
        "persistence",
        "Collecting autoruns, tasks, services and PowerShell history",
    );
    let autoruns = collect_autoruns();
    ctx.advance("Autoruns collected", &format!("{} entries", autoruns.len()));
    let associations = collect_associations();
    let com = collect_com_entries();
    ctx.advance("File associations and COM checked", "registry");
    let (tasks, task_issues) = collect_scheduled_tasks();
    for i in task_issues {
        ctx.issue(i);
    }
    ctx.advance("Scheduled tasks parsed", &format!("{} tasks", tasks.len()));
    let powershell = collect_powershell_info();
    let eventlog_config = collect_eventlog_config();
    let run_mru = collect_run_mru();
    ctx.advance("PowerShell history and logging checked", "PSReadLine");

    // Summaries first.
    let mut autorun_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for a in &autoruns {
        *autorun_counts.entry(a.kind.clone()).or_default() += 1;
    }
    let mut summary = mk("INFO-AUTORUNS", Severity::Information, Confidence::High);
    summary.why_flagged = format!(
        "{} autorun entries collected from Run keys, Winlogon, AppInit, startup folders and IFEO.",
        autoruns.len()
    );
    summary.explanation = "Information only: autoruns are listed as context. Entries that match a risk rule produce separate Warning or Detection findings.".into();
    summary.evidence.push(ev(
        "count",
        "Total autoruns",
        autoruns.len().to_string(),
        "registry + startup folders",
    ));
    for (k, v) in &autorun_counts {
        summary.evidence.push(ev(
            "count",
            format!("Autorun kind: {}", k),
            v.to_string(),
            "autorun collector",
        ));
    }
    for a in autoruns
        .iter()
        .filter(|a| a.kind == "run" || a.kind == "run_once" || a.kind == "ifeo")
        .take(15)
    {
        summary.evidence.push(ev(
            "autorun",
            format!("{} ({})", a.name, a.kind),
            a.command.clone(),
            a.location.clone(),
        ));
    }
    ctx.push(summary);

    let hidden = tasks.iter().filter(|t| t.hidden).count();
    let mut summary = mk(
        "INFO-SCHEDULED-TASKS",
        Severity::Information,
        Confidence::High,
    );
    summary.why_flagged = format!(
        "{} scheduled task definitions read from System32\\Tasks ({} hidden).",
        tasks.len(),
        hidden
    );
    summary.explanation = "Information only: hidden is not suspicious by itself (many Windows maintenance tasks are hidden). Suspicious task commands produce separate findings.".into();
    summary.evidence.push(ev(
        "count",
        "Tasks",
        tasks.len().to_string(),
        "Task Scheduler store",
    ));
    summary.evidence.push(ev(
        "count",
        "Hidden tasks",
        hidden.to_string(),
        "Task Scheduler store",
    ));
    for t in tasks.iter().take(12) {
        summary.evidence.push(ev(
            "task",
            t.name.clone(),
            format!("{} {}", t.command, t.arguments).trim().to_string(),
            t.path.clone(),
        ));
    }
    ctx.push(summary);

    // Analyses write into a local sink; results are then pushed into the scan context.
    let mut sink = LocalSink::default();
    analyze_autoruns(&mut sink, &autoruns);
    analyze_associations(&mut sink, &associations);
    analyze_com(&mut sink, &com);
    analyze_tasks(&mut sink, &tasks);
    analyze_services(&mut sink);
    analyze_service_events(&mut sink);
    analyze_powershell(&mut sink, &powershell);
    analyze_runmru(&mut sink, &run_mru);
    analyze_eventlog_config(&mut sink, &eventlog_config);
    let findings = sink.findings;
    let issues = sink.issues;
    for i in issues {
        ctx.issue(i);
    }
    for f in findings {
        ctx.push(f);
    }
    ctx.advance(
        "Persistence checks complete",
        "autoruns, tasks, services, PowerShell",
    );
}

/// Live registry overview for the Registry Analysis page.
pub fn registry_overview() -> RegistryOverview {
    let mut sink = LocalSink::default();
    let data = analyze_all(&mut sink);
    let mut overview = RegistryOverview {
        collected_at: darkac_windows::now_rfc3339(),
        autoruns: data.autoruns,
        scheduled_tasks: data.tasks,
        com_entries: data.com,
        associations: data.associations,
        powershell: data.powershell,
        eventlog_config: data.eventlog_config,
        run_mru: data.run_mru,
        findings: sink.findings,
        issues: sink.issues,
    };
    // Registry page shows the highest-risk items first.
    overview
        .findings
        .sort_by(|a, b| b.severity.cmp(&a.severity).then(a.name.cmp(&b.name)));
    overview
}
