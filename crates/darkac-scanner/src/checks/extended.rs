//! Extended read-only checks: static PE analysis, process lineage/masquerade,
//! trust and persistence configuration, device/network inventory, capture-excluded
//! windows and PowerShell script-block events.
//!
//! All data comes from files already on disk, registry keys, event logs and
//! documented metadata APIs. No process memory is read and no code is executed.

use crate::ctx::{first_command_path, FindingSink, ScanCtx};
use crate::util::{ev, mk, with_legit_note};
use darkac_core::*;
use darkac_rules::heuristics::{extension_of, name_hits};
use darkac_rules::legitimate::lookup_name;
use darkac_windows::events::query_events;
use darkac_windows::extended::{
    collect_app_control_policy, collect_capture_excluded_windows, collect_com_hooks,
    collect_core_binary_checks, collect_device_inventory_with_gpus, collect_known_dlls,
    collect_lsa_config, collect_network_adapters, collect_silent_process_exit,
    collect_time_sync_state, collect_user_root_certificates, is_under_system_dirs, ComHookEntry,
};
use darkac_windows::files::{created_rfc3339, modified_rfc3339};
use darkac_windows::helpers::is_user_writable_path;
use darkac_windows::pe::{parse_pe, PeInfo, MAX_PE_PARSE_BYTES};
use darkac_windows::registry_artifacts::{collect_powershell_info, suspicious_script_reason};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_PE_FILES_PER_SCAN: usize = 300;
const STANDARD_SYSTEM_PROCESSES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "services.exe",
    "winlogon.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "spoolsv.exe",
    "dwm.exe",
    "taskhostw.exe",
    "sihost.exe",
    "ctfmon.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "dllhost.exe",
    "conhost.exe",
    "fontdrvhost.exe",
    "searchindexer.exe",
    "audiodg.exe",
    "wudfhost.exe",
    "sppsvc.exe",
    "msiexec.exe",
    "wuauclt.exe",
    "backgroundtaskhost.exe",
    "runtimebroker.exe",
    "applicationframehost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "securityhealthsystray.exe",
    "securityhealthservice.exe",
];
const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "installutil.exe",
    "msbuild.exe",
];
const DOC_BROWSER_COMM: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "msaccess.exe",
    "mspub.exe",
    "visio.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "iexplore.exe",
    "acrord32.exe",
    "acrobat.exe",
    "foxitpdfreader.exe",
    "discord.exe",
    "teams.exe",
    "ms-teams.exe",
    "slack.exe",
    "telegram.exe",
    "skype.exe",
    "thunderbird.exe",
];
const SERVICE_PARENTS: &[&str] = &[
    "services.exe",
    "svchost.exe",
    "lsass.exe",
    "winlogon.exe",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "spoolsv.exe",
    "taskhostw.exe",
];
const SYSTEM_DLL_NAMES: &[&str] = &[
    "version.dll",
    "winmm.dll",
    "dwmapi.dll",
    "dbghelp.dll",
    "user32.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "advapi32.dll",
    "shell32.dll",
    "ole32.dll",
    "ws2_32.dll",
    "crypt32.dll",
    "gdi32.dll",
    "ntdll.dll",
    "shcore.dll",
    "uxtheme.dll",
    "setupapi.dll",
    "wininet.dll",
    "secur32.dll",
    "netapi32.dll",
    "iphlpapi.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "rpcrt4.dll",
    "bcrypt.dll",
    "ncrypt.dll",
    "propsys.dll",
    "wtsapi32.dll",
    "d3d11.dll",
    "dxgi.dll",
    "xinput1_4.dll",
];

fn system_dir_or_wow64() -> Vec<PathBuf> {
    let root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()));
    vec![root.join("System32"), root.join("SysWOW64")]
}

fn is_expected_system_process_path(process_name: &str, path: &str) -> bool {
    let p = Path::new(path);
    let Some(parent) = p.parent() else {
        return false;
    };
    let parent_lower = parent
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let dirs = system_dir_or_wow64();
    if process_name.eq_ignore_ascii_case("explorer.exe") {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let root_lower = root.replace('/', "\\").to_ascii_lowercase();
        if parent_lower == root_lower {
            return p
                .file_name()
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case("explorer.exe"))
                .unwrap_or(false);
        }
    }
    dirs.iter().any(|d| {
        d.to_string_lossy().replace('/', "\\").to_ascii_lowercase() == parent_lower
            && p.file_name()
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case(process_name))
                .unwrap_or(false)
    })
}

/// Snapshot parent-child lineage classifier. Pure so it can be unit tested.
///
/// `child_path_known` is true when the child image path could be resolved;
/// `child_user_writable` is only meaningful when the path is known.
fn classify_lineage(
    parent_name: &str,
    child_name: &str,
    child_user_writable: bool,
    child_path_known: bool,
    child_legitimate: bool,
) -> Option<(String, Confidence)> {
    let parent_lower = parent_name.to_ascii_lowercase();
    let child_lower = child_name.to_ascii_lowercase();
    let child_is_script = SCRIPT_HOSTS.contains(&child_lower.as_str());
    let parent_is_doc_browser = DOC_BROWSER_COMM.contains(&parent_lower.as_str());
    let parent_is_script = SCRIPT_HOSTS.contains(&parent_lower.as_str());
    let parent_is_service = SERVICE_PARENTS.contains(&parent_lower.as_str());
    let user_writable_path = child_path_known && child_user_writable;

    if parent_is_doc_browser && child_is_script {
        Some((
            format!(
                "{} spawned script host / command interpreter {}",
                parent_name, child_name
            ),
            Confidence::Medium,
        ))
    } else if parent_is_doc_browser && user_writable_path && !child_legitimate {
        Some((
            format!(
                "{} spawned a program from a user-writable location",
                parent_name
            ),
            Confidence::Medium,
        ))
    } else if parent_is_service && user_writable_path && !child_legitimate {
        Some((
            format!(
                "service process {} spawned a user-writable program",
                parent_name
            ),
            Confidence::Medium,
        ))
    } else if parent_is_script && user_writable_path && !child_is_script && !child_legitimate {
        Some((
            format!(
                "script host {} launched a user-writable program",
                parent_name
            ),
            Confidence::Medium,
        ))
    } else {
        None
    }
}

/// Process-snapshot checks: Windows process-name masquerading, parent-child
/// lineage anomalies and privileged processes running from user-writable paths.
/// Parent PIDs and token flags are point-in-time snapshot facts.
pub fn run_process_checks(ctx: &mut ScanCtx, processes: &[ProcessInfo]) {
    let by_pid: HashMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut masquerade = 0usize;
    let mut lineage = 0usize;
    let mut privileged_user = 0usize;

    for p in processes {
        if p.pid == 0 || p.pid == 4 {
            continue;
        }
        let lower_name = p.name.to_ascii_lowercase();
        let legitimate = lookup_name(&p.name).is_some();
        let user_writable = p
            .path
            .as_deref()
            .map(is_user_writable_path)
            .unwrap_or(p.in_user_writable_location);
        if let Some(path) = &p.path {
            let is_standard = STANDARD_SYSTEM_PROCESSES.contains(&lower_name.as_str())
                || lower_name == "explorer.exe";
            let path_file = Path::new(path)
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let path_mismatch = !path_file.is_empty() && path_file != lower_name;
            let wrong_location = is_standard && !is_expected_system_process_path(&p.name, path);
            if (wrong_location || path_mismatch) && masquerade < 30 {
                masquerade += 1;
                // A standard system name in the wrong folder is a strong indicator;
                // a name/image-file difference alone can also come from renaming a
                // running executable, so it stays medium confidence.
                let conf = if wrong_location {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                let mut f = mk("W-PROCESS-MASQUERADE", Severity::Warning, conf);
                f.process_id = Some(p.pid);
                f.process_name = Some(p.name.clone());
                f.file_path = Some(path.clone());
                f.first_seen = p.start_time.clone();
                f.why_flagged = if wrong_location {
                    format!(
                        "Process '{}' (PID {}) uses a standard Windows process name but runs from '{}' instead of System32/SysWOW64.",
                        p.name, p.pid, path
                    )
                } else {
                    format!(
                        "Process entry '{}' (PID {}) does not match the image file name '{}'.",
                        p.name, p.pid, path_file
                    )
                };
                f.explanation = if wrong_location {
                    "Warning with high confidence: Windows keeps these processes in fixed system locations. A matching name in another folder is a masquerading indicator, though path lookup can occasionally resolve unusual installations.".into()
                } else {
                    "Warning with medium confidence: the process name and its image file name differ. This can happen when a running executable is renamed on disk, but it is also used to disguise processes.".into()
                };
                f.evidence.push(ev(
                    "process",
                    "Process",
                    format!("{} (PID {})", p.name, p.pid),
                    "toolhelp process list",
                ));
                f.evidence.push(ev(
                    "path",
                    "Image path",
                    path.clone(),
                    "QueryFullProcessImageNameW",
                ));
                if let Some(sig) = &p.signature {
                    f.evidence.push(ev(
                        "signature",
                        "Embedded signature",
                        format!("{} - {}", sig.status, sig.note),
                        path.clone(),
                    ));
                }
                ctx.push(with_legit_note(f, &p.name));
            }
        }

        // Elevated administrator or LocalSystem process from a user-writable path.
        if (p.is_elevated || p.is_system)
            && user_writable
            && p.path.is_some()
            && !legitimate
            && privileged_user < 25
        {
            privileged_user += 1;
            let conf = if p.is_system {
                Confidence::High
            } else {
                Confidence::Medium
            };
            let mut f = mk("W-PROCESS-ELEVATED-USER-PATH", Severity::Warning, conf);
            f.process_id = Some(p.pid);
            f.process_name = Some(p.name.clone());
            f.file_path = p.path.clone();
            f.first_seen = p.start_time.clone();
            f.why_flagged = format!(
                "Process '{}' (PID {}) runs with {} and its image is in the user-writable location '{}'.",
                p.name,
                p.pid,
                if p.is_system {
                    "a LocalSystem token"
                } else {
                    "an elevated administrator token"
                },
                p.path.as_deref().unwrap_or("")
            );
            f.explanation = "Warning: elevated or SYSTEM processes normally run from protected system or Program Files locations. Installers and some updaters legitimately run from Downloads or Temp, so confirm the program and its signer. Token elevation and user identity are queried read-only and protected processes may be unreadable.".into();
            f.evidence.push(ev(
                "process",
                "Process",
                format!("{} (PID {})", p.name, p.pid),
                "toolhelp process list",
            ));
            f.evidence.push(ev(
                "path",
                "Image path",
                p.path.clone().unwrap_or_default(),
                "QueryFullProcessImageNameW",
            ));
            f.evidence.push(ev(
                "token",
                "Token flags",
                format!("elevated={}, LocalSystem={}", p.is_elevated, p.is_system),
                "OpenProcessToken/GetTokenInformation (read-only)",
            ));
            if let Some(sig) = &p.signature {
                f.evidence.push(ev(
                    "signature",
                    "Embedded signature",
                    format!("{} - {}", sig.status, sig.note),
                    p.path.clone().unwrap_or_default(),
                ));
            }
            ctx.push(with_legit_note(f, &p.name));
        }

        // Parent-child relationships.
        let Some(parent) = by_pid.get(&p.parent_pid) else {
            continue;
        };
        if parent.pid == p.pid || p.parent_pid == 0 {
            continue;
        }
        let Some((reason, conf)) = classify_lineage(
            &parent.name,
            &p.name,
            user_writable,
            p.path.is_some(),
            legitimate,
        ) else {
            continue;
        };
        if lineage >= 25 {
            continue;
        }
        lineage += 1;
        let mut f = mk("W-PROCESS-LINEAGE-ANOMALY", Severity::Warning, conf);
        f.process_id = Some(p.pid);
        f.process_name = Some(p.name.clone());
        f.file_path = p.path.clone();
        f.first_seen = p.start_time.clone();
        f.why_flagged = match &p.path {
            Some(path) if reason.contains("user-writable") => {
                format!("{} (PID {}): image path '{}'.", reason, p.pid, path)
            }
            _ => format!("{} (PID {}).", reason, p.pid),
        };
        f.explanation = format!(
            "Warning with {} confidence: this parent-child combination is commonly abused by document-borne or downloader attacks, but parent PIDs come from a point-in-time snapshot and can be stale if the real parent already exited.",
            conf.as_str()
        );
        f.evidence.push(ev(
            "process",
            "Parent process",
            format!("{} (PID {})", parent.name, parent.pid),
            "toolhelp process list",
        ));
        f.evidence.push(ev(
            "process",
            "Child process",
            format!("{} (PID {})", p.name, p.pid),
            "toolhelp process list",
        ));
        if let Some(path) = &p.path {
            f.evidence.push(ev(
                "path",
                "Child image path",
                path.clone(),
                "QueryFullProcessImageNameW",
            ));
        }
        ctx.push(with_legit_note(f, &p.name));
    }
}

/// PE file analysis used by the file scan and single-file inspection.
#[derive(Default)]
pub struct PeScanOutcome {
    pub findings: Vec<Finding>,
    pub parsed: bool,
    pub skipped_budget: bool,
    pub skipped_size: bool,
}

fn pe_base_finding(rule: &str, conf: Confidence, path: &str, pe: &PeInfo) -> Finding {
    let mut f = mk(rule, Severity::Warning, conf);
    f.file_path = Some(path.to_string());
    if let Ok(meta) = std::fs::metadata(path) {
        f.first_seen = created_rfc3339(&meta);
        f.last_seen = modified_rfc3339(&meta);
    }
    f.evidence.push(ev(
        "path",
        "File",
        path.to_string(),
        "static PE analysis (file bytes only)",
    ));
    f.evidence.push(ev(
        "pe",
        "PE summary",
        format!(
            "machine=0x{:04x}, magic=0x{:x}, sections={}, entry=0x{:x}, subsystem={}, {} bytes",
            pe.machine,
            pe.optional_magic,
            pe.section_count,
            pe.entry_point_rva,
            pe.subsystem,
            pe.file_size
        ),
        "PE header",
    ));
    f.tags.push("static-pe".into());
    f
}

fn pe_executable_extension(ext: &str) -> bool {
    matches!(
        ext,
        "exe" | "dll" | "sys" | "scr" | "cpl" | "ocx" | "com" | "drv" | "efi"
    )
}

/// Parse one executable on disk and return static PE findings. Never executes it.
pub fn analyze_pe_file(path: &Path, budget: &mut usize) -> PeScanOutcome {
    let mut out = PeScanOutcome::default();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let ext = extension_of(&name);
    if !pe_executable_extension(&ext) {
        return out;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return out;
    };
    if !meta.is_file() || meta.len() < 64 {
        return out;
    }
    if meta.len() > MAX_PE_PARSE_BYTES {
        out.skipped_size = true;
        return out;
    }
    if *budget == 0 {
        out.skipped_budget = true;
        return out;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return out;
    };
    *budget -= 1;
    out.parsed = true;
    let pe = parse_pe(&bytes);
    let ps = path.to_string_lossy().to_string();

    if pe.has_mz && !pe.valid_pe {
        let mut f = pe_base_finding("W-PE-STRUCTURE-ANOMALY", Confidence::Medium, &ps, &pe);
        f.why_flagged = format!(
            "File '{}' starts with MZ but its PE header is malformed: {}.",
            name,
            pe.parse_error.as_deref().unwrap_or("unknown parse error")
        );
        f.explanation = "Warning with medium confidence: the file claims to be a Windows executable but its PE header cannot be parsed. Truncated downloads and non-PE files with an executable extension can cause this.".into();
        out.findings.push(f);
        return out;
    }
    if !pe.valid_pe {
        return out;
    }

    if !pe.structure_anomalies.is_empty() {
        let mut f = pe_base_finding("W-PE-STRUCTURE-ANOMALY", Confidence::Medium, &ps, &pe);
        f.why_flagged = format!(
            "PE structure of '{}' has {} anomalies: {}.",
            name,
            pe.structure_anomalies.len(),
            pe.structure_anomalies
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        );
        f.explanation = "Warning with medium confidence: malformed or inconsistent PE headers and sections can indicate packing, tampering or a corrupt file. Legitimate protectors and installers can also produce them.".into();
        for a in pe.structure_anomalies.iter().take(8) {
            f.evidence
                .push(ev("pe_anomaly", "Structure anomaly", a.clone(), ps.clone()));
        }
        out.findings.push(f);
    }

    if !pe.executable_section_anomalies.is_empty() {
        let mut f = pe_base_finding("W-PE-EXECUTABLE-SECTION", Confidence::Medium, &ps, &pe);
        f.why_flagged = format!(
            "Executable section analysis of '{}' found: {}.",
            name,
            pe.executable_section_anomalies.join("; ")
        );
        f.explanation = "Warning with medium confidence: writable-executable or high-entropy code sections are common in packed/protected software, installers and some game modules, but are also used to hide code.".into();
        for s in &pe.sections {
            f.evidence.push(ev(
                "section",
                format!("Section {}", s.name),
                format!(
                    "rva=0x{:x}, vsize=0x{:x}, raw=0x{:x}@{:x}, flags={} {} {}, entropy={:.2}",
                    s.virtual_address,
                    s.virtual_size,
                    s.raw_size,
                    s.raw_pointer,
                    if s.executable() { "E" } else { "-" },
                    if s.writable() { "W" } else { "-" },
                    if s.readable() { "R" } else { "-" },
                    s.entropy
                ),
                ps.clone(),
            ));
        }
        out.findings.push(f);
    }

    if !pe.import_anomalies.is_empty() {
        let high = pe.import_anomalies.iter().any(|a| {
            a.contains("injection") || a.contains("hollowing") || a.contains("remote-thread")
        });
        let mut f = pe_base_finding(
            "W-PE-IMPORT-ANOMALY",
            if high {
                Confidence::High
            } else {
                Confidence::Medium
            },
            &ps,
            &pe,
        );
        f.why_flagged = format!(
            "Import table analysis of '{}' found: {}.",
            name,
            pe.import_anomalies.join("; ")
        );
        f.explanation = "Warning: the import table is malformed or requests process-injection/memory-write API primitives. Debuggers, security tools and some overlay software also import these APIs, so this is an indicator, not proof.".into();
        for a in &pe.import_anomalies {
            f.evidence.push(ev(
                "import_anomaly",
                "Import anomaly",
                a.clone(),
                ps.clone(),
            ));
        }
        if !pe.imported_dlls.is_empty() {
            f.evidence.push(ev(
                "import",
                "Imported DLLs",
                pe.imported_dlls
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                ps.clone(),
            ));
        }
        out.findings.push(f);
    }

    // DLL proxy / forwarding exports.
    let lower_name = name.to_ascii_lowercase();
    let non_system = !is_under_system_dirs(&ps);
    let name_proxy = ext == "dll" && non_system && SYSTEM_DLL_NAMES.contains(&lower_name.as_str());
    let forwarded = non_system && !pe.forwarded_exports.is_empty();
    if name_proxy || forwarded {
        let conf = if name_proxy && (forwarded || is_user_writable_path(&ps)) {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let mut f = pe_base_finding("W-PE-PROXY-DLL", conf, &ps, &pe);
        let mut reasons = Vec::new();
        if name_proxy {
            reasons.push(format!(
                "DLL uses the Windows system DLL name '{}' but lives outside System32/SysWOW64",
                name
            ));
        }
        if forwarded {
            reasons.push(format!(
                "DLL forwards {} export(s): {}",
                pe.forwarded_exports.len(),
                pe.forwarded_exports
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        f.why_flagged = format!("{}: {}.", name, reasons.join("; "));
        f.explanation = "Warning: system-named DLLs outside the Windows directory and forwarding exports are classic DLL-proxy/sideloading indicators. Legitimate applications occasionally ship private copies of system-named DLLs, so verify the signer and the application directory.".into();
        for x in pe.forwarded_exports.iter().take(12) {
            f.evidence
                .push(ev("export", "Forwarded export", x.clone(), ps.clone()));
        }
        if let Some(sig) = signature_if_pe_signed(&ps) {
            f.evidence.push(ev(
                "signature",
                "Embedded signature",
                format!("{} - {}", sig.status, sig.note),
                ps.clone(),
            ));
        }
        out.findings.push(with_legit_note(f, &name));
    }

    if pe.overlay_bytes > 4096 {
        let mut f = pe_base_finding("W-PE-OVERLAY", Confidence::Low, &ps, &pe);
        f.why_flagged = format!(
            "File '{}' has {} bytes of overlay data after its last section (and certificate table).",
            name, pe.overlay_bytes
        );
        f.explanation = "Warning with low confidence: installers, self-extracting archives and custom metadata legitimately append data after the PE image. Unsigned overlays can also carry bundled payloads.".into();
        f.evidence.push(ev(
            "pe",
            "Overlay bytes",
            pe.overlay_bytes.to_string(),
            ps.clone(),
        ));
        out.findings.push(f);
    }

    if let Some(pdb) = &pe.pdb_path {
        if pdb_path_is_user_writable(pdb) {
            let mut f = pe_base_finding("W-PE-DEBUG-PATH", Confidence::Low, &ps, &pe);
            f.why_flagged = format!(
                "CodeView debug record in '{}' points to a user-writable build path: {}",
                name, pdb
            );
            f.explanation = "Warning with low confidence: developer builds often retain PDB paths from user profiles or build folders. This is metadata context only.".into();
            f.evidence
                .push(ev("pe", "PDB path", pdb.clone(), ps.clone()));
            out.findings.push(f);
        }
    }

    out
}

/// True when a CodeView PDB path is an absolute Windows path inside a
/// user-writable folder. Bare relative file names (for example `app.pdb`) do
/// not point anywhere on disk and are not treated as user-writable build paths.
fn pdb_path_is_user_writable(pdb: &str) -> bool {
    let lower = pdb.replace('/', "\\").to_ascii_lowercase();
    if lower.contains("\\users\\") {
        return true;
    }
    let bytes = lower.as_bytes();
    let is_drive_path =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    let is_unc_path = lower.starts_with("\\\\");
    (is_drive_path || is_unc_path) && is_user_writable_path(pdb)
}

fn signature_if_pe_signed(path: &str) -> Option<SignatureInfo> {
    Some(darkac_windows::signature::verify_cached(path))
}

/// Result of a cheap magic-vs-extension check.
pub struct MagicMismatch {
    pub why: String,
    pub header: String,
}

fn magic_label(bytes: &[u8]) -> String {
    if bytes.starts_with(b"MZ") {
        return "MZ/DOS executable".into();
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return "ZIP/Office container".into();
    }
    if bytes.starts_with(b"%PDF") {
        return "PDF document".into();
    }
    if bytes.starts_with(b"{\\rtf") {
        return "RTF document".into();
    }
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return "OLE compound document".into();
    }
    if bytes.starts_with(b"\x7fELF") {
        return "ELF executable".into();
    }
    format!(
        "{} bytes [{}]",
        bytes.len(),
        bytes
            .iter()
            .take(8)
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(" ")
    )
}

/// Detect a file whose leading magic contradicts its extension.
const DISGUISE_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "jpg", "jpeg", "png",
    "gif", "bmp", "webp", "mp3", "mp4", "avi", "mkv", "mov", "zip", "rar", "7z", "tar", "gz",
    "iso", "img", "psd", "json", "xml", "html", "htm", "js", "vbs", "vbe", "ps1", "bat", "cmd",
    "hta", "lnk", "msi",
];

pub fn detect_magic_mismatch(path: &Path, ext: &str, size: u64) -> Option<MagicMismatch> {
    if size == 0 {
        return None;
    }
    let is_exec = pe_executable_extension(ext);
    let disguise_candidate = DISGUISE_EXTENSIONS.contains(&ext);
    if !is_exec && !disguise_candidate {
        return None;
    }
    let mut head = [0u8; 8];
    let mut f = std::fs::File::open(path).ok()?;
    let n = f.read(&mut head).ok()?;
    if n == 0 {
        return None;
    }
    let bytes = &head[..n];
    let mz = bytes.starts_with(b"MZ");
    if is_exec && !mz {
        return Some(MagicMismatch {
            why: format!(
                "file has executable extension .{} but its content does not start with an MZ header",
                ext
            ),
            header: magic_label(bytes),
        });
    }
    if disguise_candidate && mz && size >= 64 {
        return Some(MagicMismatch {
            why: format!(
                "file has .{} extension (document/data/script/archive) but its content is a Windows PE executable",
                ext
            ),
            header: magic_label(bytes),
        });
    }
    // Explicit well-known document magic contradictions are unambiguous and useful.
    let expected: Option<&[u8]> = match ext {
        "pdf" => Some(b"%PDF"),
        "rtf" => Some(b"{\\rtf"),
        "png" => Some(&[0x89, b'P', b'N', b'G']),
        "jpg" | "jpeg" => Some(&[0xFF, 0xD8, 0xFF]),
        "zip" | "docx" | "xlsx" | "pptx" => Some(b"PK"),
        _ => None,
    };
    if let Some(magic) = expected {
        if n >= magic.len() && &bytes[..magic.len()] != magic && !mz {
            // Only flag this when the actual content is another recognizable container,
            // not arbitrary/empty data that could be a corrupt or in-progress download.
            let label = magic_label(bytes);
            let recognizable = label.contains("container")
                || label.contains("document")
                || label.contains("OLE")
                || label.contains("PDF")
                || label.contains("RTF")
                || label.contains("executable");
            if recognizable {
                return Some(MagicMismatch {
                    why: format!(
                        "file has .{} extension but its content signature is '{}'",
                        ext, label
                    ),
                    header: label,
                });
            }
        }
    }
    None
}

fn describe_tri(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "not configured",
    }
}

fn push_info_powershell_logging(ctx: &mut ScanCtx, ps: &PowerShellInfo) {
    let mut f = mk(
        "INFO-POWERSHELL-LOGGING",
        Severity::Information,
        Confidence::High,
    );
    f.why_flagged = "PowerShell logging policy values collected as audit context.".into();
    f.explanation =
        "Information only: records policy configuration, not whether events are being generated."
            .into();
    for (label, value) in [
        (
            "Script Block Logging",
            describe_tri(ps.script_block_logging),
        ),
        ("Module Logging", describe_tri(ps.module_logging)),
        ("Transcription", describe_tri(ps.transcription)),
    ] {
        f.evidence.push(ev(
            "registry",
            label,
            value,
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell",
        ));
    }
    if let Some(max) = ps.powershell_log_max_size {
        f.evidence.push(ev(
            "registry",
            "Windows PowerShell log MaxSize",
            max.to_string(),
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Windows PowerShell",
        ));
    }
    ctx.push(f);
}

/// PowerShell Operational 4104 script block inspection plus logging summary.
pub fn run_powershell_logs(ctx: &mut ScanCtx) {
    let ps = collect_powershell_info();
    push_info_powershell_logging(ctx, &ps);
    match query_events(
        "Microsoft-Windows-PowerShell/Operational",
        "*[System[(EventID=4104)]]",
        80,
    ) {
        Ok(events) => {
            let mut emitted = 0usize;
            let mut seen_blocks: HashSet<String> = HashSet::new();
            for evn in events {
                if emitted >= 15 {
                    break;
                }
                let text = evn
                    .data
                    .iter()
                    .find(|(k, _)| {
                        k.eq_ignore_ascii_case("ScriptBlockText")
                            || k.eq_ignore_ascii_case("ScriptBlock")
                    })
                    .map(|(_, v)| v.clone())
                    .or_else(|| {
                        // Some event renderings expose the script as unnamed data.
                        evn.data
                            .iter()
                            .filter(|(k, _)| k.is_empty() || k.eq_ignore_ascii_case("Data"))
                            .map(|(_, v)| v.clone())
                            .find(|v| v.len() > 8)
                    });
                let Some(text) = text else { continue };
                if !seen_blocks.insert(text.clone()) {
                    continue;
                }
                let mut hits: Vec<String> = Vec::new();
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(reason) = suspicious_script_reason(trimmed) {
                        let short: String = trimmed.chars().take(260).collect();
                        hits.push(format!("[{}] {}", reason, short));
                        if hits.len() >= 3 {
                            break;
                        }
                    }
                }
                if hits.is_empty() {
                    continue;
                }
                emitted += 1;
                let mut f = mk(
                    "W-POWERSHELL-SCRIPTBLOCK",
                    Severity::Warning,
                    Confidence::High,
                );
                f.why_flagged = format!(
                    "PowerShell Operational event 4104 (record {}) contains script block commands matching suspicious patterns: {}",
                    evn.record_id,
                    hits.join("; ")
                );
                f.explanation = "Warning with high confidence: the logged script block uses commands commonly associated with hidden execution, downloads or defense tampering. Script block logging can capture legitimate administration or installer scripts too.".into();
                f.evidence.push(ev(
                    "event_log",
                    "PowerShell event 4104",
                    format!(
                        "record {}, time {}, event {}",
                        evn.record_id,
                        evn.time.clone().unwrap_or_else(|| "unknown".into()),
                        evn.event_id
                    ),
                    "Microsoft-Windows-PowerShell/Operational",
                ));
                for h in &hits {
                    f.evidence.push(ev(
                        "content",
                        "Matched script block line",
                        h.clone(),
                        "PowerShell event 4104",
                    ));
                }
                f.tags.push("powershell".into());
                ctx.push(f);
            }
        }
        Err(e) => {
            ctx.issue(CollectionIssue::degraded(
                "event_logs",
                "PowerShell Operational log (4104)",
                format!(
                    "PowerShell script block events could not be read (log disabled, absent or access denied): {}",
                    e
                ),
                false,
            ));
        }
    }
}

/// Register a free-form COM hook finding under the appropriate rule.
fn push_com_hook(ctx: &mut ScanCtx, hook: &ComHookEntry) {
    if !hook.user_writable && hook.exists {
        return;
    }
    let is_bho = hook.kind == "Browser Helper Object";
    let rule = if is_bho {
        "W-BHO-USER"
    } else {
        "W-SHELL-HOOK-USER"
    };
    let conf = if hook.user_writable {
        Confidence::High
    } else {
        Confidence::Medium
    };
    let mut f = mk(rule, Severity::Warning, conf);
    f.why_flagged = match &hook.server_path {
        Some(p) if hook.user_writable => format!(
            "{} {} resolves to '{}', which is in a user-writable location.",
            hook.kind, hook.clsid, p
        ),
        Some(p) if !hook.exists => format!(
            "{} {} resolves to '{}', but the file is missing.",
            hook.kind, hook.clsid, p
        ),
        Some(p) => format!("{} {} resolves to '{}'.", hook.kind, hook.clsid, p),
        None => format!(
            "{} {} is registered but its InprocServer32 path could not be resolved.",
            hook.kind, hook.clsid
        ),
    };
    f.file_path = hook.server_path.clone();
    f.explanation = "Warning: shell and browser extension hooks run inside Explorer or browser processes. Per-user installation and missing targets are common enough that this stays a Warning; verify the owning application and signer.".into();
    f.evidence.push(ev(
        "registry",
        "Hook registration",
        format!("{} {}", hook.kind, hook.clsid),
        "Explorer shell extension / Browser Helper Objects registry keys",
    ));
    if let Some(p) = &hook.server_path {
        f.evidence
            .push(ev("path", "InprocServer32", p.clone(), p.clone()));
        if Path::new(p).is_file() {
            let sig = darkac_windows::signature::verify_cached(p);
            f.evidence.push(ev(
                "signature",
                "Embedded signature",
                format!("{} - {}", sig.status, sig.note),
                p.clone(),
            ));
        }
    }
    if let Some(name) = hook
        .server_path
        .as_deref()
        .and_then(|p| Path::new(p).file_name())
        .map(|s| s.to_string_lossy().to_string())
    {
        ctx.push(with_legit_note(f, &name));
    } else {
        ctx.push(f);
    }
}

/// System/trust/device/network extended checks. Runs inside the system stage.
pub fn run(ctx: &mut ScanCtx, hardware: &HardwareInfo, processes: &[ProcessInfo]) {
    // 1. Core binary embedded signature checks.
    let core = collect_core_binary_checks();
    let mut valid = 0usize;
    let mut unsigned = 0usize;
    let mut invalid = Vec::new();
    let mut missing = Vec::new();
    let mut unknown = Vec::new();
    for c in &core {
        if !c.exists {
            missing.push(c.clone());
            continue;
        }
        match c.signature.as_ref().map(|s| s.status.as_str()) {
            Some("valid") => valid += 1,
            Some("unsigned") => unsigned += 1,
            Some("invalid") => invalid.push(c.clone()),
            _ => unknown.push(c.clone()),
        }
    }
    {
        let mut f = mk(
            "INFO-SYSTEM-BINARY-INTEGRITY",
            Severity::Information,
            Confidence::High,
        );
        f.why_flagged = format!(
            "Checked {} core Windows binaries: {} embedded-valid, {} catalog-only/unsigned, {} invalid, {} missing, {} unknown.",
            core.len(),
            valid,
            unsigned,
            invalid.len(),
            missing.len(),
            unknown.len()
        );
        f.explanation = "Information only: inbox Windows binaries that rely on catalog signatures report unsigned here because catalog verification is not performed offline. Only invalid/missing results raise a Warning.".into();
        for c in &core {
            let status = if !c.exists {
                "missing".to_string()
            } else {
                c.signature
                    .as_ref()
                    .map(|s| format!("{} - {}", s.status, s.note))
                    .unwrap_or_else(|| "not verified".into())
            };
            f.evidence
                .push(ev("signature", c.name.clone(), status, c.path.clone()));
        }
        ctx.push(f);
    }
    for c in missing.iter().chain(invalid.iter()) {
        let mut f = mk(
            "W-SYSTEM-BINARY-TAMPER",
            Severity::Warning,
            Confidence::High,
        );
        f.file_path = Some(c.path.clone());
        f.why_flagged = if !c.exists {
            format!(
                "Core Windows binary '{}' is missing from System32 ({}).",
                c.name, c.path
            )
        } else {
            let note = c
                .signature
                .as_ref()
                .map(|s| s.note.clone())
                .unwrap_or_default();
            format!(
                "Core Windows binary '{}' has an invalid embedded Authenticode signature: {}.",
                c.name, note
            )
        };
        f.explanation = "Warning with high confidence: core Windows binaries normally carry a valid embedded signature or a catalog signature. An invalid embedded signature or a missing core binary can indicate corruption or tampering.".into();
        f.evidence.push(ev(
            "signature",
            c.name.clone(),
            if c.exists {
                c.signature
                    .as_ref()
                    .map(|s| format!("{} - {}", s.status, s.note))
                    .unwrap_or_else(|| "not verified".into())
            } else {
                "missing".into()
            },
            c.path.clone(),
        ));
        ctx.push(f);
    }
    if !unknown.is_empty() {
        ctx.issue(CollectionIssue::degraded(
            "system",
            "core binary signatures",
            format!(
                "{} core binary signature check(s) returned an unknown status: {}.",
                unknown.len(),
                unknown
                    .iter()
                    .map(|c| c.name.as_str())
                    .take(6)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            false,
        ));
    }
    ctx.advance(
        "Core Windows binaries checked",
        &format!("{} files", core.len()),
    );

    // 2. Application control policy state.
    let ac = collect_app_control_policy();
    {
        let mut f = mk(
            "INFO-APP-CONTROL-POLICY",
            Severity::Information,
            Confidence::Medium,
        );
        let smart = match ac.smart_app_control {
            Some(0) => "off (0)".to_string(),
            Some(1) => "enforcement (1)".to_string(),
            Some(2) => "evaluation (2)".to_string(),
            Some(v) => format!("other ({})", v),
            None => "not readable/not present".to_string(),
        };
        f.why_flagged = format!(
            "AppLocker policy key present: {}; Smart App Control state: {}; DeviceGuard key present: {}.",
            ac.applocker_present, smart, ac.device_guard_present
        );
        f.explanation = "Information only: application-control configuration is read from registry state. It does not prove that a policy was enforced at boot and does not verify policy signatures.".into();
        for d in ac.applocker_details.iter().take(15) {
            f.evidence.push(ev(
                "registry",
                "AppLocker policy",
                d.clone(),
                "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2",
            ));
        }
        for (k, v) in &ac.wdac_values {
            f.evidence.push(ev(
                "registry",
                format!("Code Integrity {}", k),
                v.clone(),
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy",
            ));
        }
        f.evidence.push(ev(
            "registry",
            "Smart App Control",
            smart,
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy",
        ));
        f.evidence.push(ev(
            "registry",
            "DeviceGuard key present",
            ac.device_guard_present.to_string(),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
        ));
        ctx.push(f);
    }

    // 3. Network adapters.
    let adapters = collect_network_adapters();
    let (vpn_count, virt_count, phys_count) = adapters.iter().fold((0, 0, 0), |mut a, x| {
        match x.kind.as_str() {
            "vpn" => a.0 += 1,
            "virtual" => a.1 += 1,
            _ => a.2 += 1,
        }
        a
    });
    {
        let mut f = mk(
            "INFO-NETWORK-ADAPTERS",
            Severity::Information,
            Confidence::High,
        );
        f.why_flagged = format!(
            "{} network adapter(s) registered: {} physical, {} virtual, {} VPN-classified.",
            adapters.len(),
            phys_count,
            virt_count,
            vpn_count
        );
        f.explanation = "Information only: adapter classification is based on description/provider keywords; it does not test live connectivity or packet routing.".into();
        for a in adapters.iter().take(30) {
            f.evidence.push(ev(
                "network_adapter",
                format!("{} ({})", a.description, a.kind),
                format!("name={}; provider={}", a.name, a.provider),
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}",
            ));
        }
        ctx.push(f);
    }
    ctx.advance(
        "Network adapters inventoried",
        &format!("{} adapters", adapters.len()),
    );

    // 4. Device inventory and virtual input devices.
    let devices = collect_device_inventory_with_gpus(hardware.gpus.clone());
    {
        let mut f = mk(
            "INFO-DEVICE-INVENTORY",
            Severity::Information,
            Confidence::High,
        );
        f.why_flagged = format!(
            "Device inventory: {} PCI device(s), {} display adapter(s), {} monitor/display device(s), {} input device(s), {} VM-device match(es), {} Thunderbolt/USB4 indicator(s).",
            devices.pci.len(),
            devices.display_adapters.len(),
            devices.monitors.len(),
            devices.input_devices.len(),
            devices.virtual_machine_devices.len(),
            devices.thunderbolt_services.len()
        );
        f.explanation = "Information only: registry device inventory. PCI IDs and ClassGUID values are validated for format; live device state is not queried.".into();
        for p in devices.pci.iter().take(30) {
            f.evidence.push(ev(
                "pci",
                format!("{} {}", p.vendor_name, p.description),
                format!(
                    "{} {} {} class={} service={}{}",
                    p.instance_id,
                    p.vendor_id,
                    p.device_id,
                    p.class_guid,
                    p.service,
                    if p.subsystem_id.is_empty() {
                        String::new()
                    } else {
                        format!(" subsystem={}", p.subsystem_id)
                    }
                ),
                "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\PCI",
            ));
        }
        for g in &devices.display_adapters {
            f.evidence.push(ev(
                "gpu",
                "Display adapter",
                g.clone(),
                "display adapter class registry key",
            ));
        }
        for m in devices.monitors.iter().take(8) {
            f.evidence.push(ev(
                "display",
                "Monitor/display device",
                m.clone(),
                "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\DISPLAY",
            ));
        }
        for i in devices.input_devices.iter().take(25) {
            f.evidence.push(ev(
                "input_device",
                format!("Input device ({})", i.category),
                format!(
                    "{} :: {}{}",
                    i.instance_id,
                    i.description,
                    if i.virtualized {
                        format!(" [virtualized: {}]", i.reason)
                    } else {
                        String::new()
                    }
                ),
                "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\HID|USB|ROOT",
            ));
        }
        for v in &devices.virtual_machine_devices {
            f.evidence.push(ev(
                "vm_device",
                "Virtual-machine device ID",
                v.clone(),
                "PCI vendor ID",
            ));
        }
        for t in &devices.thunderbolt_services {
            f.evidence.push(ev(
                "thunderbolt",
                "Thunderbolt/USB4 indicator",
                t.clone(),
                "Services registry key / PCI description",
            ));
        }
        ctx.push(f);
    }
    for i in devices
        .input_devices
        .iter()
        .filter(|i| i.virtualized)
        .take(20)
    {
        let mut f = mk("W-VIRTUAL-INPUT-DEVICE", Severity::Warning, Confidence::Low);
        f.why_flagged = format!(
            "Input device '{}' ({}) appears virtual/remote/emulated (matched: {}).",
            i.description, i.instance_id, i.reason
        );
        f.explanation = "Warning with low confidence: virtual machines, Remote Desktop, virtual gamepads and accessibility tools legitimately create virtual input devices. Confirm the device is expected for this system.".into();
        f.evidence.push(ev(
            "input_device",
            "Device instance",
            i.instance_id.clone(),
            "HKLM\\SYSTEM\\CurrentControlSet\\Enum",
        ));
        f.evidence.push(ev(
            "input_device",
            "Description / category",
            format!("{} / {}", i.description, i.category),
            "device instance registry key",
        ));
        f.evidence.push(ev(
            "heuristic",
            "Virtualisation keywords",
            i.reason.clone(),
            "device description analysis",
        ));
        ctx.push(f);
    }
    ctx.advance(
        "Device inventory collected",
        &format!("{} PCI devices", devices.pci.len()),
    );

    // 5. KnownDLLs anomalies.
    let known_dlls = collect_known_dlls();
    let mut kd_emitted = 0usize;
    for k in &known_dlls {
        if k.exists && k.in_system_dir {
            continue;
        }
        if kd_emitted >= 20 {
            break;
        }
        kd_emitted += 1;
        let conf = if !k.in_system_dir {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let mut f = mk("W-KNOWNDLL-ANOMALY", Severity::Warning, conf);
        f.file_path = Some(k.resolved.clone());
        f.why_flagged = format!(
            "KnownDLLs entry '{}' = '{}' resolves to '{}' (exists: {}, inside System32/SysWOW64: {}).",
            k.name, k.value, k.resolved, k.exists, k.in_system_dir
        );
        f.explanation = "Warning: KnownDLLs controls which DLLs Windows loads from the system directory. An entry outside System32/SysWOW64 or a missing target can alter DLL resolution; verify the change before removing it.".into();
        f.evidence.push(ev(
            "registry",
            "KnownDLLs value",
            format!("{} = {}", k.name, k.value),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs",
        ));
        f.evidence.push(ev(
            "path",
            "Resolved path",
            format!("{} (exists={})", k.resolved, k.exists),
            k.resolved.clone(),
        ));
        ctx.push(f);
    }
    ctx.advance(
        "KnownDLLs validated",
        &format!("{} entries", known_dlls.len()),
    );

    // 6. LSA packages.
    let lsa = collect_lsa_config();
    let security_defaults = [
        "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "kerberos", "msv1_0",
        "livessp", "dpapi", "credssp", "digest",
    ];
    let auth_defaults = [
        "msv1_0", "kerberos", "negoexts", "pku2u", "cloudap", "wdigest", "tspkg", "scecli",
        "livessp",
    ];
    let notif_defaults = ["scecli", "rassfm", "wdigest"];
    let mut lsa_emitted = 0usize;
    for pkg in &lsa.packages {
        if lsa_emitted >= 20 {
            break;
        }
        let list_lower = pkg.list.to_ascii_lowercase();
        let name_key = pkg
            .value
            .trim()
            .trim_end_matches(".dll")
            .to_ascii_lowercase();
        let known = if list_lower.contains("notification packages") {
            notif_defaults.contains(&name_key.as_str())
        } else if list_lower.contains("authentication packages") {
            auth_defaults.contains(&name_key.as_str())
        } else {
            security_defaults.contains(&name_key.as_str())
        };
        let (why, conf) = if !pkg.exists {
            (
                format!(
                    "LSA package '{}' in {} resolves to '{}', but the DLL is missing.",
                    pkg.value, pkg.list, pkg.resolved
                ),
                Confidence::High,
            )
        } else if pkg.user_writable {
            (
                format!(
                    "LSA package '{}' in {} resolves to user-writable path '{}'.",
                    pkg.value, pkg.list, pkg.resolved
                ),
                Confidence::High,
            )
        } else if !pkg.in_system_dir {
            (
                format!(
                    "LSA package '{}' in {} lives outside System32/SysWOW64: '{}'.",
                    pkg.value, pkg.list, pkg.resolved
                ),
                Confidence::Medium,
            )
        } else if !known {
            (
                format!(
                    "LSA package '{}' in {} is not a standard Windows package name (third-party package or custom filter).",
                    pkg.value, pkg.list
                ),
                Confidence::Low,
            )
        } else {
            continue;
        };
        lsa_emitted += 1;
        let mut f = mk("W-LSA-PACKAGE-ANOMALY", Severity::Warning, conf);
        f.file_path = Some(pkg.resolved.clone());
        f.why_flagged = why;
        f.explanation = "Warning: LSA packages run inside the Local Security Authority process. EDR, VPN, smart-card and authentication products legitimately register third-party packages, so path/missing-DLL findings are stronger than an unknown package name.".into();
        f.evidence.push(ev(
            "registry",
            "LSA package list",
            format!("{} = {}", pkg.list, pkg.value),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
        ));
        f.evidence.push(ev(
            "path",
            "Resolved DLL",
            format!(
                "{} (exists={}, inside_system_dirs={}, user_writable={})",
                pkg.resolved, pkg.exists, pkg.in_system_dir, pkg.user_writable
            ),
            pkg.resolved.clone(),
        ));
        ctx.push(f);
    }
    for prov in &lsa.security_providers {
        if lsa_emitted >= 20 {
            break;
        }
        let resolved = if prov.contains('\\') || prov.contains('/') {
            prov.clone()
        } else {
            PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()))
                .join("System32")
                .join(prov)
                .to_string_lossy()
                .to_string()
        };
        let exists = Path::new(&resolved).is_file();
        let user_writable = is_user_writable_path(&resolved);
        let in_system = is_under_system_dirs(&resolved);
        if exists && in_system && !user_writable {
            continue;
        }
        lsa_emitted += 1;
        let conf = if user_writable || !exists {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let mut f = mk("W-LSA-PACKAGE-ANOMALY", Severity::Warning, conf);
        f.file_path = Some(resolved.clone());
        f.why_flagged = format!(
            "Security provider '{}' resolves to '{}' (exists={}, inside_system_dirs={}, user_writable={}).",
            prov, resolved, exists, in_system, user_writable
        );
        f.explanation = "Warning: SecurityProviders lists DLLs loaded by the LSA. Missing or user-writable provider paths are stronger indicators than a non-default third-party provider.".into();
        f.evidence.push(ev(
            "registry",
            "SecurityProviders",
            prov.clone(),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders",
        ));
        f.evidence.push(ev(
            "path",
            "Resolved provider",
            resolved.clone(),
            resolved.clone(),
        ));
        ctx.push(f);
    }
    ctx.advance(
        "LSA packages inspected",
        &format!("{} packages", lsa.packages.len()),
    );

    // 7. SilentProcessExit monitors.
    let silent = collect_silent_process_exit();
    for s in &silent {
        let target = first_command_path(&s.monitor_process);
        let user_writable = target
            .as_deref()
            .map(is_user_writable_path)
            .unwrap_or(false);
        let conf = if user_writable {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let mut f = mk("W-SILENT-PROCESS-EXIT", Severity::Warning, conf);
        f.file_path = target.clone();
        f.why_flagged = format!(
            "SilentProcessExit is configured for '{}' with MonitorProcess '{}'{}.",
            s.image,
            s.monitor_process,
            s.reporting_mode
                .map(|m| format!(" (ReportingMode={})", m))
                .unwrap_or_default()
        );
        f.explanation = "Warning: Silent Process Exit can launch a monitor/debugger when a chosen image exits. Debugging and crash-collection tools use it legitimately; a user-writable monitor target is more concerning.".into();
        f.evidence.push(ev(
            "registry",
            "SilentProcessExit image",
            s.image.clone(),
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit",
        ));
        f.evidence.push(ev(
            "command",
            "MonitorProcess",
            s.monitor_process.clone(),
            "SilentProcessExit image subkey",
        ));
        if let Some(t) = &target {
            f.evidence
                .push(ev("path", "Resolved monitor path", t.clone(), t.clone()));
        }
        if let Some(m) = s.reporting_mode {
            f.evidence.push(ev(
                "registry",
                "ReportingMode",
                m.to_string(),
                "SilentProcessExit image subkey",
            ));
        }
        ctx.push(f);
    }

    // 8. Shell hooks, BHOs, icon overlays.
    let hooks = collect_com_hooks();
    for h in &hooks {
        push_com_hook(ctx, h);
    }
    ctx.advance(
        "COM shell hooks inspected",
        &format!("{} hooks", hooks.len()),
    );

    // 9. Per-user root certificates.
    let certs = collect_user_root_certificates();
    if !certs.is_empty() {
        let mut f = mk(
            "W-USER-ROOT-CERTIFICATE",
            Severity::Warning,
            if certs.len() > 4 {
                Confidence::Medium
            } else {
                Confidence::Low
            },
        );
        f.why_flagged = format!(
            "The current user's Root certificate store contains {} certificate(s); a clean Windows profile normally has none.",
            certs.len()
        );
        f.explanation = "Warning: per-user root certificates can be installed by development proxies, privacy tools, enterprise management or malware. DARK AC lists thumbprints without parsing subjects or verifying trust; inspect them in certmgr.msc.".into();
        for t in certs.iter().take(30) {
            f.evidence.push(ev(
                "certificate",
                "Root thumbprint",
                t.clone(),
                "HKCU\\Software\\Microsoft\\SystemCertificates\\Root\\Certificates",
            ));
        }
        if certs.len() > 30 {
            f.evidence.push(ev(
                "count",
                "Additional certificates",
                format!("{} more not listed", certs.len() - 30),
                "HKCU\\Software\\Microsoft\\SystemCertificates\\Root\\Certificates",
            ));
        }
        ctx.push(f);
    }

    // 10. Windows Time service configuration.
    let time = collect_time_sync_state();
    let time_disabled = time.w32time_start == Some(4)
        || time
            .w32time_type
            .as_deref()
            .map(|t| t.eq_ignore_ascii_case("NoSync"))
            .unwrap_or(false)
        || time.enabled == Some(0);
    if time_disabled {
        let mut f = mk("W-TIME-SYNC-DISABLED", Severity::Warning, Confidence::Low);
        f.why_flagged = format!(
            "Time synchronization is disabled or redirected: W32Time Start={}, Parameters\\Type={}, NtpClient Enabled={}.",
            time.w32time_start
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into()),
            time.w32time_type.clone().unwrap_or_else(|| "unknown".into()),
            time.enabled
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into())
        );
        f.explanation = "Warning with low confidence: VMs, domain-joined systems and managed devices often disable or redirect Windows Time. This is contextual for timestamp evidence, not proof of tampering.".into();
        f.evidence.push(ev(
            "service",
            "W32Time Start",
            time.w32time_start
                .map(|v| v.to_string())
                .unwrap_or_else(|| "not readable".into()),
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\W32Time",
        ));
        f.evidence.push(ev(
            "registry",
            "W32Time Parameters\\Type",
            time.w32time_type
                .clone()
                .unwrap_or_else(|| "not readable".into()),
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
        ));
        f.evidence.push(ev(
            "registry",
            "NtpClient Enabled",
            time.enabled
                .map(|v| v.to_string())
                .unwrap_or_else(|| "not readable".into()),
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpClient",
        ));
        ctx.push(f);
    }

    // 11. Capture-excluded windows (metadata only).
    let windows = collect_capture_excluded_windows();
    for w in windows.iter().take(20) {
        let proc = processes.iter().find(|p| p.pid == w.pid);
        let proc_name = proc.map(|p| p.name.clone());
        let proc_path = proc.and_then(|p| p.path.clone());
        let suspicious_name = proc_name
            .as_deref()
            .map(|n| !name_hits(n).is_empty())
            .unwrap_or(false);
        let user_writable = proc.map(|p| p.in_user_writable_location).unwrap_or(false);
        let conf = if suspicious_name || user_writable {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        let mut f = mk("W-CAPTURE-EXCLUDED-WINDOW", Severity::Warning, conf);
        let affinity_name = match w.affinity {
            0x11 => "WDA_EXCLUDEFROMCAPTURE",
            a if a & 0x1 != 0 => "WDA_MONITOR",
            _ => "display affinity",
        };
        f.why_flagged = format!(
            "Visible window '{}' (class '{}', PID {}) is excluded from screen capture via {} (affinity=0x{:x}).",
            if w.title.is_empty() { "(untitled)" } else { &w.title },
            if w.class_name.is_empty() { "?" } else { &w.class_name },
            w.pid,
            affinity_name,
            w.affinity
        );
        f.process_id = Some(w.pid);
        f.process_name = proc_name.clone();
        f.file_path = proc_path.clone();
        f.explanation = format!(
            "Warning with {} confidence: capture exclusion is legitimately used by streaming/recording tools, privacy filters and DRM software, but can also hide an overlay from screen capture. Window metadata only; no screen capture or injection is performed; windows owned by higher-integrity processes may not be readable.",
            conf.as_str()
        );
        f.evidence.push(ev(
            "window",
            "Window title",
            w.title.clone(),
            "EnumWindows/GetWindowTextW",
        ));
        f.evidence.push(ev(
            "window",
            "Window class",
            w.class_name.clone(),
            "GetClassNameW",
        ));
        f.evidence.push(ev(
            "window",
            "Display affinity",
            format!("{} (0x{:x})", affinity_name, w.affinity),
            "GetWindowDisplayAffinity",
        ));
        f.evidence.push(ev(
            "window",
            "Extended styles",
            format!(
                "layered={}, topmost={}, transparent={}",
                w.layered, w.topmost, w.transparent
            ),
            "GetWindowLongW(GWL_EXSTYLE)",
        ));
        if let Some(p) = &proc {
            f.evidence.push(ev(
                "process",
                "Owning process",
                format!("{} (PID {})", p.name, p.pid),
                "toolhelp process list",
            ));
        }
        if let Some(path) = &proc_path {
            f.evidence.push(ev(
                "path",
                "Owning image",
                path.clone(),
                "QueryFullProcessImageNameW",
            ));
        }
        if let Some(name) = &proc_name {
            ctx.push(with_legit_note(f, name));
        } else {
            ctx.push(f);
        }
    }
    ctx.advance(
        "Window capture-exclusion metadata inspected",
        &format!("{} excluded windows", windows.len()),
    );
}

/// Budget helper exposed to the file scan stage.
pub fn pe_file_budget() -> usize {
    MAX_PE_FILES_PER_SCAN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_expected_system_paths() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        assert!(is_expected_system_process_path(
            "svchost.exe",
            &format!("{}\\System32\\svchost.exe", root)
        ));
        assert!(is_expected_system_process_path(
            "svchost.exe",
            &format!("{}\\SysWOW64\\svchost.exe", root)
        ));
        assert!(!is_expected_system_process_path(
            "svchost.exe",
            &format!("{}\\Temp\\svchost.exe", root)
        ));
        assert!(is_expected_system_process_path(
            "explorer.exe",
            &format!("{}\\explorer.exe", root)
        ));
        // explorer.exe also exists in System32 on current Windows builds.
        assert!(is_expected_system_process_path(
            "explorer.exe",
            &format!("{}\\System32\\explorer.exe", root)
        ));
        assert!(!is_expected_system_process_path(
            "explorer.exe",
            &format!("{}\\Temp\\explorer.exe", root)
        ));
        assert!(!is_expected_system_process_path(
            "svchost.exe",
            &format!("{}\\System32\\other.exe", root)
        ));
    }

    #[test]
    fn classifies_lineage_with_and_without_legitimate_child() {
        // Document/browser spawning a script host is reported with medium confidence.
        let (reason, conf) = classify_lineage("winword.exe", "powershell.exe", false, false, false)
            .expect("script host");
        assert!(reason.contains("script host"));
        assert_eq!(conf.as_str(), "medium");

        // A legitimate user-writable application is not reported.
        assert!(classify_lineage("chrome.exe", "Code.exe", true, true, true).is_none());
        // Without a known path the user-writable branch must not trigger.
        assert!(classify_lineage("chrome.exe", "weird.exe", true, false, false).is_none());
        // Non-legitimate user-writable child of a browser is reported.
        let (_, conf) = classify_lineage("msedge.exe", "dropper.exe", true, true, false)
            .expect("browser child");
        assert_eq!(conf.as_str(), "medium");
        // services.exe spawning a user-writable binary.
        assert!(classify_lineage("services.exe", "evil.exe", true, true, false).is_some());
        // Script host launching another script host is not part of this rule.
        assert!(classify_lineage("powershell.exe", "cmd.exe", true, true, false).is_none());
        // Script host launching a legitimate application in AppData is not reported.
        assert!(classify_lineage("cmd.exe", "Code.exe", true, true, true).is_none());
        // Unrelated lineage pairs are clean.
        assert!(classify_lineage("explorer.exe", "notepad.exe", true, true, false).is_none());
    }

    #[test]
    fn debug_pdb_paths_require_an_absolute_user_writable_location() {
        // Bare relative PDB names (common in release builds) are not folder paths.
        assert!(!pdb_path_is_user_writable("darkac-app.pdb"));
        assert!(!pdb_path_is_user_writable("build\\app.pdb"));
        // Absolute build paths inside user-writable folders are reported.
        assert!(pdb_path_is_user_writable("C:\\Users\\dev\\build\\app.pdb"));
        assert!(pdb_path_is_user_writable("D:\\build\\app.pdb"));
        // Windows-owned locations are not reported.
        assert!(!pdb_path_is_user_writable("C:\\Windows\\System32\\app.pdb"));
    }

    #[test]
    fn detects_magic_mismatch_for_disguised_and_plain_files() {
        let dir = std::env::temp_dir().join(format!("darkac-magic-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let pdf_as_exe = dir.join("invoice.exe");
        std::fs::write(&pdf_as_exe, b"%PDF-1.7\n1 0 obj\n").unwrap();
        let m = detect_magic_mismatch(&pdf_as_exe, "exe", 20).expect("pdf as exe");
        assert!(
            m.why.contains("does not start with an MZ header"),
            "{}",
            m.why
        );

        let mz_as_txt = dir.join("notes.txt");
        let mut pe_head = vec![0u8; 128];
        pe_head[0] = b'M';
        pe_head[1] = b'Z';
        std::fs::write(&mz_as_txt, &pe_head).unwrap();
        let m = detect_magic_mismatch(&mz_as_txt, "txt", 128).expect("mz as txt");
        assert!(m.why.contains(".txt"), "{}", m.why);
        assert!(m.header.contains("MZ"));

        let plain = dir.join("readme.txt");
        std::fs::write(&plain, b"just some text\n").unwrap();
        assert!(detect_magic_mismatch(&plain, "txt", 15).is_none());

        let exe_like = dir.join("program.exe");
        std::fs::write(&exe_like, &pe_head).unwrap();
        assert!(detect_magic_mismatch(&exe_like, "exe", 128).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Minimal PE32+ DLL with one readable `.rdata` section (RVA 0x1000, raw 0x200)
    /// that forwards one export from inside its export directory, plus a 5 KB overlay.
    fn synthetic_proxy_dll() -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        d[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        d[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        d[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        d[opt + 24..opt + 32].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
        d[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        d[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        d[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        d[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 240;
        d[sec..sec + 6].copy_from_slice(b".rdata");
        d[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        d[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        d[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        d[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        d[sec + 36..sec + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        let put = |d: &mut Vec<u8>, rva: u32, bytes: &[u8]| {
            let o = 0x200 + (rva as usize - 0x1000);
            d[o..o + bytes.len()].copy_from_slice(bytes);
        };
        // Export directory entry (index 0) at opt+112: RVA 0x1000, size 0x60.
        d[opt + 112..opt + 116].copy_from_slice(&0x1000u32.to_le_bytes());
        d[opt + 116..opt + 120].copy_from_slice(&0x60u32.to_le_bytes());
        // The export directory header occupies RVA 0x1000..0x1028, so the
        // function/name/ordinal tables sit after it.
        put(&mut d, 0x1000 + 24, &1u32.to_le_bytes()); // NumberOfNames
        put(&mut d, 0x1000 + 28, &0x1040u32.to_le_bytes()); // AddressOfFunctions
        put(&mut d, 0x1000 + 32, &0x1044u32.to_le_bytes()); // AddressOfNames
        put(&mut d, 0x1000 + 36, &0x1048u32.to_le_bytes()); // AddressOfNameOrdinals
        put(&mut d, 0x1040, &0x1000u32.to_le_bytes()); // function RVA inside export dir = forwarder
        put(&mut d, 0x1044, &0x1060u32.to_le_bytes()); // name RVA
        put(&mut d, 0x1048, &0u16.to_le_bytes()); // ordinal index
        put(&mut d, 0x1000, b"KERNEL32.Sleep\0"); // forwarder string
        put(&mut d, 0x1060, b"ForwardedFunc\0"); // exported name
        d.extend(std::iter::repeat_n(0xAAu8, 5000)); // overlay after the last section
        d
    }

    #[test]
    fn analyze_pe_file_flags_proxy_dll_and_overlay_with_budget() {
        let dir = std::env::temp_dir().join(format!("darkac-pe-scan-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        // A system-DLL name outside System32 is a proxy-DLL indicator; the
        // forwarded export and 5 KB overlay are reported by static PE rules.
        let path = dir.join("version.dll");
        std::fs::write(&path, synthetic_proxy_dll()).unwrap();

        let mut budget = 10usize;
        let out = analyze_pe_file(&path, &mut budget);
        assert!(out.parsed);
        assert_eq!(budget, 9);
        let ids: Vec<&str> = out
            .findings
            .iter()
            .filter_map(|f| f.rule_id.as_deref())
            .collect();
        assert!(ids.contains(&"W-PE-PROXY-DLL"), "{ids:?}");
        assert!(ids.contains(&"W-PE-OVERLAY"), "{ids:?}");
        let anomalies: Vec<&str> = out
            .findings
            .iter()
            .filter(|f| f.rule_id.as_deref() == Some("W-PE-STRUCTURE-ANOMALY"))
            .map(|f| f.why_flagged.as_str())
            .collect();
        assert!(anomalies.is_empty(), "{anomalies:?}");
        let proxy = out
            .findings
            .iter()
            .find(|f| f.rule_id.as_deref() == Some("W-PE-PROXY-DLL"))
            .expect("proxy finding");
        assert_eq!(proxy.confidence, Confidence::High);
        assert!(
            proxy.why_flagged.contains("forwards 1 export"),
            "{}",
            proxy.why_flagged
        );

        // Exhausted budget skips parsing without consuming more budget.
        let mut zero = 0usize;
        let skipped = analyze_pe_file(&path, &mut zero);
        assert!(skipped.skipped_budget);
        assert!(!skipped.parsed);
        assert!(skipped.findings.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
