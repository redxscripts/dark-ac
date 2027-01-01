//! DARK AC Tauri backend: state, commands, dashboard aggregation and event emission.
//! All detection decisions, scoring, persistence and exports happen in Rust.

mod monitor;

use chrono::{Duration as ChronoDuration, Utc};
use darkac_core::*;
use darkac_games::{adapter_by_id, all_adapters, GameContext};
use darkac_rules::RuleSet;
use darkac_storage::Store;
use monitor::MonitorShared;
use serde::Serialize;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tauri::{AppHandle, Emitter, Manager, State};

/// Self-protection report returned by `get_self_integrity` and `--self-check`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfIntegrity {
    pub ok: bool,
    pub file_ok: bool,
    pub memory_text_ok: bool,
    pub rules_ok: bool,
    pub debugger_attached: bool,
    pub guarded: bool,
    pub details: Vec<String>,
}

/// Layered self-integrity verification of the running DARK AC executable:
/// on-disk keyed digest over the embedded guard slot, in-memory `.text` versus
/// disk `.text`, debugger indicators, and built-in rule/catalogue invariants.
pub fn self_integrity_report() -> SelfIntegrity {
    let rep = darkac_windows::selfguard::verify();
    let catalogue = darkac_rules::catalogue();
    let rules_ok = darkac_rules::ruleset::BUILTIN_RULES.len() == 111
        && catalogue.totals.items == 760
        && catalogue.totals.families == 20
        && catalogue.totals.mapped_rules == 111;
    let mut details = rep.details;
    if !rules_ok {
        details.push("built-in rule or catalogue invariants failed".into());
    }
    SelfIntegrity {
        ok: rep.file_ok && rep.memory_text_ok && rules_ok,
        file_ok: rep.file_ok,
        memory_text_ok: rep.memory_text_ok,
        rules_ok,
        debugger_attached: rep.debugger_attached,
        guarded: rep.guarded,
        details,
    }
}

/// Append self-protection findings to a freshly produced scan result and
/// recompute its statistics/integrity score when anything was added.
fn apply_self_protection(result: &mut ScanResult) {
    let integrity = self_integrity_report();
    let mut added = false;
    if !integrity.ok {
        if let Some(mut f) = darkac_rules::builtin_finding_with(
            "T-SELF-INTEGRITY-FAILURE",
            Severity::Detection,
            Confidence::Confirmed,
        ) {
            f.why_flagged = format!(
                "DARK AC self-integrity verification failed before this scan was saved: {}.",
                if integrity.details.is_empty() {
                    "unknown mismatch".to_string()
                } else {
                    integrity.details.join("; ")
                }
            );
            f.explanation = "Detection with confirmed confidence: the executable was modified on disk, its in-memory code section was patched, or built-in rule/catalogue invariants failed. Treat every finding produced by this build as untrusted.".into();
            f.evidence_source = "DARK AC self-integrity guard".into();
            f.evidence.push(Evidence::new(
                "self_integrity",
                "Self-integrity check",
                format!(
                    "file_ok={}, memory_text_ok={}, rules_ok={}, guarded={}, details={}",
                    integrity.file_ok,
                    integrity.memory_text_ok,
                    integrity.rules_ok,
                    integrity.guarded,
                    integrity.details.join("; ")
                ),
                "DARK AC selfguard (keyed on-disk digest + in-memory .text compare)",
            ));
            result.findings.push(f);
            added = true;
        }
    }
    if integrity.debugger_attached {
        if let Some(mut f) = darkac_rules::builtin_finding_with(
            "W-SELF-DEBUGGER-ATTACHED",
            Severity::Warning,
            Confidence::Medium,
        ) {
            f.why_flagged = "A debugger is attached to the DARK AC process (IsDebuggerPresent or CheckRemoteDebuggerPresent reported true).".into();
            f.explanation = "Warning with medium confidence: a debugger can alter or observe scan behaviour. This is expected during development and troubleshooting; close the debugger before relying on results.".into();
            f.evidence_source = "DARK AC self-integrity guard".into();
            f.evidence.push(Evidence::new(
                "self_integrity",
                "Debugger indicators",
                "IsDebuggerPresent/CheckRemoteDebuggerPresent = true",
                "Win32 debugger APIs on the own process",
            ));
            result.findings.push(f);
            added = true;
        }
    }
    if added {
        result.stats = ScanStats::from_findings(&result.findings);
        result.integrity = darkac_risk::assess(&result.findings);
    }
}

struct ActiveScan {
    id: String,
    cancel: Arc<AtomicBool>,
}

pub struct AppState {
    data_dir: PathBuf,
    baseline_dir: PathBuf,
    store: Arc<Mutex<Store>>,
    scan: Arc<Mutex<Option<ActiveScan>>>,
    packs: RwLock<Vec<darkac_rules::LoadedPack>>,
    monitor: Arc<MonitorShared>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppPaths {
    data_dir: String,
    baseline_dir: String,
    database_path: String,
    log_path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GameCheckResult {
    info: GameAdapterInfo,
    findings: Vec<Finding>,
    notes: Vec<String>,
    issues: Vec<CollectionIssue>,
}

// ------------------------------------------------------------------ logging

fn log_line_path(data_dir: &Path, level: &str, event: &str, detail: &str) {
    let dir = data_dir.join("logs");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let line = serde_json::json!({
        "ts": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "level": level,
        "event": event,
        "detail": detail,
    });
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("dark-ac.log"))
    {
        let _ = writeln!(f, "{}", line);
    }
}

fn log_line(state: &AppState, level: &str, event: &str, detail: &str) {
    log_line_path(&state.data_dir, level, event, detail);
}

// ------------------------------------------------------------------ dashboard

fn sec_item(
    label: &str,
    state: impl Into<String>,
    tone: &str,
    detail: impl Into<String>,
    source: &str,
) -> SecurityStatusItem {
    SecurityStatusItem {
        label: label.into(),
        state: state.into(),
        tone: tone.into(),
        detail: detail.into(),
        source: source.into(),
    }
}

fn tri_state(value: Option<bool>, good_when_true: bool) -> (&'static str, &'static str) {
    // Returns (state text, tone). The label always reflects the actual setting;
    // the tone reflects whether that setting is the secure one. For settings
    // that are bad when enabled (test signing, kernel debugging) "Disabled" is
    // the green state, never "Enabled".
    match value {
        Some(v) => {
            let good = if good_when_true { v } else { !v };
            let label = if v { "Enabled" } else { "Disabled" };
            (label, if good { "ok" } else { "warn" })
        }
        None => ("Unknown", "unknown"),
    }
}

fn build_security_status(p: &SecurityPosture) -> Vec<SecurityStatusItem> {
    let mut out = Vec::new();
    let (s, t) = tri_state(p.secure_boot_enabled, true);
    out.push(sec_item(
        "Secure Boot",
        s,
        t,
        "Read from the UEFI firmware variables (SecureBoot\\UEFI).",
        "firmware variables",
    ));
    let (s, t) = tri_state(p.test_signing, false);
    out.push(sec_item(
        "Test Signing",
        s,
        t,
        "Kernel-mode code with test signatures can load while this boot option is on.",
        "SystemStartOptions (HKLM\\SYSTEM\\CurrentControlSet\\Control)",
    ));
    let (s, t) = tri_state(p.kernel_debugging, false);
    out.push(sec_item(
        "Kernel Debugging",
        s,
        t,
        "Debug boot option allows a kernel debugger to attach.",
        "SystemStartOptions",
    ));
    let (s, t) = tri_state(p.hvci_enabled, true);
    out.push(sec_item("Memory Integrity (HVCI)", s, t, "Hypervisor-protected code integrity blocks unsigned or vulnerable kernel drivers.", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity"));
    let (s, t) = tri_state(p.vbs_enabled, true);
    out.push(sec_item(
        "Virtualization-Based Security",
        s,
        t,
        "VBS is the base for HVCI and credential guard.",
        "DeviceGuard registry",
    ));
    let (s, t) = tri_state(p.vulnerable_driver_blocklist, true);
    out.push(sec_item(
        "Vulnerable Driver Blocklist",
        s,
        t,
        "Microsoft blocklist for known vulnerable drivers.",
        "CI\\Config\\CiEnabled",
    ));
    let (hv_state, hv_tone) = match p.hypervisor_present {
        Some(true) => ("Present", "warn"),
        Some(false) => ("Not detected", "ok"),
        None => ("Unknown", "unknown"),
    };
    out.push(sec_item(
        "Hypervisor Present",
        hv_state,
        hv_tone,
        format!(
            "Detected through CPUID. {}",
            p.hypervisor_vendor.clone().unwrap_or_default()
        ),
        "CPUID leaf 0x40000000",
    ));
    let dma = match (p.dma_dmar_table, p.dma_ivrs_table) {
        (Some(true), _) | (_, Some(true)) => ("Present", "ok"),
        (Some(false), Some(false)) => ("Not found", "neutral"),
        _ => ("Unknown", "unknown"),
    };
    out.push(sec_item(
        "DMA Remapping Tables (DMAR/IVRS)",
        dma.0,
        dma.1,
        format!(
            "ACPI tables used for IOMMU / DMA remapping. {}",
            p.io_mmu_note
        ),
        "firmware ACPI tables",
    ));
    if let Some(uac) = p.uac_enable_lua {
        if uac == 0 {
            out.push(sec_item(
                "User Account Control",
                "Disabled",
                "warn",
                "UAC is off (EnableLUA = 0).",
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            ));
        } else {
            out.push(sec_item(
                "User Account Control",
                "Enabled",
                "ok",
                "EnableLUA is set.",
                "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            ));
        }
    }
    out
}

fn build_dashboard(state: &AppState) -> Result<DashboardData, String> {
    let now = Utc::now();
    let store = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?;
    let scans = store.list_scans().map_err(|e| e.to_string())?;
    let last_scan = scans.first().cloned();
    let latest = last_scan.as_ref().and_then(|s| store.get_scan(&s.id).ok());

    let mut activity: Vec<ActivityPoint> = Vec::new();
    for offset in (0..14i64).rev() {
        let day = now - ChronoDuration::days(offset);
        let date = day.format("%Y-%m-%d").to_string();
        let label = day.format("%b %d").to_string();
        let mut point = ActivityPoint {
            label,
            date: date.clone(),
            detections: 0,
            warnings: 0,
            information: 0,
            scans: 0,
        };
        for s in &scans {
            if s.started_at.starts_with(&date) {
                point.scans += 1;
                point.detections += s.detection;
                point.warnings += s.warning;
                point.information += s.information;
            }
        }
        activity.push(point);
    }

    let recent_detections: Vec<FindingChange> = {
        let mut out = Vec::new();
        for s in scans.iter().take(6) {
            if let Ok(r) = store.get_scan(&s.id) {
                for f in r
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Detection)
                {
                    if out.len() >= 12 {
                        break;
                    }
                    out.push(FindingChange {
                        change: "detected".into(),
                        name: f.name.clone(),
                        severity: f.severity,
                        category: f.category,
                        file_path: f.file_path.clone(),
                        rule_id: f.rule_id.clone(),
                    });
                }
            }
            if out.len() >= 12 {
                break;
            }
        }
        out
    };

    // Live probes collected now (not from the last scan).
    let processes = darkac_windows::processes::enumerate_processes();
    let drivers = darkac_windows::drivers::enumerate_drivers();
    let posture = darkac_windows::security::collect_security_posture();
    let system = darkac_windows::system::collect_system_info();

    let active_suspicious_processes = processes
        .iter()
        .filter(|p| {
            !darkac_rules::heuristics::name_hits(&p.name).is_empty()
                && darkac_rules::legitimate::lookup_name(&p.name).is_none()
        })
        .count();
    let suspicious_drivers = drivers
        .iter()
        .filter(|d| {
            let fname = darkac_windows::drivers::driver_file_name(d);
            darkac_rules::drivers::lookup_driver(&fname).is_some()
                || d.in_user_writable_location
                || d.signature
                    .as_ref()
                    .map(|s| s.status == "invalid")
                    .unwrap_or(false)
        })
        .count();
    let game_overviews: Vec<GameAdapterInfo> = all_adapters()
        .iter()
        .map(|a| darkac_games::scan::adapter_info(a.as_ref(), &processes))
        .collect();
    let games_installed = game_overviews.iter().filter(|g| g.installed).count();
    let games_total = game_overviews.len();

    let latest_counts = latest.as_ref().map(|r| r.stats.clone()).unwrap_or_default();
    let latest_integrity = latest.as_ref().map(|r| r.integrity.clone());

    Ok(DashboardData {
        generated_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        app: AppInfo::current(),
        system,
        has_scans: !scans.is_empty(),
        last_scan,
        total_scans: scans.len(),
        latest_counts,
        latest_integrity,
        recent_scans: scans.iter().take(6).cloned().collect(),
        activity,
        active_suspicious_processes,
        suspicious_drivers,
        games_total,
        games_installed,
        game_overviews,
        security_status: build_security_status(&posture),
        recent_detections,
        monitoring_active: state.monitor.state().running,
        collection_notes: vec![
            "Dashboard values are collected live each time the page is opened, unless they come from the last stored scan.".into(),
            "Counts of suspicious processes and drivers are name, location and signature heuristics. They are not proof of cheating.".into(),
        ],
    })
}

// ------------------------------------------------------------------ commands

#[tauri::command]
fn get_app_info() -> AppInfo {
    AppInfo::current()
}

#[tauri::command]
fn get_app_paths(state: State<'_, AppState>) -> AppPaths {
    AppPaths {
        data_dir: state.data_dir.to_string_lossy().to_string(),
        baseline_dir: state.baseline_dir.to_string_lossy().to_string(),
        database_path: state
            .data_dir
            .join("dark-ac.db")
            .to_string_lossy()
            .to_string(),
        log_path: state
            .data_dir
            .join("logs")
            .join("dark-ac.log")
            .to_string_lossy()
            .to_string(),
    }
}

#[tauri::command]
fn get_dashboard(state: State<'_, AppState>) -> Result<DashboardData, String> {
    build_dashboard(&state)
}

fn validate_request(request: &ScanRequest) -> Result<(), String> {
    if request.drives.len() > 32
        || request.directories.len() > 64
        || request.files.len() > 128
        || request.games.len() > 32
    {
        return Err("Too many scan targets were selected.".into());
    }
    for d in &request.directories {
        if !Path::new(d).is_dir() {
            return Err(format!("Folder not found: {}", d));
        }
    }
    for f in &request.files {
        if !Path::new(f).is_file() {
            return Err(format!("File not found: {}", f));
        }
    }
    for dr in &request.drives {
        let root = if dr.ends_with(":\\") || dr.ends_with(":/") {
            dr.clone()
        } else if dr.ends_with(':') {
            format!("{}\\", dr)
        } else {
            dr.clone()
        };
        if !Path::new(&root).is_dir() {
            return Err(format!("Drive not found: {}", dr));
        }
    }
    Ok(())
}

#[tauri::command]
fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    request: ScanRequest,
) -> Result<String, String> {
    validate_request(&request)?;
    let (scan_id, cancel) = {
        let mut slot = state
            .scan
            .lock()
            .map_err(|_| "scan lock failed".to_string())?;
        if let Some(active) = slot.as_ref() {
            if !active.cancel.load(Ordering::Relaxed) {
                return Err(
                    "A scan is already running. Cancel it or wait for it to finish.".into(),
                );
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        let cancel = Arc::new(AtomicBool::new(false));
        *slot = Some(ActiveScan {
            id: id.clone(),
            cancel: cancel.clone(),
        });
        (id, cancel)
    };
    let options = {
        let settings = state
            .monitor
            .settings
            .read()
            .map_err(|_| "settings lock failed".to_string())?
            .clone();
        let allowlist = state
            .monitor
            .allowlist
            .read()
            .map_err(|_| "allowlist lock failed".to_string())?
            .clone();
        let rules = state
            .monitor
            .rules
            .read()
            .map_err(|_| "rules lock failed".to_string())?
            .clone();
        darkac_scanner::ScanOptions {
            scan_id: scan_id.clone(),
            request: request.clone(),
            settings,
            allowlist,
            rules,
            baseline_dir: Some(state.baseline_dir.clone()),
        }
    };
    log_line(
        &state,
        "info",
        "scan_started",
        &format!(
            "id={} mode={} games={} files={} dirs={} drives={}",
            scan_id,
            request.mode.as_str(),
            request.games.len(),
            request.files.len(),
            request.directories.len(),
            request.drives.len()
        ),
    );

    let store = state.store.clone();
    let slot = state.scan.clone();
    let data_dir = state.data_dir.clone();
    let app2 = app.clone();
    let spawned = std::thread::Builder::new().name("darkac-scan".into()).spawn(move || {
        let progress_app = app2.clone();
        let progress = Box::new(move |p: ScanProgress| {
            let _ = progress_app.emit("scan://progress", &p);
        });
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| darkac_scanner::run_scan(options, &cancel, progress)));
        match outcome {
            Ok(mut result) => {
                // Self-protection: re-verify the executable before persisting results.
                apply_self_protection(&mut result);
                let save = {
                    let st = store.lock().unwrap();
                    let res = st.save_scan(&result);
                    if res.is_ok() {
                        for g in result.games.iter().filter(|g| g.ran) {
                            let _ = st.touch_game_profile(&g.game_id, &g.name, &result.finished_at);
                        }
                    }
                    res
                };
                {
                    let mut s = slot.lock().unwrap();
                    if s.as_ref().map(|a| a.id == result.id).unwrap_or(false) {
                        *s = None;
                    }
                }
                match save {
                    Ok(()) => {
                        log_line_path(&data_dir, "info", "scan_finished", &format!("id={} mode={} detections={} warnings={} information={} duration_ms={} cancelled={}", result.id, result.mode.as_str(), result.stats.detection, result.stats.warning, result.stats.information, result.duration_ms, result.cancelled));
                        let _ = app2.emit("scan://complete", &result);
                    }
                    Err(e) => {
                        log_line_path(&data_dir, "error", "scan_save_failed", &format!("id={} error={}", result.id, e));
                        let _ = app2.emit("scan://error", format!("The scan finished but its history could not be saved: {}", e));
                    }
                }
            }
            Err(_) => {
                {
                    let mut s = slot.lock().unwrap();
                    *s = None;
                }
                log_line_path(&data_dir, "error", "scan_internal_error", "the scanner stopped with an internal error");
                let _ = app2.emit("scan://error", "The scan stopped with an internal error. No results were saved.".to_string());
            }
        }
    });
    if let Err(e) = spawned {
        if let Ok(mut s) = state.scan.lock() {
            *s = None;
        }
        return Err(format!("Could not start the scan thread: {}", e));
    }
    Ok(scan_id)
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) -> bool {
    if let Ok(slot) = state.scan.lock() {
        if let Some(active) = slot.as_ref() {
            active.cancel.store(true, Ordering::Relaxed);
            return true;
        }
    }
    false
}

#[tauri::command]
fn get_scan(state: State<'_, AppState>, id: String) -> Result<ScanResult, String> {
    state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .get_scan(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_scans(state: State<'_, AppState>) -> Result<Vec<ScanSummary>, String> {
    state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .list_scans()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_scan(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let removed = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .delete_scan(&id)
        .map_err(|e| e.to_string())?;
    log_line(
        &state,
        "info",
        "scan_deleted",
        &format!("id={} removed={}", id, removed),
    );
    Ok(removed)
}

#[tauri::command]
fn clear_history(state: State<'_, AppState>) -> Result<usize, String> {
    let n = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .clear_history()
        .map_err(|e| e.to_string())?;
    log_line(
        &state,
        "warn",
        "history_cleared",
        &format!("removed_scans={}", n),
    );
    Ok(n)
}

#[tauri::command]
fn clear_all_data(state: State<'_, AppState>, confirm: String) -> Result<bool, String> {
    if confirm != "CLEAR ALL DARK AC DATA" {
        return Err("Confirmation text does not match. Nothing was deleted.".into());
    }
    if state.scan.lock().map(|s| s.is_some()).unwrap_or(false) {
        return Err("A scan is running. Cancel it before clearing all data.".into());
    }
    let _ = state.monitor.stop();
    {
        let mut packs = state
            .packs
            .write()
            .map_err(|_| "pack lock failed".to_string())?;
        packs.clear();
        *state
            .monitor
            .rules
            .write()
            .map_err(|_| "rules lock failed".to_string())? = RuleSet::empty();
        *state
            .monitor
            .allowlist
            .write()
            .map_err(|_| "allowlist lock failed".to_string())? = Vec::new();
        let defaults = Settings::default();
        *state
            .monitor
            .settings
            .write()
            .map_err(|_| "settings lock failed".to_string())? = defaults;
    }
    state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .clear_all_data()
        .map_err(|e| e.to_string())?;
    log_line(
        &state,
        "warn",
        "all_data_cleared",
        "scans, settings, allowlist and rule packs were removed",
    );
    Ok(true)
}

#[tauri::command]
fn compare_scans(
    state: State<'_, AppState>,
    base_id: String,
    compare_id: String,
) -> Result<ScanComparison, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?;
    let base = store.get_scan(&base_id).map_err(|e| e.to_string())?;
    let compare = store.get_scan(&compare_id).map_err(|e| e.to_string())?;
    Ok(darkac_storage::compare_scans(&base, &compare))
}

#[tauri::command]
fn export_report(
    state: State<'_, AppState>,
    scan_id: String,
    format: String,
    scope: String,
    path: String,
) -> Result<ExportResult, String> {
    if path.trim().is_empty() {
        return Err("No export path was given.".into());
    }
    let target = PathBuf::from(&path);
    if target.is_dir() {
        return Err("The export path is a folder. Choose a file name.".into());
    }
    let result = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .get_scan(&scan_id)
        .map_err(|e| e.to_string())?;
    let generated =
        darkac_report::export(&result, &format, &darkac_report::ExportOptions { scope })?;
    std::fs::write(&target, generated.content.as_bytes())
        .map_err(|e| format!("Could not write '{}': {}", target.display(), e))?;
    log_line(
        &state,
        "info",
        "report_exported",
        &format!(
            "scan={} format={} bytes={} findings={}",
            scan_id,
            format,
            generated.content.len(),
            generated.findings_exported
        ),
    );
    Ok(ExportResult {
        path: target.to_string_lossy().to_string(),
        format,
        bytes: generated.content.len(),
        findings_exported: generated.findings_exported,
    })
}

#[tauri::command]
fn list_processes() -> Vec<ProcessInfo> {
    darkac_windows::processes::enumerate_processes()
}

/// Enumerate the loaded modules of one process on demand (read-only). Runs on
/// the blocking pool so expanding a process never stalls the UI thread.
#[tauri::command]
async fn list_process_modules(pid: u32) -> Result<Vec<ModuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || darkac_windows::processes::enumerate_modules(pid))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_self_integrity() -> SelfIntegrity {
    self_integrity_report()
}

#[tauri::command]
fn list_drivers() -> Vec<DriverInfo> {
    let mut drivers = darkac_windows::drivers::enumerate_drivers();
    for d in drivers.iter_mut() {
        let fname = darkac_windows::drivers::driver_file_name(d);
        if let Some((id, note)) = darkac_rules::drivers::lookup_driver(&fname) {
            d.vulnerable_known = true;
            d.vulnerability_note = Some(format!("{}: {}", id, note));
        }
    }
    drivers.sort_by(|a, b| {
        let rank = |d: &DriverInfo| -> u8 {
            if d.vulnerable_known {
                0
            } else if d
                .signature
                .as_ref()
                .map(|s| s.status == "invalid")
                .unwrap_or(false)
            {
                1
            } else if d.in_user_writable_location {
                2
            } else if d.running {
                3
            } else {
                4
            }
        };
        rank(a).cmp(&rank(b)).then(
            a.service_name
                .to_lowercase()
                .cmp(&b.service_name.to_lowercase()),
        )
    });
    drivers
}

#[tauri::command]
fn inspect_file(state: State<'_, AppState>, path: String) -> Result<FileInspection, String> {
    if path.trim().is_empty() {
        return Err("No file path was given.".into());
    }
    let rules = state
        .monitor
        .rules
        .read()
        .map_err(|_| "rules lock failed".to_string())?
        .clone();
    let settings = state
        .monitor
        .settings
        .read()
        .map_err(|_| "settings lock failed".to_string())?
        .clone();
    let mut inspection = darkac_scanner::inspect::inspect_file(path.trim(), &rules, &settings);
    let allow = state
        .monitor
        .allowlist
        .read()
        .map_err(|_| "allowlist lock failed".to_string())?
        .clone();
    darkac_risk::apply_allowlist(&mut inspection.heuristic_findings, &allow);
    darkac_risk::correlate(&mut inspection.heuristic_findings);
    Ok(inspection)
}

#[tauri::command]
fn get_registry_overview(state: State<'_, AppState>) -> Result<RegistryOverview, String> {
    let mut overview = darkac_scanner::inspect::inspect_registry();
    let allow = state
        .monitor
        .allowlist
        .read()
        .map_err(|_| "allowlist lock failed".to_string())?
        .clone();
    darkac_risk::apply_allowlist(&mut overview.findings, &allow);
    darkac_risk::correlate(&mut overview.findings);
    Ok(overview)
}

#[tauri::command]
fn get_hardware() -> HardwareInfo {
    darkac_windows::system::collect_hardware_info()
}

#[tauri::command]
fn get_games() -> Vec<GameAdapterInfo> {
    darkac_scanner::inspect::list_games_live()
}

#[tauri::command]
fn check_game(state: State<'_, AppState>, game_id: String) -> Result<GameCheckResult, String> {
    let adapter = adapter_by_id(&game_id).ok_or_else(|| format!("Unknown game '{}'.", game_id))?;
    let processes = darkac_windows::processes::enumerate_processes();
    let info = darkac_games::scan::adapter_info(adapter.as_ref(), &processes);
    let settings = state
        .monitor
        .settings
        .read()
        .map_err(|_| "settings lock failed".to_string())?
        .clone();
    let allow = state
        .monitor
        .allowlist
        .read()
        .map_err(|_| "allowlist lock failed".to_string())?
        .clone();
    let rules = state
        .monitor
        .rules
        .read()
        .map_err(|_| "rules lock failed".to_string())?
        .clone();
    let mut issues: Vec<CollectionIssue> = Vec::new();
    let res = {
        let mut gctx = GameContext {
            processes: &processes,
            exclusions: &settings.exclusions,
            hash_candidates: settings.hash_candidates,
            max_hash_bytes: settings.max_hash_size_mb * 1024 * 1024,
            baseline_dir: Some(state.baseline_dir.clone()),
            scan_files: true,
            issues: &mut issues,
        };
        darkac_games::scan::scan_game(adapter.as_ref(), &mut gctx, &rules)
    };
    let mut findings = res.findings;
    darkac_risk::apply_allowlist(&mut findings, &allow);
    darkac_risk::correlate(&mut findings);
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    log_line(
        &state,
        "info",
        "game_checked",
        &format!("game={} findings={}", game_id, findings.len()),
    );
    Ok(GameCheckResult {
        info,
        findings,
        notes: res.notes,
        issues,
    })
}

#[tauri::command]
fn list_drives() -> Vec<String> {
    let mask = unsafe { windows::Win32::Storage::FileSystem::GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) != 0 {
            out.push(format!("{}:\\", (b'A' + i as u8) as char));
        }
    }
    out
}

#[tauri::command]
fn reveal_in_explorer(path: String) -> Result<bool, String> {
    let p = Path::new(path.trim());
    if !p.exists() {
        return Err(format!("Path not found: {}", path));
    }
    let mut cmd = std::process::Command::new("explorer");
    if p.is_file() {
        cmd.arg(format!("/select,{}", p.to_string_lossy()));
    } else {
        cmd.arg(p);
    }
    cmd.spawn()
        .map_err(|e| format!("Could not open Explorer: {}", e))?;
    Ok(true)
}

// ------------------------------------------------------------------ monitoring

#[tauri::command]
fn monitoring_start(
    app: AppHandle,
    state: State<'_, AppState>,
    config: MonitorConfig,
) -> Result<MonitorState, String> {
    let st = monitor::start_monitoring(&state.monitor, app, config)?;
    log_line(
        &state,
        "info",
        "monitor_started",
        &format!(
            "interval_ms={} watched={}",
            st.interval_ms,
            st.watched_dirs.join("; ")
        ),
    );
    Ok(st)
}

#[tauri::command]
fn monitoring_pause(state: State<'_, AppState>, paused: bool) -> MonitorState {
    let st = state.monitor.set_paused(paused);
    log_line(
        &state,
        "info",
        if paused {
            "monitor_paused"
        } else {
            "monitor_resumed"
        },
        "",
    );
    st
}

#[tauri::command]
fn monitoring_stop(state: State<'_, AppState>) -> MonitorState {
    let st = state.monitor.stop();
    log_line(&state, "info", "monitor_stopped", "");
    st
}

#[tauri::command]
fn monitoring_state(state: State<'_, AppState>) -> MonitorState {
    state.monitor.state()
}

#[tauri::command]
fn monitoring_events(state: State<'_, AppState>) -> Vec<MonitorEvent> {
    state.monitor.events()
}

#[tauri::command]
fn monitoring_clear_events(state: State<'_, AppState>) -> MonitorState {
    state.monitor.clear_events()
}

// ------------------------------------------------------------------ settings, allowlist, rules

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Result<Settings, String> {
    Ok(state
        .monitor
        .settings
        .read()
        .map_err(|_| "settings lock failed".to_string())?
        .clone())
}

#[tauri::command]
fn save_settings(state: State<'_, AppState>, mut settings: Settings) -> Result<Settings, String> {
    settings.telemetry = false;
    state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .save_settings(&settings)
        .map_err(|e| e.to_string())?;
    *state
        .monitor
        .settings
        .write()
        .map_err(|_| "settings lock failed".to_string())? = settings.clone();
    log_line(
        &state,
        "info",
        "settings_saved",
        &format!(
            "theme={} animations={} hash_candidates={} exclusions={}",
            settings.theme,
            settings.animations,
            settings.hash_candidates,
            settings.exclusions.len()
        ),
    );
    Ok(settings)
}

#[tauri::command]
fn list_allowlist(state: State<'_, AppState>) -> Result<Vec<AllowlistEntry>, String> {
    state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .list_allowlist()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn add_allowlist(
    state: State<'_, AppState>,
    kind: String,
    value: String,
    note: String,
) -> Result<AllowlistEntry, String> {
    let entry = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .add_allowlist(&kind, &value, &note)
        .map_err(|e| e.to_string())?;
    {
        let mut allow = state
            .monitor
            .allowlist
            .write()
            .map_err(|_| "allowlist lock failed".to_string())?;
        allow.push(entry.clone());
    }
    log_line(
        &state,
        "info",
        "allowlist_added",
        &format!("id={} kind={}", entry.id, entry.kind),
    );
    Ok(entry)
}

#[tauri::command]
fn remove_allowlist(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let removed = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .remove_allowlist(&id)
        .map_err(|e| e.to_string())?;
    {
        let mut allow = state
            .monitor
            .allowlist
            .write()
            .map_err(|_| "allowlist lock failed".to_string())?;
        allow.retain(|e| e.id != id);
    }
    log_line(
        &state,
        "info",
        "allowlist_removed",
        &format!("id={} removed={}", id, removed),
    );
    Ok(removed)
}

fn rebuild_ruleset(packs: &[darkac_rules::LoadedPack]) -> Result<RuleSet, String> {
    if packs.is_empty() {
        return Ok(RuleSet::empty());
    }
    RuleSet::new(packs.to_vec())
}

#[tauri::command]
fn list_rules(state: State<'_, AppState>) -> Result<Vec<RuleInfo>, String> {
    Ok(state
        .monitor
        .rules
        .read()
        .map_err(|_| "rules lock failed".to_string())?
        .rule_infos())
}

/// Full 20-family detection capability catalogue (embedded JSON, computed coverage counts).
/// Read-only documentation of what DARK AC evaluates and what remains a gap.
#[tauri::command]
fn list_detection_catalogue() -> Result<darkac_rules::DetectionCatalogue, String> {
    Ok(darkac_rules::catalogue().clone())
}

#[tauri::command]
fn list_packs(state: State<'_, AppState>) -> Result<Vec<RulePackInfo>, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?;
    let mut out = vec![RulePackInfo {
        id: "builtin".into(),
        name: "DARK AC Built-in Rules".into(),
        version: TOOL_VERSION.into(),
        author: "DARK AC".into(),
        provenance: "builtin".into(),
        sha256: String::new(),
        rule_count: darkac_rules::builtin_rule_infos().len(),
        built_in: true,
        path: None,
        loaded_at: String::new(),
        notes: "Heuristics, tampering checks, preconditions and information rules. Built-in rules never contain cheat file hashes.".into(),
    }];
    for p in store.list_packs().map_err(|e| e.to_string())? {
        out.push(p.info);
    }
    Ok(out)
}

#[tauri::command]
fn import_pack(state: State<'_, AppState>, path: String) -> Result<RulePackInfo, String> {
    let text = std::fs::read_to_string(path.trim())
        .map_err(|e| format!("Could not read '{}': {}", path, e))?;
    if text.len() > 8 * 1024 * 1024 {
        return Err("Rule pack file is larger than 8 MB.".into());
    }
    let (pack, sha) = darkac_rules::ioc::parse_pack(&text)?;
    let loaded = darkac_rules::LoadedPack::from_pack(pack, sha, Some(path.trim().to_string()));
    let info = loaded.info.clone();
    let mut packs = state
        .packs
        .read()
        .map_err(|_| "pack lock failed".to_string())?
        .clone();
    packs.retain(|p| p.info.id != loaded.info.id);
    packs.push(loaded.clone());
    let new_rules = rebuild_ruleset(&packs)?;
    state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .save_pack(&loaded)
        .map_err(|e| e.to_string())?;
    *state
        .packs
        .write()
        .map_err(|_| "pack lock failed".to_string())? = packs;
    *state
        .monitor
        .rules
        .write()
        .map_err(|_| "rules lock failed".to_string())? = new_rules;
    log_line(
        &state,
        "info",
        "pack_imported",
        &format!(
            "name={} version={} rules={} sha256={}",
            info.name, info.version, info.rule_count, info.sha256
        ),
    );
    Ok(info)
}

#[tauri::command]
fn remove_pack(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let mut packs = state
        .packs
        .read()
        .map_err(|_| "pack lock failed".to_string())?
        .clone();
    let before = packs.len();
    packs.retain(|p| p.info.id != id);
    let changed = packs.len() != before;
    let new_rules = rebuild_ruleset(&packs)?;
    let removed = state
        .store
        .lock()
        .map_err(|_| "storage lock failed".to_string())?
        .remove_pack(&id)
        .map_err(|e| e.to_string())?;
    *state
        .packs
        .write()
        .map_err(|_| "pack lock failed".to_string())? = packs;
    *state
        .monitor
        .rules
        .write()
        .map_err(|_| "rules lock failed".to_string())? = new_rules;
    log_line(
        &state,
        "info",
        "pack_removed",
        &format!("id={} removed={}", id, removed),
    );
    Ok(removed || changed)
}

// ------------------------------------------------------------------ entry point

pub fn run() {
    // Headless self-check: `DARK AC.exe --self-check [output.json]` verifies
    // the executable and exits with code 0 (ok) or 2 (tampered).
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--self-check") {
        let report = self_integrity_report();
        let json = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into());
        if let Some(out) = args.get(pos + 1) {
            if !out.starts_with("--") {
                let _ = std::fs::write(out, &json);
            }
        }
        println!("{json}");
        std::process::exit(if report.ok { 0 } else { 2 });
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let io_err = |msg: String| std::io::Error::other(msg);
            let data_dir = app.path().app_data_dir().map_err(|e| {
                io_err(format!("Cannot resolve the application data folder: {}", e))
            })?;
            std::fs::create_dir_all(&data_dir)
                .map_err(|e| io_err(format!("Cannot create {}: {}", data_dir.display(), e)))?;
            let baseline_dir = data_dir.join("baselines");
            std::fs::create_dir_all(&baseline_dir)
                .map_err(|e| io_err(format!("Cannot create {}: {}", baseline_dir.display(), e)))?;
            let store = Store::open(&data_dir.join("dark-ac.db"))
                .map_err(|e| io_err(format!("Cannot open the local database: {}", e)))?;
            let settings = store.get_settings().unwrap_or_default();
            let allowlist = store.list_allowlist().unwrap_or_default();
            let packs = store.list_packs().unwrap_or_default();
            let rules = RuleSet::new(packs.clone()).unwrap_or_else(|_| RuleSet::empty());
            let monitor = Arc::new(MonitorShared::new(rules, settings, allowlist));
            app.manage(AppState {
                data_dir: data_dir.clone(),
                baseline_dir,
                store: Arc::new(Mutex::new(store)),
                scan: Arc::new(Mutex::new(None)),
                packs: RwLock::new(packs),
                monitor,
            });
            log_line_path(
                &data_dir,
                "info",
                "app_started",
                &format!("DARK AC {} schema {}", TOOL_VERSION, SCHEMA_VERSION),
            );
            let integrity = self_integrity_report();
            log_line_path(
                &data_dir,
                if integrity.ok { "info" } else { "warn" },
                "self_integrity",
                &format!(
                    "ok={} file_ok={} memory_text_ok={} rules_ok={} debugger_attached={} guarded={} details={}",
                    integrity.ok,
                    integrity.file_ok,
                    integrity.memory_text_ok,
                    integrity.rules_ok,
                    integrity.debugger_attached,
                    integrity.guarded,
                    integrity.details.join("; ")
                ),
            );
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            get_app_paths,
            get_dashboard,
            start_scan,
            cancel_scan,
            get_scan,
            list_scans,
            delete_scan,
            clear_history,
            clear_all_data,
            compare_scans,
            export_report,
            list_processes,
            list_process_modules,
            list_drivers,
            inspect_file,
            get_registry_overview,
            get_hardware,
            get_games,
            check_game,
            list_drives,
            reveal_in_explorer,
            monitoring_start,
            monitoring_pause,
            monitoring_stop,
            monitoring_state,
            monitoring_events,
            monitoring_clear_events,
            get_settings,
            save_settings,
            list_allowlist,
            add_allowlist,
            remove_allowlist,
            list_rules,
            list_detection_catalogue,
            get_self_integrity,
            list_packs,
            import_pack,
            remove_pack
        ])
        .run(tauri::generate_context!())
        .expect("error while running DARK AC");
}

#[cfg(test)]
mod tests {
    use super::tri_state;

    #[test]
    fn tri_state_labels_reflect_the_actual_setting() {
        // Secure-when-enabled settings: enabled is green, disabled is a warning.
        assert_eq!(tri_state(Some(true), true), ("Enabled", "ok"));
        assert_eq!(tri_state(Some(false), true), ("Disabled", "warn"));
        // Secure-when-disabled settings: disabled is green and must be labelled
        // "Disabled", never "Enabled".
        assert_eq!(tri_state(Some(false), false), ("Disabled", "ok"));
        assert_eq!(tri_state(Some(true), false), ("Enabled", "warn"));
        assert_eq!(tri_state(None, true), ("Unknown", "unknown"));
        assert_eq!(tri_state(None, false), ("Unknown", "unknown"));
    }
}
