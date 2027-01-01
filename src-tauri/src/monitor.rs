//! Event-driven live monitoring: file system watcher + process / driver / security snapshots.
//! Everything happens locally and visibly; the user can start, pause and stop it at any time.

use chrono::Utc;
use darkac_core::*;
use darkac_rules::RuleSet;
use darkac_windows::drivers::{driver_file_name, enumerate_drivers, service_state};
use darkac_windows::helpers::{hklm, reg_enum_subkeys_view, VIEW_64};
use darkac_windows::processes::enumerate_processes;
use darkac_windows::security::collect_security_posture;
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

pub const EVENT_CAP: usize = 500;
const SERVICES_KEY: &str = "SYSTEM\\CurrentControlSet\\Services";
const MAX_FILE_HASH_BYTES: u64 = 64 * 1024 * 1024;

pub struct MonitorShared {
    pub rules: RwLock<RuleSet>,
    pub settings: RwLock<Settings>,
    pub allowlist: RwLock<Vec<AllowlistEntry>>,
    pub inner: Mutex<MonitorInner>,
}

pub struct MonitorInner {
    pub state: MonitorState,
    pub events: VecDeque<MonitorEvent>,
    pub stop: Option<Arc<AtomicBool>>,
    pub paused: Option<Arc<AtomicBool>>,
    pub thread: Option<std::thread::JoinHandle<()>>,
}

fn idle_state() -> MonitorState {
    MonitorState {
        running: false,
        paused: false,
        started_at: None,
        watched_dirs: Vec::new(),
        interval_ms: 3000,
        events_total: 0,
        findings_total: 0,
        last_error: None,
        process_snapshots: 0,
    }
}

impl MonitorShared {
    pub fn new(rules: RuleSet, settings: Settings, allowlist: Vec<AllowlistEntry>) -> Self {
        let interval = settings.monitoring_interval_ms;
        let mut st = idle_state();
        st.interval_ms = interval;
        Self {
            rules: RwLock::new(rules),
            settings: RwLock::new(settings),
            allowlist: RwLock::new(allowlist),
            inner: Mutex::new(MonitorInner {
                state: st,
                events: VecDeque::new(),
                stop: None,
                paused: None,
                thread: None,
            }),
        }
    }

    pub fn state(&self) -> MonitorState {
        self.inner.lock().unwrap().state.clone()
    }

    pub fn events(&self) -> Vec<MonitorEvent> {
        self.inner.lock().unwrap().events.iter().cloned().collect()
    }

    pub fn clear_events(&self) -> MonitorState {
        let mut inner = self.inner.lock().unwrap();
        inner.events.clear();
        inner.state.events_total = 0;
        inner.state.findings_total = 0;
        inner.state.clone()
    }

    pub fn set_paused(&self, paused: bool) -> MonitorState {
        let mut inner = self.inner.lock().unwrap();
        if inner.state.running {
            if let Some(flag) = &inner.paused {
                flag.store(paused, Ordering::Relaxed);
                inner.state.paused = paused;
            }
        }
        inner.state.clone()
    }

    pub fn stop(&self) -> MonitorState {
        let (_stop_flag, handle, paused_flag) = {
            let mut inner = self.inner.lock().unwrap();
            if let Some(f) = &inner.stop {
                f.store(true, Ordering::Relaxed);
            }
            if let Some(p) = &inner.paused {
                p.store(false, Ordering::Relaxed);
            }
            (inner.stop.take(), inner.thread.take(), inner.paused.take())
        };
        let _ = paused_flag;
        if let Some(h) = handle {
            let _ = h.join();
        }
        let mut inner = self.inner.lock().unwrap();
        inner.state.running = false;
        inner.state.paused = false;
        inner.stop = None;
        inner.paused = None;
        inner.state.clone()
    }
}

/// Default folders watched when the user does not select folders: installed game folders
/// (recursive) and the user's Temp folder (top level only, where new droppers often land).
pub fn default_watch_targets() -> Vec<(PathBuf, bool)> {
    let mut out: Vec<(PathBuf, bool)> = Vec::new();
    let processes: Vec<ProcessInfo> = enumerate_processes();
    for adapter in darkac_games::all_adapters() {
        if out.len() >= 5 {
            break;
        }
        // Only games installed on this machine (install_locations already checks existence).
        let _ = &processes;
        for loc in adapter.install_locations() {
            if out.len() >= 5 {
                break;
            }
            let key = loc.path.to_string_lossy().to_ascii_lowercase();
            if !out
                .iter()
                .any(|(p, _)| p.to_string_lossy().to_ascii_lowercase() == key)
            {
                out.push((loc.path, true));
            }
        }
    }
    if let Ok(temp) = std::env::var("TEMP") {
        let p = PathBuf::from(temp);
        if p.is_dir() {
            out.push((p, false));
        }
    }
    out
}

pub fn start_monitoring(
    shared: &Arc<MonitorShared>,
    app: AppHandle,
    config: MonitorConfig,
) -> Result<MonitorState, String> {
    {
        let inner = shared.inner.lock().unwrap();
        if inner.state.running {
            return Ok(inner.state.clone());
        }
    }
    let settings = shared.settings.read().unwrap().clone();
    let interval = config
        .interval_ms
        .unwrap_or(settings.monitoring_interval_ms)
        .clamp(500, 60_000);

    let mut requested: Vec<(PathBuf, bool)> = Vec::new();
    if !config.watched_dirs.is_empty() {
        for d in &config.watched_dirs {
            let p = PathBuf::from(d);
            if p.is_dir() {
                requested.push((p, true));
            } else {
                return Err(format!("Folder '{}' does not exist.", d));
            }
        }
    } else {
        requested = default_watch_targets();
    }

    let (tx, rx) = mpsc::channel::<notify::Event>();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if let Ok(ev) = res {
            let _ = tx.send(ev);
        }
    })
    .map_err(|e| format!("Could not create the file system watcher: {}", e))?;

    let mut watched: Vec<String> = Vec::new();
    let mut watch_errors: Vec<String> = Vec::new();
    for (dir, recursive) in &requested {
        let mode = if *recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        match watcher.watch(dir, mode) {
            Ok(()) => watched.push(dir.to_string_lossy().to_string()),
            Err(e) => watch_errors.push(format!("{}: {}", dir.display(), e)),
        }
    }
    if !requested.is_empty() && watched.is_empty() {
        return Err(format!(
            "None of the selected folders could be watched: {}",
            watch_errors.join("; ")
        ));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(AtomicBool::new(false));
    let started_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let watch_count = watched.len();

    {
        let mut inner = shared.inner.lock().unwrap();
        // Discard a finished thread handle if the previous session ended on its own.
        if let Some(h) = inner.thread.take() {
            let _ = h.join();
        }
        inner.events.clear();
        inner.stop = Some(stop.clone());
        inner.paused = Some(paused.clone());
        inner.state = MonitorState {
            running: true,
            paused: false,
            started_at: Some(started_at.clone()),
            watched_dirs: watched.clone(),
            interval_ms: interval,
            events_total: 0,
            findings_total: 0,
            last_error: if watch_errors.is_empty() {
                None
            } else {
                Some(format!(
                    "{} of {} folders could not be watched: {}",
                    watch_errors.len(),
                    watch_count + watch_errors.len(),
                    watch_errors.join("; ")
                ))
            },
            process_snapshots: 0,
        };
    }

    let shared2 = shared.clone();
    let handle = std::thread::Builder::new()
        .name("darkac-monitor".into())
        .spawn(move || {
            monitor_loop(shared2, app, watcher, rx, interval, stop, paused);
        });
    match handle {
        Ok(h) => {
            let mut inner = shared.inner.lock().unwrap();
            inner.thread = Some(h);
            Ok(inner.state.clone())
        }
        Err(e) => {
            let mut inner = shared.inner.lock().unwrap();
            inner.stop = None;
            inner.paused = None;
            inner.state.running = false;
            inner.state.last_error = Some(format!("Could not start the monitor thread: {}", e));
            Err(format!("Could not start the monitor thread: {}", e))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_event(
    shared: &Arc<MonitorShared>,
    app: &AppHandle,
    kind: &str,
    summary: impl Into<String>,
    detail: impl Into<String>,
    severity: Option<Severity>,
    pid: Option<u32>,
    path: Option<String>,
    finding: Option<Finding>,
) {
    let ev = MonitorEvent {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        kind: kind.to_string(),
        summary: summary.into(),
        detail: detail.into(),
        severity,
        pid,
        path,
        finding: finding.clone(),
    };
    {
        let mut inner = shared.inner.lock().unwrap();
        inner.state.events_total += 1;
        if finding.is_some() {
            inner.state.findings_total += 1;
        }
        inner.events.push_back(ev.clone());
        while inner.events.len() > EVENT_CAP {
            inner.events.pop_front();
        }
    }
    let _ = app.emit("monitor://event", &ev);
}

fn monitor_loop(
    shared: Arc<MonitorShared>,
    app: AppHandle,
    _watcher: notify::RecommendedWatcher,
    rx: mpsc::Receiver<notify::Event>,
    interval_ms: u64,
    stop: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
) {
    // Initial baselines: existing processes, drivers and security settings are not reported.
    let mut seen_pids: HashSet<u32> = enumerate_processes().iter().map(|p| p.pid).collect();
    let mut known_drivers: HashMap<String, DriverInfo> = enumerate_drivers()
        .into_iter()
        .map(|d| (d.service_name.to_ascii_lowercase(), d))
        .collect();
    let mut running_drivers: HashMap<String, bool> = known_drivers
        .iter()
        .map(|(k, d)| (k.clone(), d.running))
        .collect();
    let mut driver_names: HashSet<String> = reg_enum_subkeys_view(hklm(), SERVICES_KEY, VIEW_64)
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut sec_prev = SecurityView::from_posture(&collect_security_posture());
    let mut last_tick = Instant::now();
    let mut last_eval: HashMap<PathBuf, Instant> = HashMap::new();
    let interval = Duration::from_millis(interval_ms);

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let paused_now = paused.load(Ordering::Relaxed);
        // Drain file system events.
        loop {
            match rx.try_recv() {
                Ok(ev) => {
                    if !paused_now {
                        handle_notify_event(&shared, &app, ev, &mut last_eval);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        if paused_now {
            // While paused the snapshot baseline is not advanced, so changes that happen
            // during the pause are reported when the monitor resumes.
            std::thread::sleep(Duration::from_millis(90));
            continue;
        }
        if last_tick.elapsed() >= interval {
            last_tick = Instant::now();
            snapshot_tick(
                &shared,
                &app,
                &mut seen_pids,
                &mut known_drivers,
                &mut running_drivers,
                &mut driver_names,
                &mut sec_prev,
            );
            let mut inner = shared.inner.lock().unwrap();
            inner.state.process_snapshots += 1;
        }
        std::thread::sleep(Duration::from_millis(90));
    }

    let mut inner = shared.inner.lock().unwrap();
    inner.state.running = false;
    inner.state.paused = false;
}

fn handle_notify_event(
    shared: &Arc<MonitorShared>,
    app: &AppHandle,
    ev: notify::Event,
    last_eval: &mut HashMap<PathBuf, Instant>,
) {
    let kind = match ev.kind {
        EventKind::Create(_) => "file_created",
        EventKind::Modify(_) => "file_changed",
        EventKind::Remove(_) => "file_removed",
        _ => return,
    };
    for path in ev.paths.into_iter().take(6) {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let ext = darkac_rules::heuristics::extension_of(&name);
        if !darkac_rules::heuristics::is_executable_ext(&ext)
            && !darkac_rules::heuristics::is_script_ext(&ext)
        {
            continue;
        }
        let ps = path.to_string_lossy().to_string();
        if kind == "file_removed" {
            emit_event(
                shared,
                app,
                kind,
                format!("File removed: {}", name),
                format!("{} (executable or script file)", ps),
                None,
                None,
                Some(ps),
                None,
            );
            continue;
        }
        let meta = match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => m,
            _ => continue,
        };
        if meta.len() > MAX_FILE_HASH_BYTES {
            emit_event(
                shared,
                app,
                kind,
                format!(
                    "File {}: {}",
                    if kind == "file_created" {
                        "created"
                    } else {
                        "changed"
                    },
                    name
                ),
                format!(
                    "{} ({} bytes; above the 64 MB content check limit)",
                    ps,
                    meta.len()
                ),
                None,
                None,
                Some(ps),
                None,
            );
            continue;
        }
        // Debounce repeated events for the same path (Create + Modify bursts).
        let now = Instant::now();
        if let Some(prev) = last_eval.get(&path) {
            if now.duration_since(*prev) < Duration::from_millis(1500) {
                continue;
            }
        }
        last_eval.insert(path.clone(), now);
        if last_eval.len() > 2048 {
            last_eval.retain(|_, t| now.duration_since(*t) < Duration::from_secs(30));
        }

        let findings = {
            let rules = shared.rules.read().unwrap().clone();
            let settings = shared.settings.read().unwrap().clone();
            let allow = shared.allowlist.read().unwrap().clone();
            let mut fs = darkac_scanner::inspect::evaluate_new_file(&rules, &settings, &path);
            darkac_risk::apply_allowlist(&mut fs, &allow);
            fs
        };
        match findings.first() {
            Some(primary) => {
                emit_event(
                    shared,
                    app,
                    kind,
                    format!(
                        "{}: {} - {}",
                        if kind == "file_created" {
                            "New executable"
                        } else {
                            "Executable changed"
                        },
                        name,
                        primary.name
                    ),
                    format!(
                        "{} | SHA-256: {}",
                        ps,
                        primary
                            .sha256
                            .clone()
                            .unwrap_or_else(|| "not computed".into())
                    ),
                    Some(primary.severity),
                    None,
                    Some(ps.clone()),
                    Some(primary.clone()),
                );
                for extra in findings.iter().skip(1).take(3) {
                    emit_event(
                        shared,
                        app,
                        "finding",
                        format!("Finding: {}", extra.name),
                        format!(
                            "{} | severity {} | confidence {}",
                            ps,
                            extra.severity.as_str(),
                            extra.confidence.as_str()
                        ),
                        Some(extra.severity),
                        None,
                        Some(ps.clone()),
                        Some(extra.clone()),
                    );
                }
            }
            None => {
                emit_event(
                    shared,
                    app,
                    kind,
                    format!(
                        "Executable {}: {}",
                        if kind == "file_created" {
                            "created"
                        } else {
                            "changed"
                        },
                        name
                    ),
                    format!("{} | no heuristic, IOC or YARA-subset rule matched", ps),
                    None,
                    None,
                    Some(ps),
                    None,
                );
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SecurityView {
    test_signing: Option<bool>,
    kernel_debugging: Option<bool>,
    no_integrity_checks: Option<bool>,
    hvci: Option<bool>,
    vbs: Option<bool>,
    secure_boot: Option<bool>,
    blocklist: Option<bool>,
}

impl SecurityView {
    fn from_posture(p: &SecurityPosture) -> Self {
        Self {
            test_signing: p.test_signing,
            kernel_debugging: p.kernel_debugging,
            no_integrity_checks: p.no_integrity_checks,
            hvci: p.hvci_enabled,
            vbs: p.vbs_enabled,
            secure_boot: p.secure_boot_enabled,
            blocklist: p.vulnerable_driver_blocklist,
        }
    }
    fn fields(&self) -> [(&'static str, Option<bool>, bool); 7] {
        // (label, value, true when `true` is the risky state)
        [
            (
                "Test signing (testsigning boot option)",
                self.test_signing,
                true,
            ),
            (
                "Kernel debugging (debug boot option)",
                self.kernel_debugging,
                true,
            ),
            (
                "No integrity checks (nointegritychecks boot option)",
                self.no_integrity_checks,
                true,
            ),
            ("Memory Integrity (HVCI)", self.hvci, false),
            ("Virtualization-based Security (VBS)", self.vbs, false),
            ("Secure Boot", self.secure_boot, false),
            (
                "Microsoft vulnerable driver blocklist",
                self.blocklist,
                false,
            ),
        ]
    }
}

fn state_str(v: Option<bool>) -> String {
    match v {
        Some(true) => "enabled".into(),
        Some(false) => "disabled".into(),
        None => "unknown".into(),
    }
}

fn snapshot_tick(
    shared: &Arc<MonitorShared>,
    app: &AppHandle,
    seen_pids: &mut HashSet<u32>,
    known_drivers: &mut HashMap<String, DriverInfo>,
    running_drivers: &mut HashMap<String, bool>,
    driver_names: &mut HashSet<String>,
    sec_prev: &mut SecurityView,
) {
    // ---------------- processes ----------------
    let procs = enumerate_processes();
    let current: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
    let mut started: Vec<&ProcessInfo> = procs
        .iter()
        .filter(|p| !seen_pids.contains(&p.pid))
        .collect();
    let more = started.len().saturating_sub(15);
    started.truncate(15);
    if !started.is_empty() {
        let rules = shared.rules.read().unwrap().clone();
        let settings = shared.settings.read().unwrap().clone();
        let allow = shared.allowlist.read().unwrap().clone();
        for p in started {
            let mut findings =
                darkac_scanner::inspect::evaluate_process_creation(&rules, p, &settings);
            darkac_risk::apply_allowlist(&mut findings, &allow);
            let primary = findings.first().cloned();
            emit_event(
                shared,
                app,
                "process_started",
                format!("Process started: {} (PID {})", p.name, p.pid),
                format!(
                    "{} | started {} | user-writable location: {}",
                    p.path
                        .clone()
                        .unwrap_or_else(|| "image path unavailable".into()),
                    p.start_time.clone().unwrap_or_else(|| "unknown".into()),
                    p.in_user_writable_location
                ),
                primary.as_ref().map(|f| f.severity),
                Some(p.pid),
                p.path.clone(),
                primary,
            );
            for extra in findings.iter().skip(1).take(3) {
                emit_event(
                    shared,
                    app,
                    "finding",
                    format!("Finding: {}", extra.name),
                    format!(
                        "PID {} ({}) | severity {} | confidence {}",
                        p.pid,
                        p.name,
                        extra.severity.as_str(),
                        extra.confidence.as_str()
                    ),
                    Some(extra.severity),
                    Some(p.pid),
                    p.path.clone(),
                    Some(extra.clone()),
                );
            }
        }
    }
    if more > 0 {
        emit_event(
            shared,
            app,
            "info",
            format!("{} more processes started in this interval", more),
            "The per-interval process report is limited to 15 new processes.",
            None,
            None,
            None,
            None,
        );
    }
    let mut ended: Vec<u32> = seen_pids.difference(&current).copied().collect();
    ended.sort_unstable();
    let more_ended = ended.len().saturating_sub(15);
    ended.truncate(15);
    for pid in ended {
        emit_event(
            shared,
            app,
            "process_ended",
            format!("Process ended: PID {}", pid),
            "The process was present at the previous snapshot and is no longer running.",
            None,
            Some(pid),
            None,
            None,
        );
    }
    if more_ended > 0 {
        emit_event(
            shared,
            app,
            "info",
            format!("{} more processes ended in this interval", more_ended),
            "The per-interval process report is limited to 15 ended processes.",
            None,
            None,
            None,
            None,
        );
    }
    *seen_pids = current;

    // ---------------- drivers / services ----------------
    let names: HashSet<String> = reg_enum_subkeys_view(hklm(), SERVICES_KEY, VIEW_64)
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if names != *driver_names {
        let fresh: Vec<DriverInfo> = enumerate_drivers();
        let fresh_map: HashMap<String, DriverInfo> = fresh
            .into_iter()
            .map(|d| (d.service_name.to_ascii_lowercase(), d))
            .collect();
        for (name, d) in &fresh_map {
            if !known_drivers.contains_key(name) {
                let fname = driver_file_name(d);
                let vuln = darkac_rules::drivers::lookup_driver(&fname);
                let sig_bad = d
                    .signature
                    .as_ref()
                    .map(|s| s.status == "invalid" || s.status == "unsigned")
                    .unwrap_or(false);
                let risky = vuln.is_some()
                    || d.in_user_writable_location
                    || d.signature
                        .as_ref()
                        .map(|s| s.status == "invalid")
                        .unwrap_or(false);
                let detail = format!(
                    "{} | {} | {} | image {} | file exists {} | signature: {} | known vulnerable driver: {}",
                    d.display_name,
                    d.driver_type,
                    d.start_type,
                    d.image_path,
                    d.file_exists,
                    d.signature.as_ref().map(|s| s.status.clone()).unwrap_or_else(|| "not checked".into()),
                    match vuln {
                        Some((id, note)) => format!("{} ({})", id, note),
                        None => "no".into(),
                    }
                );
                let detail = if sig_bad && !risky {
                    format!("{} | unsigned or invalid signature (common for some legitimate drivers; verify the publisher)", detail)
                } else {
                    detail
                };
                emit_event(
                    shared,
                    app,
                    "driver_changed",
                    format!("Driver service registered: {}", d.service_name),
                    detail,
                    if risky { Some(Severity::Warning) } else { None },
                    None,
                    d.resolved_path.clone(),
                    None,
                );
            }
        }
        for (name, d) in known_drivers.iter() {
            if !fresh_map.contains_key(name) {
                emit_event(shared, app, "driver_changed", format!("Driver service removed: {}", d.service_name), format!("{} | image {} was registered at the previous snapshot and is no longer present", d.display_name, d.image_path), None, None, d.resolved_path.clone(), None);
            }
        }
        for (name, d) in &fresh_map {
            running_drivers.entry(name.clone()).or_insert(d.running);
        }
        running_drivers.retain(|k, _| fresh_map.contains_key(k));
        *known_drivers = fresh_map;
        *driver_names = names;
    }
    for (name, d) in known_drivers.iter() {
        let now_running = service_state(name).map(|s| s == 4).unwrap_or(false);
        let prev = running_drivers.get(name).copied().unwrap_or(now_running);
        if now_running != prev {
            if now_running {
                let fname = driver_file_name(d);
                let vuln = darkac_rules::drivers::lookup_driver(&fname);
                let risky = vuln.is_some()
                    || d.in_user_writable_location
                    || d.signature
                        .as_ref()
                        .map(|s| s.status == "invalid")
                        .unwrap_or(false);
                let detail = format!(
                    "{} | image {} | signature: {} | known vulnerable driver: {}",
                    d.display_name,
                    d.image_path,
                    d.signature
                        .as_ref()
                        .map(|s| s.status.clone())
                        .unwrap_or_else(|| "not checked".into()),
                    vuln.map(|(id, _)| id).unwrap_or("no")
                );
                emit_event(
                    shared,
                    app,
                    "driver_changed",
                    format!("Driver started: {}", d.display_name),
                    detail,
                    if risky { Some(Severity::Warning) } else { None },
                    None,
                    d.resolved_path.clone(),
                    None,
                );
            } else {
                emit_event(
                    shared,
                    app,
                    "driver_changed",
                    format!("Driver stopped: {}", d.display_name),
                    format!("{} | image {}", d.display_name, d.image_path),
                    None,
                    None,
                    d.resolved_path.clone(),
                    None,
                );
            }
            running_drivers.insert(name.clone(), now_running);
        }
    }

    // ---------------- system security settings ----------------
    let now_view = SecurityView::from_posture(&collect_security_posture());
    let old_fields = sec_prev.fields();
    let new_fields = now_view.fields();
    for ((label, old, risky_when_true), (_, new, _)) in old_fields.iter().zip(new_fields.iter()) {
        if old != new {
            if let Some(nv) = new {
                let risky = if *risky_when_true { *nv } else { !*nv };
                emit_event(
                    shared,
                    app,
                    "security_changed",
                    format!("Security setting changed: {}", label),
                    format!(
                        "{} changed from {} to {}{}",
                        label,
                        state_str(*old),
                        state_str(Some(*nv)),
                        if risky {
                            " - this is the weaker setting"
                        } else {
                            ""
                        }
                    ),
                    if risky { Some(Severity::Warning) } else { None },
                    None,
                    None,
                    None,
                );
            }
        }
    }
    *sec_prev = now_view;
}
