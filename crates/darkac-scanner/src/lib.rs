//! DARK AC scan orchestration: plan, run enabled check stages, correlate and score.

pub mod checks;
pub mod ctx;
pub mod inspect;
pub mod util;

use chrono::Utc;
use ctx::ScanCtx;
use darkac_core::*;
use darkac_rules::RuleSet;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

pub struct ScanOptions {
    /// Caller-supplied scan id. The UI receives this id before the scan runs, so progress
    /// events, the final result and the active-scan slot must all share it.
    pub scan_id: String,
    pub request: ScanRequest,
    pub settings: Settings,
    pub allowlist: Vec<AllowlistEntry>,
    pub rules: RuleSet,
    pub baseline_dir: Option<PathBuf>,
}

pub struct Stage {
    pub id: &'static str,
    pub label: &'static str,
    pub categories: &'static [Category],
    /// Included in a Quick Scan.
    pub quick: bool,
    /// Included in a Deep Scan.
    pub deep: bool,
}

const STAGES: &[Stage] = &[
    Stage {
        id: "system",
        label: "System & security posture",
        categories: &[
            Category::SystemIntegrity,
            Category::KernelIntegrity,
            Category::HardwareFirmware,
            Category::DmaIommu,
            Category::NetworkActivity,
        ],
        quick: true,
        deep: true,
    },
    Stage {
        id: "processes",
        label: "Running processes & modules",
        categories: &[
            Category::ProcessExecution,
            Category::DllInjection,
            Category::NetworkActivity,
            Category::OverlayMemory,
        ],
        quick: true,
        deep: true,
    },
    Stage {
        id: "drivers",
        label: "Kernel drivers",
        categories: &[Category::DriverAnalysis],
        quick: true,
        deep: true,
    },
    Stage {
        id: "persistence",
        label: "Persistence & configuration",
        categories: &[
            Category::Persistence,
            Category::ScheduledTasks,
            Category::Services,
            Category::Registry,
            Category::PowerShell,
            Category::AntiForensics,
        ],
        quick: true,
        deep: true,
    },
    Stage {
        id: "logs",
        label: "Event logs & history",
        categories: &[Category::EventLogs, Category::PowerShell],
        quick: true,
        deep: true,
    },
    Stage {
        id: "prefetch",
        label: "Prefetch execution history",
        categories: &[Category::Prefetch],
        quick: true,
        deep: true,
    },
    Stage {
        id: "bam",
        label: "BAM execution history",
        categories: &[Category::AmcacheBam, Category::AntiForensics],
        quick: true,
        deep: true,
    },
    Stage {
        id: "files",
        label: "File system heuristics",
        categories: &[
            Category::SuspiciousFiles,
            Category::FileSystem,
            Category::CheatLoader,
        ],
        quick: true,
        deep: true,
    },
    Stage {
        id: "games",
        label: "Game adapters",
        categories: &[Category::GameArtifacts],
        quick: true,
        deep: true,
    },
    Stage {
        id: "memory",
        label: "Memory integrity (scoped)",
        categories: &[Category::OverlayMemory],
        quick: false,
        deep: true,
    },
    Stage {
        id: "amcache",
        label: "Amcache inventory",
        categories: &[Category::AmcacheBam],
        quick: false,
        deep: true,
    },
    Stage {
        id: "usn",
        label: "USN journal state",
        categories: &[Category::UsnJournal],
        quick: false,
        deep: true,
    },
];

const SHARED_LIMITATIONS: &[&str] = &[
    "DARK AC is read-only: it never modifies, quarantines or deletes files, registry keys or services.",
    "User-mode inspection cannot see kernel-mode cheats, hidden hypervisors or firmware implants. No findings is not proof that a PC is clean.",
    "Some checks need administrator rights (Security event log, USN journal, modules of elevated processes). Missing evidence is listed under collection issues and is never treated as negative evidence.",
    "Embedded Authenticode signatures are verified offline; catalog signatures and certificate revocation are not checked.",
    "Community IOC packs and YARA-subset rules are only as reliable as the pack the user imported and its recorded provenance.",
    "Prefetch, BAM and Amcache history can be incomplete on SSDs, new profiles, or systems where activity recording is disabled.",
    "DARK AC never writes process memory, injects code, installs drivers or interacts with anti-cheat systems. Deep Scan only runs a scoped memory-region metadata check (VirtualQueryEx + bounded first-64-byte header read of private executable regions) for running game processes and processes flagged by name heuristics or a user-writable image location; code pages are not hashed and protected processes are listed under collection issues.",
];

fn stage_selected(stage: &Stage, request: &ScanRequest) -> bool {
    match request.mode {
        ScanMode::Quick => stage.quick,
        ScanMode::Deep => stage.deep,
        ScanMode::Custom => {
            if stage.id == "system" {
                return true;
            }
            if stage.id == "games" && !request.games.is_empty() {
                return true;
            }
            if stage.id == "files"
                && (!request.drives.is_empty()
                    || !request.directories.is_empty()
                    || !request.files.is_empty())
            {
                return true;
            }
            if request.categories.is_empty() {
                return true;
            }
            if stage.id == "usn" && request.categories.contains(&Category::UsnJournal) {
                return true;
            }
            stage
                .categories
                .iter()
                .any(|c| request.categories.contains(c))
        }
    }
}

/// Run a scan. `progress` is called with real completion counts; `cancel` stops the scan
/// between work items and marks the result as cancelled.
pub fn run_scan(
    options: ScanOptions,
    cancel: &AtomicBool,
    progress: Box<dyn Fn(ScanProgress) + Send>,
) -> ScanResult {
    let started = Instant::now();
    let scan_id = options.scan_id.clone();
    let started_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let selected: Vec<&Stage> = STAGES
        .iter()
        .filter(|s| stage_selected(s, &options.request))
        .collect();
    let prefetch_dir = std::path::PathBuf::from(
        std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()),
    )
    .join("Prefetch");

    let mut ctx = ScanCtx {
        scan_id: scan_id.clone(),
        request: &options.request,
        settings: &options.settings,
        rules: &options.rules,
        allowlist: &options.allowlist,
        baseline_dir: options.baseline_dir.clone(),
        findings: Vec::new(),
        issues: Vec::new(),
        limitations: SHARED_LIMITATIONS.iter().map(|s| s.to_string()).collect(),
        modules_run: Vec::new(),
        games: Vec::new(),
        progress,
        cancel,
        phase: "planning".into(),
        detail: "Preparing scan plan".into(),
        current_item: String::new(),
        completed: 0,
        total: selected.len() as u32,
        cancelled: false,
        prefetch_dir,
    };
    if options.request.mode == ScanMode::Quick {
        ctx.limitations.push("Quick Scan checks processes, drivers, persistence, logging artifacts, Prefetch/BAM and common suspicious locations. It does not walk full user directories, game folders, Amcache or the USN journal.".into());
    }
    if options.request.mode == ScanMode::Custom {
        ctx.limitations.push("Custom Scan only runs the selected categories and targets. Unselected checks are not performed.".into());
    }

    // Shared data needed by several stages. Collected once per scan.
    let system_info = darkac_windows::system::collect_system_info();
    let hardware = darkac_windows::system::collect_hardware_info();
    let processes = darkac_windows::processes::enumerate_processes();
    let tcp = darkac_windows::network::list_tcp_connections();
    // Keep the prefetch folder path in sync with the collected system root.
    let _ = &mut ctx.prefetch_dir;

    for stage in selected {
        if ctx.is_cancelled() {
            ctx.cancelled = true;
            break;
        }
        ctx.start_phase(stage.id, stage.label);
        match stage.id {
            "system" => {
                checks::system::run(&mut ctx, &system_info, &hardware);
                checks::extended::run(&mut ctx, &hardware, &processes);
            }
            "processes" => {
                checks::processes::run_processes(&mut ctx, &processes, &tcp);
                checks::extended::run_process_checks(&mut ctx, &processes);
            }
            "drivers" => checks::processes::run_drivers(&mut ctx),
            "persistence" => checks::persistence::run(&mut ctx),
            "logs" => {
                checks::artifacts::run_logs(&mut ctx, &system_info);
                checks::extended::run_powershell_logs(&mut ctx);
            }
            "prefetch" => checks::artifacts::run_prefetch(&mut ctx),
            "bam" => checks::artifacts::run_bam(&mut ctx),
            "files" => checks::files::run(&mut ctx),
            "games" => checks::games::run(&mut ctx, &processes),
            "memory" => checks::memory::run(&mut ctx, &processes),
            "amcache" => checks::artifacts::run_amcache(&mut ctx),
            "usn" => checks::artifacts::run_usn(&mut ctx),
            _ => {}
        }
        if ctx.is_cancelled() {
            ctx.cancelled = true;
            break;
        }
        ctx.complete_stage(stage.id);
    }

    // Allowlist, correlation and scoring are always applied in Rust.
    darkac_risk::apply_allowlist(&mut ctx.findings, &options.allowlist);
    darkac_risk::correlate(&mut ctx.findings);
    ctx.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.confidence.as_str().cmp(a.confidence.as_str()))
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    let integrity = darkac_risk::assess(&ctx.findings);
    let stats = ScanStats::from_findings(&ctx.findings);

    // Emit a final 100% progress event when the scan completed normally.
    let finished_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    if !ctx.cancelled {
        ctx.completed = ctx.total;
        ctx.phase = "complete".into();
        ctx.detail = "Scan complete".into();
        ctx.current_item.clear();
        (ctx.progress)(ScanProgress {
            scan_id: scan_id.clone(),
            phase: "complete".into(),
            detail: "Scan complete".into(),
            current_item: String::new(),
            completed: ctx.total,
            total: ctx.total,
            percent: 100.0,
            findings_so_far: ctx.findings.len(),
        });
    } else {
        ctx.limitations.push("The scan was cancelled by the user. Results are incomplete and cover only the work finished before cancellation.".into());
    }

    ScanResult {
        id: scan_id,
        schema_version: SCHEMA_VERSION.to_string(),
        tool_version: TOOL_VERSION.to_string(),
        mode: options.request.mode,
        started_at,
        finished_at,
        duration_ms: started.elapsed().as_millis() as u64,
        is_admin: system_info.is_admin,
        config: options.request.clone(),
        system: system_info,
        stats,
        integrity,
        findings: ctx.findings,
        games: ctx.games,
        collection_issues: ctx.issues,
        limitations: ctx.limitations,
        modules_run: ctx.modules_run,
        work_units: ctx.total,
        cancelled: ctx.cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_plan_excludes_deep_only_stages() {
        let req = ScanRequest::quick();
        let selected: Vec<&str> = STAGES
            .iter()
            .filter(|s| stage_selected(s, &req))
            .map(|s| s.id)
            .collect();
        assert!(selected.contains(&"processes"));
        assert!(!selected.contains(&"usn"));
        assert!(!selected.contains(&"amcache"));
        assert!(!selected.contains(&"memory"));
    }

    #[test]
    fn deep_plan_includes_all_stages() {
        let req = ScanRequest::deep();
        let selected: Vec<&str> = STAGES
            .iter()
            .filter(|s| stage_selected(s, &req))
            .map(|s| s.id)
            .collect();
        assert_eq!(selected.len(), STAGES.len());
    }

    #[test]
    fn custom_plan_respects_categories_and_targets() {
        let mut req = ScanRequest::quick();
        req.mode = ScanMode::Custom;
        req.categories = vec![Category::DriverAnalysis];
        let selected: Vec<&str> = STAGES
            .iter()
            .filter(|s| stage_selected(s, &req))
            .map(|s| s.id)
            .collect();
        assert!(selected.contains(&"system"));
        assert!(selected.contains(&"drivers"));
        assert!(!selected.contains(&"processes"));

        req.categories = vec![];
        req.games = vec!["cs2".into()];
        let selected: Vec<&str> = STAGES
            .iter()
            .filter(|s| stage_selected(s, &req))
            .map(|s| s.id)
            .collect();
        assert!(selected.contains(&"games"));
    }

    #[test]
    fn run_scan_uses_caller_supplied_scan_id() {
        // Regression: start_scan returns the scan id to the UI before the scan finishes,
        // so the result and every progress event must reuse that exact id.
        let cancel = AtomicBool::new(true);
        let result = run_scan(
            ScanOptions {
                scan_id: "caller-supplied-id".into(),
                request: ScanRequest::quick(),
                settings: Settings::default(),
                allowlist: Vec::new(),
                rules: RuleSet::empty(),
                baseline_dir: None,
            },
            &cancel,
            Box::new(|_p: ScanProgress| {}),
        );
        assert_eq!(result.id, "caller-supplied-id");
        assert!(result.cancelled);
    }

    #[test]
    fn every_stage_category_is_a_valid_category() {
        for s in STAGES {
            assert!(!s.categories.is_empty());
            for c in s.categories {
                assert!(Category::ALL.contains(c));
            }
        }
    }

    /// Collect double-quoted, single-line string literals from source text.
    fn quoted_literals(src: &str) -> Vec<&str> {
        let bytes = src.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'"' {
                i += 1;
                continue;
            }
            let start = i + 1;
            let mut j = start;
            let mut closed = false;
            while j < bytes.len() {
                match bytes[j] {
                    b'\\' => j += 2,
                    b'"' => {
                        closed = true;
                        break;
                    }
                    b'\n' => break,
                    _ => j += 1,
                }
            }
            if closed {
                let lit = &src[start..j];
                if !lit.contains('\\') && !lit.contains('\n') {
                    out.push(lit);
                }
                i = j + 1;
            } else {
                i = start;
            }
        }
        out
    }

    /// Guard for `util::mk`: every rule ID literal referenced by the scanner must
    /// exist in the built-in catalog, because `mk` panics on an unknown ID at scan
    /// time. This scans the scanner source files compiled into the test binary.
    #[test]
    fn all_scanner_rule_ids_exist() {
        let sources = [
            include_str!("checks/system.rs"),
            include_str!("checks/config.rs"),
            include_str!("checks/files.rs"),
            include_str!("checks/processes.rs"),
            include_str!("checks/persistence.rs"),
            include_str!("checks/artifacts.rs"),
            include_str!("checks/games.rs"),
            include_str!("checks/extended.rs"),
            include_str!("checks/memory.rs"),
            include_str!("inspect.rs"),
            include_str!("lib.rs"),
            include_str!("util.rs"),
        ];
        let known: std::collections::BTreeSet<&str> = darkac_rules::ruleset::BUILTIN_RULES
            .iter()
            .map(|r| r.id)
            .collect();
        let mut found = std::collections::BTreeSet::new();
        for src in sources {
            for lit in quoted_literals(src) {
                let prefixed =
                    lit.starts_with("INFO-") || lit.starts_with("W-") || lit.starts_with("T-");
                if prefixed
                    && lit.len() > 5
                    && !lit.ends_with('-')
                    && lit
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
                {
                    assert!(lit.chars().any(|c| c.is_ascii_uppercase()));
                    assert!(
                        known.contains(lit),
                        "scanner references unknown rule id '{lit}'"
                    );
                    found.insert(lit);
                }
            }
        }
        assert!(
            found.len() >= 79,
            "expected the scanner to reference the built-in catalog, found {}",
            found.len()
        );
    }
}
