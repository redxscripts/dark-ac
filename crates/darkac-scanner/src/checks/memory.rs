//! Scoped, read-only memory-integrity checks (Deep Scan only).
//!
//! Scope is explicit: running game processes plus processes flagged by the
//! generic name heuristics or a user-writable image location, capped at
//! `MAX_MEMORY_PROCESSES`. Only region metadata (VirtualQueryEx), module
//! ranges (EnumProcessModulesEx) and a bounded header read of private
//! executable regions (first 64 bytes) are used. Nothing is written, injected
//! or hashed page-by-page, and protected processes are reported as collection
//! issues instead of being treated as clean.

use crate::ctx::{FindingSink, ScanCtx};
use crate::util::{ev, mk, with_legit_note};
use darkac_core::*;
use darkac_rules::heuristics::name_hits;
use darkac_windows::memory::{enumerate_module_ranges, inspect_process_memory, MemoryRegion};
use std::collections::HashSet;

/// Maximum number of processes inspected per scan.
pub const MAX_MEMORY_PROCESSES: usize = 24;
const MAX_REGIONS_IN_EVIDENCE: usize = 6;

/// Pure scope selector: processes that are running game processes, live in a
/// user-writable location, or match the generic suspicious-name heuristics.
pub fn select_scope(
    processes: &[ProcessInfo],
    game_process_names: &HashSet<String>,
    max: usize,
) -> Vec<u32> {
    let self_pid = std::process::id();
    let mut out = Vec::new();
    for p in processes {
        if p.pid <= 4 || p.pid == self_pid {
            continue;
        }
        let lower = p.name.to_ascii_lowercase();
        let is_game = game_process_names.contains(&lower);
        let flagged = p.in_user_writable_location || !name_hits(&p.name).is_empty();
        if is_game || flagged {
            out.push(p.pid);
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

/// True when `[base, base+size)` overlaps any `(module_base, module_size)` range.
pub fn region_overlaps_modules(base: u64, size: u64, modules: &[(u64, u64)]) -> bool {
    let end = base.saturating_add(size);
    modules
        .iter()
        .any(|&(mb, ms)| base < mb.saturating_add(ms) && mb < end)
}

/// Per-region classification used by the scanner (pure, testable).
/// Returns `(rwx, unbacked_executable, private_pe_header)`.
pub fn classify_region(
    region: &MemoryRegion,
    module_ranges: &[(u64, u64)],
    modules_known: bool,
) -> (bool, bool, bool) {
    let rwx = region.executable && region.writable && !region.guard;
    let unbacked = region.executable
        && !region.guard
        && modules_known
        && !region_overlaps_modules(region.base, region.size, module_ranges);
    let private_pe = region.header.is_some();
    (rwx, unbacked, private_pe)
}

fn region_text(r: &MemoryRegion) -> String {
    format!(
        "0x{:x} (+0x{:x}) protect={} type={}{}{}",
        r.base,
        r.size,
        r.protection,
        r.region_type,
        if r.executable { " exec" } else { "" },
        if r.writable { " write" } else { "" }
    )
}

fn region_evidence(r: &MemoryRegion) -> Evidence {
    ev(
        "memory_region",
        "Memory region",
        region_text(r),
        "VirtualQueryEx (read-only metadata)",
    )
}

fn describe_regions(list: &[&MemoryRegion]) -> String {
    list.iter()
        .take(3)
        .map(|r| format!("0x{:x} (+0x{:x}, {})", r.base, r.size, r.protection))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Run the scoped memory-integrity stage.
pub fn run(ctx: &mut ScanCtx, processes: &[ProcessInfo]) {
    ctx.limitations.push("Memory integrity inspection is scoped to running game processes and processes flagged by name heuristics or a user-writable image location (max 24 per scan, Deep Scan only). Only VirtualQueryEx region metadata, module ranges and a bounded header read of private executable regions are used; code pages are not hashed, threads are not inspected and protected processes are listed under collection issues.".into());

    let game_names: HashSet<String> = darkac_games::all_adapters()
        .iter()
        .flat_map(|a| {
            a.spec()
                .process_names
                .iter()
                .map(|s| s.to_ascii_lowercase())
        })
        .collect();
    let scope = select_scope(processes, &game_names, MAX_MEMORY_PROCESSES);

    let mut inspected = 0usize;
    let mut failed: Vec<String> = Vec::new();
    let mut modules_unknown: Vec<String> = Vec::new();
    let mut summary_rows: Vec<String> = Vec::new();
    let mut total_regions = 0usize;
    let mut total_exec = 0usize;
    let mut total_private_exec = 0usize;
    let mut total_rwx = 0usize;
    let mut total_unbacked = 0usize;
    let mut total_pe = 0usize;

    for pid in &scope {
        let Some(p) = processes.iter().find(|p| p.pid == *pid) else {
            continue;
        };
        let report = match inspect_process_memory(*pid) {
            Ok(r) => r,
            Err(e) => {
                failed.push(format!("{} (PID {}): {}", p.name, p.pid, e));
                continue;
            }
        };
        inspected += 1;
        let (ranges, modules_known) = match enumerate_module_ranges(*pid) {
            Ok(r) if !r.is_empty() => (r, true),
            Ok(_) => (Vec::new(), false),
            Err(_) => (Vec::new(), false),
        };
        if !modules_known {
            modules_unknown.push(format!("{} (PID {})", p.name, p.pid));
        }
        let is_game = game_names.contains(&p.name.to_ascii_lowercase());

        let mut rwx: Vec<&MemoryRegion> = Vec::new();
        let mut unbacked: Vec<&MemoryRegion> = Vec::new();
        let mut pe_headers: Vec<&MemoryRegion> = Vec::new();
        let mut exec_count = 0usize;
        let mut private_exec_count = 0usize;
        for r in &report.regions {
            if r.executable {
                exec_count += 1;
                if r.region_type == "private" {
                    private_exec_count += 1;
                }
            }
            let (is_rwx, is_unbacked, is_pe) = classify_region(r, &ranges, modules_known);
            if is_rwx {
                rwx.push(r);
            }
            if is_unbacked {
                unbacked.push(r);
            }
            if is_pe {
                pe_headers.push(r);
            }
        }
        total_regions += report.regions.len();
        total_exec += exec_count;
        total_private_exec += private_exec_count;
        total_rwx += rwx.len();
        total_unbacked += unbacked.len();
        total_pe += pe_headers.len();
        summary_rows.push(format!(
            "{} (PID {}): {} regions, {} exec, {} private exec, {} RWX, {} unbacked exec, {} private-PE header(s){}",
            p.name,
            p.pid,
            report.regions.len(),
            exec_count,
            private_exec_count,
            rwx.len(),
            unbacked.len(),
            pe_headers.len(),
            if report.truncated { " [region list truncated]" } else { "" }
        ));

        if !rwx.is_empty() {
            let mut f = mk("W-MEM-RWX-REGION", Severity::Warning, Confidence::Medium);
            f.process_id = Some(p.pid);
            f.process_name = Some(p.name.clone());
            f.file_path = p.path.clone();
            f.why_flagged = format!(
                "Process '{}' (PID {}){} has {} writable+executable committed region(s): {}.",
                p.name,
                p.pid,
                if is_game {
                    " (running game process)"
                } else {
                    ""
                },
                rwx.len(),
                describe_regions(&rwx)
            );
            f.explanation = "Warning with medium confidence: RWX pages are used by JIT compilers, browsers, overlays and graphics drivers, but are also a common place to stage injected code. Confirm what the process is and whether the region is expected for it.".into();
            for r in rwx.iter().take(MAX_REGIONS_IN_EVIDENCE) {
                f.evidence.push(region_evidence(r));
            }
            ctx.push(with_legit_note(f, &p.name));
        }

        if !unbacked.is_empty() {
            let mut f = mk(
                "W-MEM-UNBACKED-EXEC-REGION",
                Severity::Warning,
                Confidence::Medium,
            );
            f.process_id = Some(p.pid);
            f.process_name = Some(p.name.clone());
            f.file_path = p.path.clone();
            f.why_flagged = format!(
                "Process '{}' (PID {}){} has {} committed executable region(s) outside all {} loaded module ranges: {}.",
                p.name,
                p.pid,
                if is_game { " (running game process)" } else { "" },
                unbacked.len(),
                ranges.len(),
                describe_regions(&unbacked)
            );
            f.explanation = "Warning with medium confidence: executable pages that are not backed by any module reported by module enumeration are a normal part of JIT code caches and some graphics drivers, but are also used to hide manually mapped or unlinking code. Confirm the process signer and whether the region is expected.".into();
            for r in unbacked.iter().take(MAX_REGIONS_IN_EVIDENCE) {
                f.evidence.push(region_evidence(r));
            }
            ctx.push(with_legit_note(f, &p.name));
        }

        if !pe_headers.is_empty() {
            let mut f = mk(
                "W-MEM-PRIVATE-PE-IMAGE",
                Severity::Warning,
                Confidence::Medium,
            );
            f.process_id = Some(p.pid);
            f.process_name = Some(p.name.clone());
            f.file_path = p.path.clone();
            let listed = pe_headers
                .iter()
                .take(3)
                .map(|r| {
                    format!(
                        "0x{:x} (+0x{:x}, {})",
                        r.base,
                        r.size,
                        r.header.as_deref().unwrap_or("mz")
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            f.why_flagged = format!(
                "Process '{}' (PID {}){} has {} private executable region(s) whose header begins with MZ/PE although no loaded module backs them: {}.",
                p.name,
                p.pid,
                if is_game { " (running game process)" } else { "" },
                pe_headers.len(),
                listed
            );
            f.explanation = "Warning with medium confidence: an in-memory PE image in private executable pages is a common manual-mapping or reflective-loading pattern, but some packers, protectors and security products also map images privately. Confirm the signer and origin of the process.".into();
            for r in pe_headers.iter().take(MAX_REGIONS_IN_EVIDENCE) {
                f.evidence.push(ev(
                    "memory_region",
                    "Private executable region with PE header",
                    format!(
                        "0x{:x} (+0x{:x}) protect={} type={} header={}",
                        r.base,
                        r.size,
                        r.protection,
                        r.region_type,
                        r.header.as_deref().unwrap_or("mz")
                    ),
                    "VirtualQueryEx + ReadProcessMemory (bounded header read)",
                ));
            }
            ctx.push(with_legit_note(f, &p.name));
        }
    }

    {
        let mut f = mk(
            "INFO-MEMORY-INTEGRITY",
            Severity::Information,
            Confidence::Medium,
        );
        f.why_flagged = format!(
            "Scoped memory-region metadata: {} process(es) selected, {} inspected, {} could not be opened; {} committed region(s) ({} executable, {} private executable), {} RWX, {} unbacked executable, {} private PE-header region(s).",
            scope.len(),
            inspected,
            failed.len(),
            total_regions,
            total_exec,
            total_private_exec,
            total_rwx,
            total_unbacked,
            total_pe
        );
        f.explanation = "Information only: Deep Scan inspects memory-region metadata (VirtualQueryEx) for running game processes and processes flagged by name heuristics or a user-writable image location, and reads at most the first 64 bytes of private executable region headers. It does not write memory, hash code pages, inspect threads or use a kernel component; protected processes are skipped and reported as collection issues.".into();
        for row in summary_rows.iter().take(MAX_MEMORY_PROCESSES) {
            f.evidence.push(ev(
                "memory_scope",
                "Scoped process",
                row.clone(),
                "VirtualQueryEx / EnumProcessModulesEx",
            ));
        }
        ctx.push(f);
    }
    if !failed.is_empty() {
        ctx.issue(CollectionIssue::degraded(
            "memory",
            "memory-region metadata",
            format!(
                "{} scoped process(es) could not be inspected: {}.",
                failed.len(),
                failed
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            false,
        ));
    }
    if !modules_unknown.is_empty() {
        ctx.issue(CollectionIssue::degraded(
            "memory",
            "module ranges",
            format!(
                "Module ranges were unavailable for {} scoped process(es); the unbacked-executable-region check was skipped for them: {}.",
                modules_unknown.len(),
                modules_unknown
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            false,
        ));
    }
    ctx.advance(
        "Memory-region metadata inspected",
        &format!("{} processes", inspected),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, name: &str, user_writable: bool) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid: 1,
            name: name.into(),
            path: Some(format!("C:\\Temp\\{}", name)),
            start_time: None,
            signature: None,
            sha256: None,
            command_line: None,
            in_user_writable_location: user_writable,
            is_elevated: false,
            is_system: false,
            modules: Vec::new(),
            modules_error: None,
            remote_endpoints: Vec::new(),
        }
    }

    fn region(
        base: u64,
        size: u64,
        typ: &str,
        ex: bool,
        wr: bool,
        guard: bool,
        header: Option<&str>,
    ) -> MemoryRegion {
        MemoryRegion {
            base,
            size,
            protection: "rwx".into(),
            region_type: typ.into(),
            executable: ex,
            writable: wr,
            guard,
            header: header.map(|s| s.to_string()),
        }
    }

    #[test]
    fn scope_selects_only_game_flagged_and_user_writable_processes() {
        let mut games = HashSet::new();
        games.insert("cs2.exe".to_string());
        let procs = vec![
            proc(4, "System", false),
            proc(100, "explorer.exe", false),
            proc(200, "cs2.exe", false),
            proc(300, "notes.exe", true),
            proc(400, "cheat_tool.exe", false),
            proc(500, "notepad.exe", false),
        ];
        let scope = select_scope(&procs, &games, 24);
        assert!(scope.contains(&200)); // running game process
        assert!(scope.contains(&300)); // user-writable image
        assert!(scope.contains(&400)); // name heuristic hit
        assert!(!scope.contains(&100));
        assert!(!scope.contains(&500));
        assert!(!scope.contains(&4));
        // Cap is respected.
        assert_eq!(select_scope(&procs, &games, 2).len(), 2);
    }

    #[test]
    fn region_overlap_and_classification() {
        let modules = vec![(0x1000u64, 0x5000u64), (0x10000, 0x1000)];
        assert!(region_overlaps_modules(0x1100, 0x100, &modules));
        assert!(region_overlaps_modules(0x0, 0x1500, &modules));
        assert!(!region_overlaps_modules(0x6000, 0x100, &modules));

        // RWX private region outside modules with an MZ header.
        let bad = region(0x20000, 0x2000, "private", true, true, false, Some("mz-pe"));
        assert_eq!(classify_region(&bad, &modules, true), (true, true, true));
        // Guard pages are never reported.
        let guard = region(0x20000, 0x1000, "private", true, true, true, None);
        assert_eq!(
            classify_region(&guard, &modules, true),
            (false, false, false)
        );
        // Module-backed RX image is clean.
        let clean = region(0x1000, 0x3000, "image", true, false, false, None);
        assert_eq!(
            classify_region(&clean, &modules, true),
            (false, false, false)
        );
        // Without module ranges the unbacked check stays silent.
        assert_eq!(classify_region(&bad, &[], false), (true, false, true));
    }
}
