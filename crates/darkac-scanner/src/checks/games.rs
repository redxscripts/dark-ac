use crate::ctx::{FindingSink, ScanCtx};
use darkac_core::*;
use darkac_games::scan::scan_game;
use darkac_games::GameContext;

/// Game stage: run each selected adapter. Quick Scan runs process-level checks only;
/// Deep and Custom scans also walk installation folders and mod/plugin directories.
pub fn run(ctx: &mut ScanCtx, processes: &[ProcessInfo]) {
    ctx.start_phase("games", "Detecting games and running game adapters");
    let adapters = darkac_games::all_adapters();
    let explicit = !ctx.request.games.is_empty();
    let full = ctx.request.mode != ScanMode::Quick;
    let baseline_dir = ctx.baseline_dir.clone();
    let exclusions = ctx.settings.exclusions.clone();
    let hash = ctx.settings.hash_candidates && full;
    let max_bytes = ctx.settings.max_hash_size_mb * 1024 * 1024;
    let unknown: Vec<String> = if explicit {
        ctx.request
            .games
            .iter()
            .filter(|g| !adapters.iter().any(|a| a.spec().id.eq_ignore_ascii_case(g)))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    for g in unknown {
        ctx.issue(CollectionIssue::unavailable("games", &g, format!("No game adapter exists for '{}'. Supported games are listed on the Game Detection page.", g)));
    }
    for adapter in adapters {
        if ctx.is_cancelled() {
            break;
        }
        let spec = adapter.spec();
        if explicit
            && !ctx
                .request
                .games
                .iter()
                .any(|g| g.eq_ignore_ascii_case(spec.id))
        {
            continue;
        }
        ctx.advance(&format!("Game adapter: {}", spec.name), spec.name);
        let (res, issues_added) = {
            let mut gctx = GameContext {
                processes,
                exclusions: &exclusions,
                hash_candidates: hash,
                max_hash_bytes: max_bytes,
                baseline_dir: baseline_dir.clone(),
                scan_files: full,
                issues: &mut Vec::new(),
            };
            let res = scan_game(adapter.as_ref(), &mut gctx, ctx.rules);
            let issues = std::mem::take(gctx.issues);
            (res, issues)
        };
        for i in issues_added {
            ctx.issue(i);
        }
        let ran = res.installed || res.running || explicit;
        if !ran {
            if explicit {
                ctx.games.push(GameScanSummary { game_id: res.id.clone(), name: res.name.clone(), ran: true, findings: res.findings.len(), notes: vec!["Game was not found in known install locations and no game process is running.".into()] });
            }
            continue;
        }
        let count = res.findings.len();
        let mut notes = res.notes.clone();
        if explicit && !res.installed && !res.running {
            notes.push(
                "Game was not found in known install locations and no game process is running."
                    .into(),
            );
        }
        ctx.games.push(GameScanSummary {
            game_id: res.id.clone(),
            name: res.name.clone(),
            ran: true,
            findings: count,
            notes,
        });
        for f in res.findings {
            ctx.push(f);
        }
    }
}
