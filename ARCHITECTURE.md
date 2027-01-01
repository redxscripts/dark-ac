# DARK AC Architecture

DARK AC is a standalone Windows desktop application: a Tauri 2 shell around a Rust detection engine and a React/TypeScript interface. It runs fully offline, needs no account or subscription, and never modifies the system it inspects.

## 1. System context

```
┌────────────────────────────── Tauri 2 window (WebView2) ──────────────────────────────┐
│  React 19 + TypeScript + Vite + Tailwind + Framer Motion + Recharts (presentation)     │
│  15 pages · Investigation drawer · filters/sorting · export dialogs · charts           │
│         │ invoke(cmd)                          ▲ events: scan://*, monitor://event     │
│         ▼                                      │                                       │
│  Rust core (src-tauri) — commands, AppState, scan worker thread, live monitor         │
│         │                                                                              │
│  ┌──────┴─────────────────────────────────────────────────────────────────────────┐    │
│  │ darkac-scanner (stage plan, checks, live inspect, finding construction)        │    │
│  │   ├─ darkac-windows  → read-only Win32 APIs (registry, processes, drivers,     │    │
│  │   │                     tasks, event logs, USN, USB, network, security, trust) │    │
│  │   ├─ darkac-forensics → pure parsers (Prefetch, Amcache, SMBIOS, file utils)   │    │
│  │   ├─ darkac-games → 13 adapters, launchers, capability matrix, baselines       │    │
│  │   ├─ darkac-rules → built-in catalog, heuristics, legit catalog, IOC/YARA      │    │
│  │   └─ darkac-risk → correlation, allowlist downgrade, integrity score           │    │
│  ├─ darkac-storage (SQLite via rusqlite bundled)                                    │    │
│  └─ darkac-report (JSON, CSV, standalone HTML, Java DTO generator)                  │    │
└────────────────────────────────────────────────────────────────────────────────────────┘
Local files only: %APPDATA% data dir (SQLite DB, logs, baselines), user-chosen export paths.
No network client exists in the codebase.
```

## 2. Rust workspace

```
dark-ac/
├─ Cargo.toml                 workspace (members: crates/*, src-tauri)
├─ crates/
│  ├─ darkac-core             DTO/model types, scan request & plan types, integrity score
│  ├─ darkac-windows          safe wrappers over documented Windows APIs (read-only), bounded static PE parser (`pe.rs`), extended collectors (`extended.rs`), scoped memory-region inspection (`memory.rs`)
│  ├─ darkac-forensics        Prefetch v30 (MAM/XPRESS), Amcache hive, SMBIOS, SHA-256 utils
│  ├─ darkac-rules            111-rule catalog, 20-family/760-item capability catalogue, heuristics, legit software, vuln drivers, allowlist, IOC packs, YARA subset
│  ├─ darkac-games            GameAdapter trait + 13 adapters + discovery + baselines + capability matrix
│  ├─ darkac-risk             correlation, allowlist, confidence, integrity scoring, explanations
│  ├─ darkac-scanner          scan orchestration + check modules + live inspection API
│  ├─ darkac-storage          SQLite store: scans, findings, settings, allowlist, packs, profiles, compare
│  └─ darkac-report           export generators + Java DTO source
├─ src-tauri/                 Tauri 2 app: lib.rs (commands), monitor.rs, main.rs, tauri.conf.json, capabilities
├─ src/                       React/TypeScript frontend
├─ docs/                      research, coverage, engine architecture, IOC packs, report schemas
└─ scripts/                   icon generator
```

Dependency direction is acyclic: `core` ← everything; `windows`, `forensics`, `rules` depend on `core`; `games` depends on `core`, `rules`, `windows`, `forensics`; `risk` depends on `core`, `rules`; `scanner` depends on core/windows/forensics/rules/games/risk; `storage` depends on core/rules; `report` depends on core/rules; `src-tauri` depends on all. `darkac-core` has no Windows-specific dependency.

Why the crate list differs from the suggested 14: process, filesystem, registry, driver and hardware inspection were merged into `darkac-windows` (API layer) and `darkac-forensics` (parsers), with check logic in `darkac-scanner`. This keeps every unsafe/Windows call inside one crate that is easy to audit, and avoids thin crates with no independent responsibility.

## 3. Tauri application layer (`src-tauri/src/lib.rs`)

State:

```rust
struct AppState {
    store: Arc<Mutex<Store>>,            // SQLite
    scan: Arc<Mutex<Option<ActiveScan>>>, // running scan handle + cancel flag
    packs: RwLock<Vec<LoadedPack>>,       // imported IOC packs compiled into a RuleSet
    monitor: Arc<MonitorShared>,          // live monitor rules/settings/allowlist/state/events
    data_dir: PathBuf, baseline_dir: PathBuf,
}
```

Commands (all `#[tauri::command]`, DTOs are camelCase):

| Group | Commands |
|---|---|
| App | `get_app_info`, `get_app_paths`, `get_dashboard`, `get_settings`, `save_settings` |
| Scans | `start_scan`, `cancel_scan`, `get_scan`, `list_scans`, `delete_scan`, `clear_history`, `clear_all_data`, `compare_scans` |
| Reports | `export_report(scanId, format, scope, path)` |
| Live inspection | `list_processes`, `list_drivers`, `inspect_file`, `get_registry_overview`, `get_hardware`, `get_games`, `check_game`, `list_drives`, `reveal_in_explorer` |
| Rules | `list_rules`, `list_detection_catalogue`, `list_packs`, `import_pack(path)`, `remove_pack` |
| Allowlist | `list_allowlist`, `add_allowlist(kind, value, note)`, `remove_allowlist` |
| Monitoring | `monitoring_start`, `monitoring_pause`, `monitoring_stop`, `monitoring_state`, `monitoring_events`, `monitoring_clear_events` |

Scan execution: `start_scan` validates the request, rejects a concurrent scan, spawns a named thread, emits `scan://progress`, `scan://complete` (full `ScanResult`) or `scan://error`. The thread body uses `catch_unwind`; `cancel_scan` sets the shared `AtomicBool`. Results are saved to SQLite before `scan://complete` is emitted.

Logging: each important event is appended as one JSON line to `<data dir>/logs/dark-ac.log`.

## 4. Data model highlights

- `ScanRequest { mode: Quick|Deep|Custom, drives, directories, files, games, categories, hashCandidates }`.
- `ScanResult { id, schemaVersion, toolVersion, mode, startedAt, finishedAt, durationMs, isAdmin, config, system, stats, integrity, findings, issues, stages, categoriesRun, games, artifacts… }` (see `darkac-core` for the full struct).
- `Finding` fields are listed in [`docs/DETECTION_ENGINE_ARCHITECTURE.md`](docs/DETECTION_ENGINE_ARCHITECTURE.md#3-finding-model).
- `CollectionIssue { check, path, reason, degraded }` records every unavailable source.
- `GameInfo` + `GameCapability[]` drive the Game Detection page and capability matrix.
- `IocPack`, `LoadedPack`, `RuleInfo` drive Detection Rules. `DetectionCatalogue { families, coverage, totals, statusDefinitions }` is loaded once from the embedded `darkac-rules/data/detection_catalogue.json` by `darkac_rules::catalogue()` (coverage counts are computed in Rust, not stored in the file) and returned by `list_detection_catalogue`.
- Scan-time configuration checks live in `darkac-scanner/src/checks/config.rs` (hosts, proxy/PAC, static DNS, firewall, PATH, Defender exclusions) and run at the end of the `system` stage; ADS enumeration lives in `darkac-windows/src/files.rs` (`list_alternate_data_streams`) and is evaluated per file in `darkac-scanner/src/checks/files.rs`.
- Self-protection lives in `darkac-windows/src/selfguard.rs` (keyed on-disk digest over the `.dkguard` guard slot, in-memory `.text` vs disk comparison, debugger indicators); `scripts/sign_exe_integrity.mjs` fills the slot via Tauri `beforeBundleCommand`; `src-tauri/src/lib.rs` adds `self_integrity_report()`, `get_self_integrity`, `--self-check`, the startup log entry and `apply_self_protection()` (appends `T-SELF-INTEGRITY-FAILURE` / `W-SELF-DEBUGGER-ATTACHED` to saved results). See `docs/SECURITY_HARDENING.md`.
- Scoped memory-integrity checks live in `darkac-scanner/src/checks/memory.rs` (deep-only `memory` stage, category `OverlayMemory`) backed by `darkac-windows/src/memory.rs` (`VirtualQueryEx` region metadata, module ranges, bounded 64-byte private-region header read); they emit `INFO-MEMORY-INTEGRITY`, `W-MEM-RWX-REGION`, `W-MEM-UNBACKED-EXEC-REGION` and `W-MEM-PRIVATE-PE-IMAGE` for running game processes and processes flagged by name heuristics or user-writable location (max 24 per scan).
- Expanded checks live in `darkac-scanner/src/checks/extended.rs` (process masquerade/lineage/elevated-user-path, static PE and file-magic analysis, PowerShell logging/4104, system/trust/device/capture-exclusion stage) backed by `darkac-windows/src/pe.rs` and `darkac-windows/src/extended.rs`; they are wired into the `system`, `processes` and `logs` stages and into the file scan through `analyze_file_with_budget`. `darkac-windows/src/processes.rs` adds read-only token flags (`isElevated`, `isSystem`) to `ProcessInfo`.
- Live monitoring types (`LiveProcess`, `DriverInfo`, `SecurityPosture`, `MonitorEvent`, `MonitorState`, `FileInspection`, `RegistryOverview`, `HardwareInfo`).

## 5. Frontend (`src/`)

- `main.tsx` mounts `App`. `App.tsx` owns `AppContext` (page, navigation, settings, appInfo, animations, investigation drawer, file inspection navigation, report pre-selection, toasts, refresh tick, monitoring flag) and renders the sidebar with 15 navigation entries grouped Overview / Scanning / Investigation / Library / Application, animated page transitions (Framer Motion, disabled when `settings.animations === false`), the Investigation drawer and the toast stack.
- Desktop-only guard: when opened in a plain browser (`isDesktopRuntime()` false), the app shows an explanation instead of calling missing commands.
- `lib/api.ts` wraps every `invoke` and event listener; `lib/types.ts` mirrors backend DTOs; `lib/format.ts` and `lib/filters.ts` (with unit tests) handle formatting and result filtering/sorting.
- `hooks/useScan.ts` manages scan start/progress/complete/error state from the events.
- `components/`: `ui.tsx` (Card, PageHeader, StatCard, SeverityBadge, Seg, CopyButton, Spinner, EmptyState, ErrorBanner, InfoNote, …), `bits.tsx` (Field, Toggle, SignatureBadge, CopyButton re-export, …), `FindingList.tsx` (table with severity, filter, sorting, row selection), `InvestigationDrawer.tsx` (full finding detail: why flagged, evidence, timeline, hash/signature, related findings, recommendations, limitations, copy path/hash, open location, inspect file, compare across scans), `ScanProgress.tsx`, `ScanResultPanel.tsx` (result summary with tabs used by Quick and Deep pages).
- `pages/`: Dashboard, QuickScan, DeepScan, LiveMonitoring, GameDetection, ProcessExplorer, DriverAnalysis, FileAnalysis, RegistryAnalysis, HardwareAnalysis, DetectionRules (Rules / Rule packs / Catalogue tabs), ScanHistory, Reports, Settings, About — each backed by real commands.
- Styling: Tailwind CSS v3 with a small custom component layer in `src/index.css`; theme via CSS variables on `document.documentElement.dataset.theme` (`graphite`, `obsidian`, `slate`); restrained palette; no neon/glow.

## 6. Persistence and data locations

| Item | Location |
|---|---|
| SQLite database | app data dir `dark-ac.db` |
| Baselines | app data dir `baselines/<game_id>.json` |
| Log | app data dir `logs/dark-ac.log` |
| Exports | user-chosen path from the native save dialog |

Settings persist in SQLite (`settings` table) as a single JSON document validated on save.

## 7. Build and packaging

- Frontend: `npm run build` → `tsc --noEmit && vite build` → `dist/`.
- Rust: `cargo test --workspace`, `cargo clippy --workspace --all-targets`, `cargo fmt --check`.
- Desktop release: `npm run tauri build` → `target/release/darkac-app.exe` and `target/release/bundle/nsis/DARK AC_1.0.0_x64-setup.exe`.
- Icons: `python scripts/make_icons.py` (pure Python, no dependencies) generates `src-tauri/icons/*`.

## 8. Design trade-offs

- **Embedded-only signature verification** avoids network and catalog lookups; catalog-signed Windows binaries are reported as unsigned with a note. Result: no false "valid", some false "unsigned" that the text explains.
- **Task Scheduler XML parsing instead of COM** is read-only and works without admin when the store is readable; for standard users the store is denied, which is recorded as a collection issue.
- **Real-time monitoring is delta-based, not continuous scanning** to keep CPU and disk use low.
- **No memory scanning, no kernel driver** limits what can be said about overlays and in-memory cheats; the UI states this per game and in the findings.
