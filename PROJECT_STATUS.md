# Project Status — DARK AC 1.0.0

Last update: 2027-01-01 (GUI end-to-end test of the release exe + fixes). This file records what is implemented, what was verified, and what remains open or unverified.

## 1. Overall state

DARK AC 1.0.0 is implemented end to end: Rust workspace (9 crates + Tauri app), React/TypeScript frontend (15 pages), SQLite storage, JSON/CSV/HTML/Java-DTO exports, live monitoring, 13 game adapters, **111 built-in rules**, IOC pack import with YARA-subset matching, tests and documentation. The 2026-12-29 update first added the embedded **20-family, 760-item detection capability catalogue**, 7 configuration/ADS Warning rules, read-only collectors for them, the `list_detection_catalogue` command and the **Detection Rules → Catalogue** tab; the follow-up detection expansion (`docs/DETECTION_EXPANSION_PLAN.md`, Batches A–F) added 26 further rules (5 Information, 21 Warning), static PE analysis, process masquerade/lineage/elevated-user-path checks with read-only token flags, system/trust/device/capture-exclusion collectors and PowerShell logging/4104 script-block checks. The 2027-01-01 master-prompt upgrade pass added the first feasible increment: a **scoped, read-only memory-integrity stage** (Deep Scan only; running game processes + flagged/user-writable processes, max 24; `VirtualQueryEx` region metadata, module-range comparison and a bounded 64-byte header read of private executable regions) with 4 new rules (`INFO-MEMORY-INTEGRITY`, `W-MEM-RWX-REGION`, `W-MEM-UNBACKED-EXEC-REGION`, `W-MEM-PRIVATE-PE-IMAGE`), plus `docs/DARK_AC_UPGRADE_AUDIT.md`, `docs/DARK_AC_IMPLEMENTATION_PLAN.md` and `docs/DARK_AC_COVERAGE_MATRIX.md` (332 prompt capabilities classified). The 2027-01-01 self-protection pass then added **anti-tamper hardening** (`crates/darkac-windows/src/selfguard.rs` keyed on-disk digest over the `.dkguard` guard slot, in-memory `.text` vs disk comparison, debugger indicators, rule/catalogue invariants, `--self-check`, UI integrity banner, scan-result injection, automatic build-time signing via `scripts/sign_exe_integrity.mjs` in `beforeBundleCommand`, PDB path scrubbing, fat LTO + single codegen unit) and 2 rules (`T-SELF-INTEGRITY-FAILURE`, `W-SELF-DEBUGGER-ATTACHED`); see `docs/SECURITY_HARDENING.md`. Catalogue coverage is now **69 active, 207 partial, 484 not implemented**, with all **111 built-in rules** mapped. The release executable and NSIS installer build successfully. The app starts and initialises its local database.

The 2027-01-01 GUI test drove the release exe through the real desktop (claw-desktop-control skill): all 15 pages were opened, Quick Scan and Deep Scan ran to completion through the GUI, live monitoring was started/paused/resumed/stopped with real process and file events, findings/drawer, catalogue search and rule jump, process/driver/file/registry/hardware pages, game check, scan comparison, JSON report export, settings save and About were exercised. Five issues found in that pass were fixed and re-verified: Dashboard security-status labels (`Test Signing`/`Kernel Debugging` showed "Enabled" when actually disabled), Process Explorer loaded-modules list (now lazy-loaded through `list_process_modules`), Detection Rules "Active rules" provenance hint, Dashboard chart Y-axis label clipping, and `W-PE-DEBUG-PATH` flagging bare relative PDB names. See `TEST_REPORT.md` "Update 2027-01-01".

Still not executed/verified: the NSIS installer (install/upgrade/uninstall), a standard-user (non-elevated) run, and Windows 11 (the 2027-01-01 GUI run was on Windows 10 Home 22H2 x64 build 19045.6466). See `KNOWN_ISSUES.md`.

## 2. Status by area

| Area | Status | Notes |
|---|---|---|
| Rust workspace and shared model | Complete, tested | `darkac-core` types; compiled and used by all crates |
| Read-only Windows collectors | Complete, tested | Registry, processes/modules (with read-only token elevation/LocalSystem flags), drivers, signatures, event logs, tasks, USB, USN state, network TCP table, security posture, system/hardware info, registry artifacts, NTFS alternate data stream enumeration (`list_alternate_data_streams`), configuration checks (`checks::config`: hosts, proxy/PAC, static DNS, firewall, PATH, Defender exclusions), extended collectors (`darkac-windows::extended`: core binary signatures, AppLocker/WDAC/SAC, KnownDLLs, LSA packages, SilentProcessExit, COM shell hooks/BHOs, user Root certificates, W32Time, network adapters, PCI/display/input/VM devices, capture-excluded windows), static PE parser (`darkac-windows::pe`) |
| Forensic parsers | Complete, tested with synthetic fixtures | Prefetch v30, Amcache hive, SMBIOS, static PE parser (headers, sections, entropy, imports, exports, debug PDB, overlay), file utilities |
| Detection rules and catalog | Complete, tested | 111 built-in rules (20 Information, 77 Warning, 14 Detection); heuristics test suite; justified-severity helper |
| Detection capability catalogue | Complete, tested | 20 families / 760 items embedded from `crates/darkac-rules/data/detection_catalogue.json`; 69 active, 207 partial, 484 not implemented; all 111 built-in rules mapped; loader computes coverage counts; `list_detection_catalogue` command; Catalogue tab in Detection Rules |
| Anti-tamper self-protection | Partial (new 2027-01-01) | Keyed SHA-256 digest over the exe (`.dkguard` guard slot, signed by `scripts/sign_exe_integrity.mjs` via `beforeBundleCommand`), in-memory `.text` vs disk compare, `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`, rule/catalogue invariants; UI integrity banner; `T-SELF-INTEGRITY-FAILURE` / `W-SELF-DEBUGGER-ATTACHED` injected into saved scans; `--self-check` CLI; PDB path scrubbed; fat LTO + 1 codegen unit. Client-side only, unsigned, no server attestation — see `docs/SECURITY_HARDENING.md` |
| Memory integrity (scoped) | Partial (new 2027-01-01) | Deep-only `memory` stage (`checks/memory.rs`, `darkac-windows::memory`): `VirtualQueryEx` region metadata for running game + flagged/user-writable processes (max 24), module-range comparison, bounded 64-byte private-region header read; rules `INFO-MEMORY-INTEGRITY`, `W-MEM-RWX-REGION`, `W-MEM-UNBACKED-EXEC-REGION`, `W-MEM-PRIVATE-PE-IMAGE`; no code-page hashing, no thread inspection, no kernel component |
| False-positive management | Complete, tested | Legitimate catalog, word-boundary heuristics, allowlist downgrade + explanation, correlation that does not escalate severity |
| IOC packs and YARA subset | Complete, tested | Strict validation, provenance stored, hash/name/path/YARA matchers |
| Game adapters | Complete, tested for registration and capabilities | 13 adapters; Minecraft mods and FiveM plugins reviewed; baselines are user-provided JSON |
| Scan orchestration | Complete, unit-tested at plan and file-check level and exercised through the GUI on 2027-01-01 | Quick/Deep/Custom plans, real progress units, cancellation flag, panic guard. Quick (1.7 s) and Deep (18.7 s) scans completed through the GUI; Cancel button present during Deep Scan (not clicked in that run — cancellation itself was verified by log/earlier runs) |
| Risk engine | Complete, tested | Integrity score `100 - 18*detections - 5*warnings` (floor 0), explained as not a cheat probability |
| SQLite storage | Complete, tested | Scans, findings, settings, allowlist, packs, profiles, compare scans, clear-all with confirmation |
| Exports | Complete, tested | JSON, CSV (formula guard), standalone HTML, Java DTO generator |
| Tauri app shell and commands | Complete, compiled and linted | All commands registered including `list_detection_catalogue`; app started successfully from the release build |
| Scan worker and events | Complete, compiled and linted | `scan://progress`, `scan://complete`, `scan://error`; not exercised in a runtime scan |
| Live monitoring | Complete, runtime-tested 2027-01-01 | Watcher on game folders and `%TEMP%`; Start → Monitoring, real process-start/end and file-created/removed events in the timeline, Pause → Resume → Stop verified through the GUI |
| Frontend shell, navigation, design system | Complete, typechecked, built and exercised via desktop automation | 15 pages, sidebar, Investigation drawer, toasts, themes, desktop-only guard; Detection Rules has Rules / Rule packs / Catalogue tabs; all pages rendered correctly on 1920×1080 @125%; live monitoring, scan, catalogue, drawer, export and settings workflows exercised |
| Frontend tests | Complete | 15 unit tests passing (formatting, filtering/sorting) |
| Documentation | Complete | Research, coverage, detection capability catalogue (`docs/DETECTION_CATALOGUE.md`), engine architecture, architecture, guidelines, test/security reports, known issues, changelog, IOC pack format, report schemas, README |
| Release build | Complete | `portable/DARK AC.exe` = `target/release/darkac-app.exe` (14,352,384 bytes, SHA-256 `226B6441E7E3DD235659FDAAC3807E07BDE72A9957C55B2715280BA7AF602F55`); `target/release/bundle/nsis/DARK AC_1.0.0_x64-setup.exe` (10,417,545 bytes, SHA-256 `9892979570B0047AC0A861C8A1F13CB172376C28CF23BD2EC1E6352FEEE22E0D`). Exe icon rebuilt from the logo frame as DIB entries 16–128 + PNG 256 (`ExtractAssociatedIcon` verified to return the DARK logo). Single-file portable exe: statically linked C runtime (`.cargo/config.toml` `+crt-static`), frontend/logo/icons embedded, zero non-OS DLL imports, fat LTO + single codegen unit, PDB path scrubbed, `.dkguard` self-integrity digest signed at build time (verified `--self-check` exit 0 and tamper test exit 2). Portable fresh-machine simulation passed earlier; only OS prerequisite: WebView2 Runtime (built into Windows 11 / shipped with Edge on Windows 10). Installer not executed |

## 3. Verification summary

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets` | Pass, 0 warnings |
| `cargo test --workspace` | 141 passed, 0 failed (per-crate: darkac-app lib 1, forensics 15, games 3, report 4, risk 4, rules 29, scanner 23, storage 6, windows 56; includes 6 catalogue invariant/serialization tests, 6 configuration-check helper tests, ADS enumeration tests, PE parser tests, extended collector tests, process/PE/magic-mismatch/PDB-path tests, the scanner rule-ID guard, the Dashboard tri_state label test, memory protection/type decoder tests, own-process region inspection + module ranges, invalid-PID error test, memory scope selector test, region overlap/classifier tests and selfguard tests: guard slot magic, tag location/ambiguity, verify() own .text == disk) |
| `npm.cmd run typecheck` | Pass |
| `npm.cmd test` | 15 passed, 0 failed |
| `npm.cmd run build` | Pass, no warnings (catalogue chunk included in the bundle) |
| `npm run tauri build` | Pass (exe + NSIS installer) |
| Release exe GUI test (2027-01-01) | All 15 pages opened and exercised via desktop automation on Windows 10 Home 22H2 x64, 1920×1080 @125%, elevated: Quick Scan (158 findings, 1.7 s), Deep Scan (529 findings, 18.7 s, new W-PE rule fired), live monitoring start/pause/resume/stop with real process and file events, Investigation drawer, catalogue search + rule jump, Process Explorer lazy module list (65 modules), Driver/File/Registry/Hardware/Game pages, Scan History compare, JSON report export (1,465,246 bytes, 529 findings, schema validated), Settings save/restore, About. Five issues found were fixed and re-verified. See `TEST_REPORT.md` "Update 2027-01-01" |
| Installer | Built but not executed (install/upgrade/uninstall untested) |

## 4. Open items (priority order)

1. Add a Rust integration test that runs `run_scan` with cancellation off and asserts a saved `ScanResult` (Quick/Deep scans have been exercised through the GUI, not in an automated integration test). Cancellation was not re-clicked in the 2027-01-01 GUI run (it was verified in earlier runs/logs).
2. Run the NSIS installer and test install, launch, upgrade and uninstall.
3. Add Authenticode signing for the exe and installer.
4. Test a standard-user (non-elevated) run and Windows 11 (the 2027-01-01 GUI run was elevated on Windows 10 Home 22H2 x64 build 19045.6466).
5. Manual human visual design review of all 15 pages (automated desktop screenshots verified rendering, navigation, data and fixes, but this is not a UI/UX critique).
6. Optional: populate module signatures in Process Explorer (currently shows "NOT CHECKED" for loaded modules), move export path selection fully into Rust, add fuzzing for forensic parsers, add a Settings control for `deepScanUserDirs`, allow configuring the file-scan finding cap.

## 5. How to resume work

1. Read `DEVELOPMENT_GUIDELINES.md` (rules, test strategy, release checklist).
2. Read `ARCHITECTURE.md` (where things live) and `docs/DETECTION_ENGINE_ARCHITECTURE.md` (how detection works).
3. Run the checks from the release checklist to confirm the baseline is green.
4. Pick an open item above; update `KNOWN_ISSUES.md`, `TEST_REPORT.md` and this file when it is done.
