# DARK AC Implementation Plan (Dependency-Aware)

Date: 2027-01-01. Companion to `docs/DARK_AC_UPGRADE_AUDIT.md` (Phase 0) and `docs/DARK_AC_COVERAGE_MATRIX.md` (capability statuses).
The master prompt defines 23 phases. This plan orders them by dependency, states what is **done in this pass**, what is **next**, and what is **blocked / requires a privileged or game-telemetry component**. Nothing is claimed as done unless it has a real implementation, tests and (for GUI/rule changes) a verified build.

## Status legend

- **DONE** — implemented, tested, documented in this pass.
- **NEXT** — feasible user-mode work, ordered and ready to implement without new privileged components.
- **PLANNED** — feasible but larger; depends on NEXT items.
- **PRIVILEGED** — needs a separately reviewed/signed kernel driver or ETW-TI/TPM-level access (not shipped; user-mode fallback exists).
- **GAME-TELEMETRY** — requires game/anti-cheat integration that a generic local scanner does not receive.
- **OUT-OF-SCOPE** — conflicts with the project's offline / no-bundled-cheat-data / no-server principles.

## Phase table

| Phase | Name | Status | Depends on | Notes / deliverables |
|---|---|---|---|---|
| 0 | Repository audit | **DONE** | — | `docs/DARK_AC_UPGRADE_AUDIT.md` |
| 1 | Detection catalogue reconciliation | **DONE** | 0 | `docs/DARK_AC_COVERAGE_MATRIX.md` (332 prompt capabilities classified); 760-item catalogue reconciled to the current **69 active / 207 partial / 484 not implemented**, **111 mapped rules** (after the memory-integrity and self-protection increments); `catalogue.rs` snapshot test updated |
| 2 | Core detection infrastructure | **PARTIAL** | 0 | Shared `MemoryRegion`/`ProcessMemory` DTOs (`darkac-windows::memory`), `collect` + pure classifier pattern, `CollectionIssue` for unreadable processes. Remaining: per-rule metadata fields (permissions, OS versions, test coverage, doc refs) in `BuiltinRule`/`RuleInfo` |
| 3 | Process & thread monitoring | **PARTIAL** | 2 | Existing snapshot/token/lineage/masquerade/elevated checks + Live Monitoring. NEXT: thread inventory (`TH32CS_SNAPTHREAD` owner/count) and thread-count anomalies; handle-access correlation needs ETW-TI (PRIVILEGED) |
| 4 | Memory integrity engine | **PARTIAL — implemented in this pass** | 2 | `darkac-windows::memory` (`inspect_process_memory`, `enumerate_module_ranges`), Deep-only `memory` stage (`checks/memory.rs`), rules `W-MEM-RWX-REGION`, `W-MEM-UNBACKED-EXEC-REGION`, `W-MEM-PRIVATE-PE-IMAGE`, `INFO-MEMORY-INTEGRITY`, catalogue F01-43/44/45 + F02-01/04/05/06/07/39/42 → partial. Scope: running game processes + flagged/user-writable processes, max 24; metadata + bounded 64-byte header read. NEXT: region snapshot diffing across scans, page-content hashing of private executable regions (opt-in), thread start-address ownership (PRIVILEGED/advanced) |
| 5 | DLL & module detection | **PARTIAL** | 2, 4 | Existing module rules + lazy Process Explorer modules + static PE proxy-DLL. NEXT: module signature verification in Process Explorer list; ETW image-load/unload events (PRIVILEGED for kernel ETW-TI); manual-map/unlinked-module indicators by comparing module ranges with `MEM_IMAGE` regions |
| 6 | Injection indicator detection | **PARTIAL** | 4, 5 | `W-MEM-*` scoped indicators + static `W-PE-IMPORT-ANOMALY` + `W-SUSPICIOUS-MODULE`/`W-UNSIGNED-MODULE`. NEXT: cross-check private executable regions vs thread/stack ownership; remote-thread detection needs kernel/ETW-TI (PRIVILEGED) |
| 7 | API hooking & code integrity | **NEXT** | 4, 5 | Feasible user-mode part: compare in-memory PE headers of loaded modules vs disk file headers (`PROCESS_VM_READ` of module first page) for inline hooks; IAT/EAT checks of a small set of critical APIs. Must exclude legitimate hotpatching/security products; PRIVILEGED for system-wide |
| 8 | Driver & kernel security | **PARTIAL / PRIVILEGED** | 2 | User-mode: driver inventory, embedded signature, vulnerable-driver list, boot options, driver events. Kernel callbacks/objects/IRP/kernel memory need a separately reviewed signed driver (PRIVILEGED, not shipped); ETW-TI consumer (admin) is the safer intermediate |
| 9 | Windows security & boot integrity | **PARTIAL** | 2 | Posture checks exist. NEXT: read TPM presence/ready via TBS (user-mode, admin), Kernel DMA Protection registry value, Code Integrity event log (3076/3077) correlation, feature-change history via scan-to-scan comparison |
| 10 | Hardware, firmware & DMA | **PARTIAL** | 2 | `INFO-DEVICE-INVENTORY`, `INFO-NETWORK-ADAPTERS`, ACPI DMAR/IVRS presence. NEXT: device-change diff across scans (baseline of PCI/USB/HID IDs), Kernel DMA Protection status; firmware/TPM measurement parsing (admin/PRIVILEGED) |
| 11 | Persistence & execution | **PARTIAL** | 2 | Existing autorun/task/service/COM/IFEO/Winlogon/shell-hook rules. NEXT: WMI permanent event subscriptions (COM `ROOT\Subscription` namespace via `IWbemServices`, offline, read-only), AppCompat shim flags (registry `AppCompatFlags`), add-ons to existing checks |
| 12 | Windows forensics & anti-forensics | **PARTIAL** | 2 | Prefetch/BAM/Amcache/event logs/USN/RunMRU/PowerShell/USB. NEXT: Recycle Bin `$I` parsing, LNK target parsing deeper, SetupAPI summary; MFT/Shimcache/SRUM/ShellBags/Jump Lists are larger parsers (PLANNED); browser history OUT-OF-SCOPE for a scanner unless explicitly requested |
| 13 | Cheat & cheat-loader intelligence | **PARTIAL** | 2 | User-imported IOC packs with provenance/SHA-256 + baselines. OUT-OF-SCOPE: bundled/invented cheat names, hashes or signatures (master prompt §12 forbids inventing them). NEXT: local "intelligence bundle" import (signed JSON/YARA pack with source attribution, version, timestamp, confidence, FP notes, licence) reusing the IOC-pack validator |
| 14 | Local gameplay & input | **GAME-TELEMETRY** | — | No reliable game telemetry is available to a generic local scanner; input hooks/raw HID streaming are not implemented and must not be inferred from skill/accuracy. Marked REQUIRES_GAME_SPECIFIC_TELEMETRY in the matrix |
| 15 | Network & local communication | **PARTIAL** | 2 | TCP endpoints for flagged processes, hosts/proxy/DNS/firewall/PATH checks, adapter inventory. NEXT: UDP endpoint table, per-process attribution for running game processes, local proxy process detection, adapter change diff across scans |
| 16 | Overlay, graphics & capture | **PARTIAL** | 2, 5 | Name-based overlay rules, `W-CAPTURE-EXCLUDED-WINDOW`. NEXT: Vulkan implicit-layer registry inventory (HKLM/HKCU `VK_LAYER_*` / explicit layer settings), DXGI/D3D DLL provenance checks against system copies; graphics API hook detection is PRIVILEGED/advanced |
| 17 | AI-assisted detection | **PARTIAL (deterministic)** | 2 | Deterministic correlation, explainable scoring, legit-software catalog, duplicate suppression, cross-scan compare. No ML model: offline + explainable + must never invent evidence. NEXT: richer relationship graph scoring in `darkac-risk` (documented rules only) |
| 18 | DARK AC self-protection | **PARTIAL — implemented in this pass** | 2 | `darkac-windows::selfguard` + `scripts/sign_exe_integrity.mjs` + Tauri `beforeBundleCommand` signing: keyed on-disk SHA-256 over the `.dkguard` guard slot, in-memory `.text` vs disk comparison, `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`, rule/catalogue invariants (111/760/20/111), `--self-check` CLI, UI integrity banner, scan-result injection (`T-SELF-INTEGRITY-FAILURE`, `W-SELF-DEBUGGER-ATTACHED`), PDB path scrubbing, fat LTO + 1 codegen unit. NEXT: Authenticode code signing + publisher-signature verification, SQLite `PRAGMA integrity_check` on scan history DB, periodic in-session re-verification timer, log-write health watch, evidence-export manifest hashing. No privilege escalation or security bypass |
| 19 | GUI integration | **PARTIAL** | 2–18 | Existing 15 pages + Catalogue tab verified 2027-01-01. NEXT: dedicated pages (Memory Integrity, DLL & Module, Injection, API Integrity, Kernel/Windows Security, Hardware & DMA, Forensic, Persistence, Network, Overlay, Threat Intelligence, Evidence Explorer) per prompt §20 — each must be backed by a real command |
| 20 | Evidence & reporting | **PARTIAL** | 2 | Structured evidence, JSON/CSV/HTML/Java DTO exports, scan coverage summary, FP explanations, history/compare. NEXT: TXT export, evidence-integrity hashing (per-finding canonical hash + export manifest), PDF optional |
| 21 | Automated testing | **DONE for this pass / ongoing** | all | 141 Rust tests + 15 frontend tests passing; new: memory region metadata on own process, protection/type decoders, scope selector, region overlap/classifier, bounded header read logic, selfguard tests (guard slot magic, tag location/ambiguity, verify() own .text == disk); catalogue invariants updated (111 rules, 760 items, 20 families, 111 mapped). NEXT: per-rule positive/negative fixtures, legit-software compatibility regression matrix |
| 22 | Performance & compatibility | **PARTIAL** | 4, 5 | Memory stage bounded (24 processes, 8192 regions each, 64-byte header read); Deep Scan 18.7 s before the memory stage on the test PC. NEXT: benchmark Deep Scan after memory stage; cache module ranges; keep Quick Scan free of memory inspection |
| 23 | Security audit & final verification | **PARTIAL** | all | This pass re-ran fmt/clippy/tests and rebuilt the release exe. The prompt's full 14-point final acceptance is **not yet met** (many phases are NEXT/PRIVILEGED); honest remaining-gap report below |

## What was implemented in this pass (Phase 4 increment)

New/changed files:
- `crates/darkac-windows/src/memory.rs` (new): `MemoryRegion`, `ProcessMemory`, `inspect_process_memory(pid)`, `enumerate_module_ranges(pid)`, pure `protection_info` / `region_type_label`; `VirtualQueryEx` metadata only + bounded `ReadProcessMemory` of first 64 bytes of private executable pages (MZ + bounded PE signature); max 8192 regions; errors on protected/invalid processes.
- `crates/darkac-windows/src/lib.rs`: register `memory` module.
- `Cargo.toml`: add `Win32_System_Memory`, `Win32_System_Diagnostics_Debug` to the `windows` crate features (no new crates).
- `crates/darkac-rules/src/ruleset.rs`: +4 rules in the memory-integrity increment (`INFO-MEMORY-INTEGRITY`, `W-MEM-RWX-REGION`, `W-MEM-UNBACKED-EXEC-REGION`, `W-MEM-PRIVATE-PE-IMAGE`) and +2 in the self-protection increment (`W-SELF-DEBUGGER-ATTACHED`, `T-SELF-INTEGRITY-FAILURE`). Total **111 rules: 20 Information, 77 Warning, 14 Detection**.
- `crates/darkac-scanner/src/checks/memory.rs` (new): pure `select_scope`, `region_overlaps_modules`, `classify_region`; `run(ctx, &processes)` emitting the four rules with bounded evidence and Collection Issues for unreadable processes / missing module ranges.
- `crates/darkac-scanner/src/lib.rs`: new deep-only stage `memory` ("Memory integrity (scoped)", category `OverlayMemory`), dispatch, shared-limitation text updated, quick-plan test asserts memory stays out of Quick Scan, rule-ID guard includes the new file.
- `crates/darkac-scanner/src/checks/mod.rs`: register `memory`.
- `crates/darkac-games/src/lib.rs`: `memory_scan` capability text updated to the scoped, read-only reality.
- `crates/darkac-rules/data/detection_catalogue.json` + `catalogue.rs`: 10 items moved to `partial` with mapped rules, data sources and honest notes: F01-43, F01-44, F01-45, F02-01, F02-04, F02-05, F02-06, F02-07, F02-39, F02-42, then F08-07/08/21/23/26 in the self-protection increment. Current coverage: **69 active / 207 partial / 484 not implemented / 760 items / 111 mapped rules**.
- Docs: `docs/DARK_AC_UPGRADE_AUDIT.md`, `docs/DARK_AC_IMPLEMENTATION_PLAN.md`, `docs/DARK_AC_COVERAGE_MATRIX.md`, count/limitation updates in `docs/DETECTION_CATALOGUE.md`, `docs/DETECTION_COVERAGE.md`, `DETECTION_COVERAGE.md`, `README.md`, `PROJECT_STATUS.md`, `KNOWN_ISSUES.md`, `CHANGELOG.md`, `TEST_REPORT.md`, `docs/DETECTION_ENGINE_ARCHITECTURE.md`.

## Honest limits of this increment

- Scope is **not** all processes: only running game processes (13 adapters) and processes flagged by name heuristics or a user-writable image location, max 24 per Deep Scan. Quick Scan never runs it.
- Only region metadata and a bounded first-64-byte header read: no code-page hashing, no in-memory PE section validation beyond the header, no stack/thread/return-address inspection, no write-transition history, no kernel callbacks.
- Protected processes (anti-cheat protected games, PPL) are unreadable — recorded as Collection Issues, never as clean.
- Findings are heuristics (Medium/Low confidence): browsers/JIT/.NET/GDI allocate RWX or unbacked executable pages legitimately, and some packers/security products map PE headers privately.
- A dedicated Memory Integrity GUI page, memory baseline comparison, TXT/PDF export and self-protection are planned in Phases 19/20/18 and not yet implemented.

## Dependency order for the next implementation block

1. Phase 18 self-protection basics + Phase 20 evidence integrity/TXT export (small, no new privileges).
2. Phase 2 rule metadata (permissions/OS/test/doc fields) so later rules document themselves consistently.
3. Phase 7 user-mode API hook checks (module disk-vs-memory header comparison) on top of Phase 4/5.
4. Phase 5/6 improvements: module signature verification, `MEM_IMAGE` vs module-range mismatch, thread inventory (`TH32CS_SNAPTHREAD`).
5. Phase 11 WMI subscription enumeration; Phase 15 UDP endpoint attribution; Phase 16 Vulkan layer inventory.
6. Phase 19 dedicated GUI pages once the backend data exists.
