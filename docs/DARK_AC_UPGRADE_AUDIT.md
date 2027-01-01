# DARK AC Upgrade Audit (Phase 0)

Date: 2027-01-01. Input: the "DARK AC — Complete Client-Side Anti-Cheat Upgrade Master Prompt" (27 sections, 23 phases).
This audit records the actual state of the repository **before** the upgrade implementation pass, so every later claim in the plan, matrix and report can be checked against it.

## 1. Method

- Read `README.md`, `ARCHITECTURE.md`, `PROJECT_STATUS.md`, `KNOWN_ISSUES.md`, `TEST_REPORT.md`, `CHANGELOG.md`, `DETECTION_COVERAGE.md`, `docs/DETECTION_COVERAGE.md`, `docs/DETECTION_CATALOGUE.md`, `docs/DETECTION_ENGINE_ARCHITECTURE.md`, `docs/DETECTION_EXPANSION_PLAN.md`, `DEVELOPMENT_GUIDELINES.md`.
- Inspected every crate (`darkac-core`, `darkac-windows`, `darkac-forensics`, `darkac-rules`, `darkac-games`, `darkac-risk`, `darkac-scanner`, `darkac-storage`, `darkac-report`), the Tauri backend (`src-tauri/src/lib.rs`, `monitor.rs`) and the React/TypeScript frontend (`src/`), the 105-rule catalog, the 760-item embedded catalogue, tests and fixtures.
- Ran the full validation suite and a desktop-driven GUI test of the release exe on 2027-01-01 (results in `TEST_REPORT.md`).

## 2. Repository map (as found)

| Layer | Location | Notes |
|---|---|---|
| Shared DTOs | `crates/darkac-core` | Finding, Evidence, Severity (Information/Warning/Detection), Confidence, Category (26), ProcessInfo (with `isElevated`/`isSystem`), ScanRequest/ScanResult, integrity score `100 − 18·detections − 5·warnings` |
| Windows API layer | `crates/darkac-windows` | `processes` (Toolhelp enumeration, modules via PSAPI, read-only token flags), `drivers`, `signature` (embedded Authenticode via WinVerifyTrust, offline), `events`, `files` (ADS enumeration via FindFirstStreamW), `helpers` (registry/path helpers), `security` (posture), `system`, `registry_artifacts`, `tasks`, `usb`, `usn`, `network` (TCP table), `pe` (static PE32/PE32+ parser), `extended` (KnownDLLs, LSA, SilentProcessExit, COM hooks/BHOs, Root certs, W32Time, adapters, device inventory, capture-excluded windows) |
| Forensic parsers | `crates/darkac-forensics` | Prefetch v30 (MAM/XPRESS), Amcache hive, SMBIOS, SHA-256 utilities |
| Rules | `crates/darkac-rules` | 105 built-in rule IDs via `rule!` macro (19 Information, 73 Warning, 13 Detection), heuristics, legitimate-software catalog, vulnerable-driver name list, allowlist, IOC pack parser (`darkac.ioc-pack.v1`), YARA-subset matcher, embedded 20-family/760-item detection catalogue (`catalogue.rs`, `data/detection_catalogue.json`) |
| Game adapters | `crates/darkac-games` | 13 adapters (CS2, Valorant, Fortnite, Minecraft, FiveM, Rust, R6, Roblox, PUBG, Apex, CoD, DayZ, Palworld), capability matrices, trusted baseline comparison |
| Risk | `crates/darkac-risk` | allowlist downgrade, correlation (confidence only, never severity escalation), integrity assessment |
| Scanner | `crates/darkac-scanner` | `STAGES`: system, processes, drivers, persistence, logs, prefetch, bam, files, games (quick+deep); amcache, usn (deep only); checks: system, config, extended, processes, persistence, artifacts, files, games, inspect (single-file and live monitor evaluation) |
| Storage | `crates/darkac-storage` | SQLite (scans, findings, settings, allowlist, packs, profiles, compare) |
| Reports | `crates/darkac-report` | JSON (`darkac.export.v1`), CSV (formula guard), standalone HTML, Java DTO source |
| App | `src-tauri` + `src` | Tauri 2 backend (commands incl. `list_detection_catalogue`, `list_process_modules`), 15 pages, Catalogue tab, Live Monitoring, Scan History compare, Reports |

No git repository; everything is on disk under `C:\Users\Adithiyan\Downloads\dark-ac`.

## 3. Verified baseline before the upgrade (2027-01-01)

- `cargo fmt --check` clean, `cargo clippy --workspace --all-targets` 0 warnings, **133 Rust tests** + **15 frontend tests** passing (`npm.cmd run typecheck`, `npm test`, `npm run build` pass).
- Release exe (`target/release/darkac-app.exe`, 6,934,016 bytes) launched and driven through the real desktop: all 15 pages rendered; Quick Scan (1.7 s, 158 findings) and Deep Scan (18.7 s, 529 findings) completed through the GUI; Live Monitoring start/pause/resume/stop captured real process and file events; JSON export validated (529 findings); Settings save/restore; Scan History comparison; catalogue search and F01-09 rule jump.
- Five GUI-test bugs were fixed in that pass (Dashboard `tri_state` labels, Process Explorer lazy modules, Active-rules provenance hint, chart axis clipping, `W-PE-DEBUG-PATH` bare PDB names). See `TEST_REPORT.md` "Update 2027-01-01".
- Catalogue snapshot before the upgrade: **69 active, 192 partial, 499 not implemented, 760 items, 105 built-in rules mapped**.
- Test host: Windows 10 Home 22H2 x64 (build 19045.6466), elevated session, 1920×1080 @125%.

## 4. What exists vs. the master prompt

| Prompt area | Existing DARK AC state (before upgrade) |
|---|---|
| §3 Process/thread engine | Process snapshot with path/signature/SHA-256/token flags; masquerade, lineage, elevated-user-path checks; Live Monitoring process start/end events. No thread inventory/start-address analysis, no handle/cross-process access analysis, no injection/hollowing indicators. |
| §4 Memory integrity | **Nothing** — project explicitly did not read process memory; all 50 F02 catalogue items `not_implemented`. |
| §5 DLL/module | Module list via PSAPI (lazy in Process Explorer); `W-SUSPICIOUS-MODULE`, `W-UNSIGNED-MODULE`, `W-GAME-UNEXPECTED-MODULE`; static PE proxy-DLL/forwarder detection. No load/unload event monitoring, no unlinked/stomping/manual-map indicators. |
| §6 API hooking | **Nothing** (no IAT/EAT/inline hook checks). |
| §7 Kernel/driver | User-mode only: driver service inventory, embedded signature, vulnerable-driver name list, user-writable path. No kernel component/callbacks/objects. |
| §8 Windows security/boot | Secure Boot, HVCI/VBS registry, blocklist, boot options (testsigning/debug/nointegritychecks), IOMMU ACPI tables, hypervisor CPUID, Defender/UAC/firewall state. No TPM/measured-boot parsing, no change history. |
| §9 Hardware/DMA | Registry PCI/display/monitor/input/VM/Thunderbolt inventory, virtual-input device rule, network adapter classification, ACPI DMAR/IVRS presence. No EDID, DMA security level, live device state. |
| §10 Persistence | Autoruns, Winlogon, AppInit, IFEO, COM, associations, tasks, services, PowerShell, SilentProcessExit, ShellExecuteHooks/BHOs. No WMI subscriptions, no shims, no browser extensions. |
| §11 Forensics | Prefetch v30, Amcache inventory, BAM, event logs, USN state, RunMRU, PowerShell history, USB history, file-scan heuristics. No MFT, Shimcache, SRUM, Jump Lists, ShellBags, Recycle Bin, Sysmon, SetupAPI, browser history. |
| §12 Cheat intelligence | User-imported IOC packs (SHA-256, name, path, YARA subset) with provenance; no bundled cheat names/hashes (by design); game baselines. No curated YARA set, no local TI database with updater/versioning beyond packs. |
| §13 Gameplay/input | **Nothing** — no game telemetry, no input hooks; all F13 items `not_implemented`. |
| §14 Network | TCP endpoint lookup for flagged processes (`W-SUSPICIOUS-NETWORK`), hosts/proxy/DNS/firewall/PATH config checks, adapter inventory. No UDP, DNS cache, WFP, routes, per-process attribution beyond flagged processes. |
| §15 Overlay/graphics | Name-based overlay indicators, `INFO-OVERLAY-SOFTWARE`, `W-CAPTURE-EXCLUDED-WINDOW` (`GetWindowDisplayAffinity` metadata). No graphics API hooks, Vulkan layers, DXGI/swap-chain telemetry. |
| §16 AI-assisted correlation | Deterministic `darkac-risk` correlation (same subject, confidence only), legit-software catalog, explainable severity/confidence. No ML model (by design: offline, explainable). |
| §17 Self-protection | None beyond compiled-in rules and pack SHA-256 provenance. |
| §18 Architecture | 105 rules carry id/name/category/severity/confidence/kind/description/recommendation/limitations/evidence. Missing per-rule required-permission/OS-version/test-coverage/doc-ref metadata. |
| §19 Scan modes | Quick, Deep, Custom + Live Monitoring. No dedicated per-domain scan presets. |
| §20 GUI | 15 pages + Catalogue tab. Missing dedicated Thread Analysis, Memory Integrity, DLL/Module, Injection, API Integrity, Kernel, Windows Security, Hardware/DMA, Forensic, Persistence, Network, Overlay, Threat Intelligence, Evidence Explorer pages. |
| §21 Evidence/reporting | Structured evidence on findings (label, value, source), JSON/CSV/HTML/Java DTO exports, 529-finding JSON export validated. No TXT/PDF export, no evidence integrity hashing/validation. |

## 5. Defects, gaps and risks identified

1. **No memory/thread visibility** (biggest functional gap vs. a modern client-side anti-cheat). Feasible in user mode with scoped `VirtualQueryEx` metadata and bounded header reads; page-content hashing and thread start addresses need more invasive access and are deferred.
2. **Process Explorer module signatures unchecked** (`signature: None` in `enumerate_modules`).
3. **Rule metadata** lacks required-permission, supported-OS, test-coverage and doc-reference fields required by prompt §18.
4. **Scan-mode presets** for dedicated domains are not exposed; Deep Scan runs everything (18.7 s on test PC — acceptable but coarse).
5. **No self-protection**: no integrity check of the exe/rules/evidence DB or log-deletion detection.
6. **Export formats**: no TXT/PDF, no evidence-integrity hashing.
7. **Schedule/forensic parsers** (MFT, Shimcache, SRUM, ShellBags, Jump Lists, browser) absent.
8. **Driver display names** can show raw `@inf,%…%` strings (cosmetic); some heuristic rules produce expected False Positives on legitimate software (browsers' RWX JIT pages, `chrome_elf.dll` imports, bare PDB path — the last fixed).
9. **Privacy/safety boundary**: prompts §4/§6/§7 must not be satisfied by indiscriminate memory reading, kernel patching or vulnerable drivers. Any memory inspection must be explicitly scoped, bounded, read-only, permission-failure aware and documented — implemented that way for the first increment.

## 6. Constraints preserved in this upgrade pass

- Existing architecture, crates, UI, storage schema, IOC packs, baselines and rule IDs preserved (no removals, no severity changes to existing rules).
- Windows client-side only; no server, cloud, login or network requirement; offline.
- No kernel driver, no vulnerable driver, no DSE bypass, no injection, no memory writes, no undocumented kernel patching.
- New memory inspection is **scoped** (Deep Scan only; running game processes + flagged/user-writable processes; max 24 processes), **bounded** (VirtualQueryEx metadata + first 64 bytes of private executable regions), **read-only** (no writes, `PROCESS_VM_READ` only for reads) and **honest** (protected/unreadable processes become Collection Issues; never reported as clean).
- Every new rule has tests; catalogue counts recomputed; docs updated.

## 7. Conclusion

DARK AC is a mature, honest, read-only forensic scanner with strong persistence/driver/event-log/static-PE coverage and a verified GUI, but it has no memory-integrity, thread, API-hook, kernel or gameplay-telemetry engines. This upgrade pass implements the first feasible increment — a scoped read-only **Memory Integrity** subsystem (Windows layer, scanner stage, rules, catalogue entries, tests, docs) — and records the complete remaining plan and coverage matrix.
