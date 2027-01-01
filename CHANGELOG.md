# Changelog

All notable changes to DARK AC are recorded here. The format follows Keep a Changelog; versions use semantic versioning.

## [Unreleased] — 2026-12-29

### Added

- **Detection capability catalogue (20 families, 760 items)** embedded offline from `crates/darkac-rules/data/detection_catalogue.json` (`darkac.detection-catalogue.v1`). Every item carries a coverage status (`active` / `partial` / `not_implemented`), data sources, a specific note and, where covered, mapped built-in rule IDs; each family cites HTTPS research sources (MITRE ATT&CK, Microsoft Learn, Khronos Vulkan Loader). Coverage after all 2027-01-01 increments (memory integrity + self-protection): **69 active, 207 partial, 484 not implemented**; all **111 built-in rules** are mapped.
- **Detection expansion (26 new built-in rules, 79 → 105 rules: 19 Information, 73 Warning, 13 Detection; plan in `docs/DETECTION_EXPANSION_PLAN.md`):**
  - **Static PE and file content:** bounded PE32/PE32+ parser (`darkac-windows::pe` — headers, sections, entropy, imports, exports/forwarders, CodeView PDB path, overlay) driving `W-PE-STRUCTURE-ANOMALY`, `W-PE-EXECUTABLE-SECTION`, `W-PE-IMPORT-ANOMALY`, `W-PE-PROXY-DLL`, `W-PE-OVERLAY`, `W-PE-DEBUG-PATH`, plus `W-FILE-MAGIC-MISMATCH` for magic-vs-extension contradictions. Files are only read, never mapped or executed; 300 executables per scan and 32 MB per file caps are recorded as Collection Issues. Integrated with hashing/ADS in `checks/files.rs` via shared-budget `analyze_file_with_budget`.
  - **Process checks:** `W-PROCESS-MASQUERADE` (standard Windows process name outside System32/SysWOW64 is High; name/image-file mismatch is Medium), `W-PROCESS-LINEAGE-ANOMALY` (snapshot parent-child heuristic), `W-PROCESS-ELEVATED-USER-PATH` (elevated administrator or LocalSystem process from a user-writable path). `ProcessInfo` gains `isElevated`/`isSystem` from read-only `OpenProcessToken`/`GetTokenInformation` (`TokenElevation`, `TokenUser` SID `S-1-5-18`).
  - **System, trust and persistence configuration (`darkac-windows::extended`):** `INFO-SYSTEM-BINARY-INTEGRITY` + `W-SYSTEM-BINARY-TAMPER` (embedded signatures of fixed core System32 binaries; catalog-only `unsigned` never flags), `INFO-APP-CONTROL-POLICY`, `W-KNOWNDLL-ANOMALY` (resolving `KnownDLLPath`), `W-LSA-PACKAGE-ANOMALY`, `W-SILENT-PROCESS-EXIT`, `W-SHELL-HOOK-USER`, `W-BHO-USER`, `W-USER-ROOT-CERTIFICATE`, `W-TIME-SYNC-DISABLED`.
  - **Devices, network and window metadata:** `INFO-NETWORK-ADAPTERS`, `INFO-DEVICE-INVENTORY` (PCI/display/monitor/HID/VM/Thunderbolt), `W-VIRTUAL-INPUT-DEVICE`, `W-CAPTURE-EXCLUDED-WINDOW` (`EnumWindows` + `GetWindowDisplayAffinity`, correlated to owning process/image/signature; no capture performed).
  - **PowerShell and logs:** `INFO-POWERSHELL-LOGGING`, `W-POWERSHELL-SCRIPTBLOCK` (suspicious PowerShell Operational 4104 events when the log is readable, otherwise a Collection Issue).
  - Catalogue statuses, mapped rules, data sources and stale gap notes updated for the 26 new rules (69 active / 192 partial / 499 not implemented; 105 mapped rules); `catalogue.rs` snapshot test updated.
- **7 built-in Warning rules from the first catalogue pass (72 → 79 rules: 14 Information, 52 Warning, 13 Detection):**
  - `W-HOSTS-FILE-ENTRY` — non-default hosts-file mappings, aggregated, confidence raised when game/anti-cheat/security/update domains are redirected.
  - `W-PROXY-CONFIGURED` — enabled WinINET proxy or AutoConfigURL PAC script; Medium confidence for loopback/local endpoints.
  - `W-DNS-CONFIG` — static TCP/IP NameServer using loopback, wildcard, private-range, link-local or ULA addresses (public and DHCP-provided DNS ignored).
  - `W-FIREWALL-DISABLED` — Windows Firewall disabled for one or more profiles (High if all three).
  - `W-PATH-ANOMALY` — empty/relative PATH entries, Temp/Downloads/Public entries, or user-writable machine PATH entries before System32.
  - `W-DEFENDER-EXCLUSION` — policy and local Defender exclusions, aggregated and classified broad / user-writable / specific.
  - `W-ADS-DETECTED` — non-default NTFS alternate data streams on files examined by the file scan (names and sizes only; common benign metadata streams ignored).
- **Read-only collectors:** `darkac-windows::files::list_alternate_data_streams` (`FindFirstStreamW`/`FindNextStreamW`), and `darkac-scanner::checks::config` (hosts, proxy/PAC, static DNS, firewall, PATH, Defender exclusions with pure testable helpers and unit tests). Configuration checks run in the `system` stage; the `system` stage now includes `NetworkActivity` category targets.
- **Tauri command** `list_detection_catalogue` returning the catalogue with computed coverage counts; typed frontend API (`listDetectionCatalogue`) and DTOs.
- **Detection Rules → Catalogue tab:** coverage summary, status definitions, family/status filters, full-text search, per-family coverage bars, research source links, data sources, notes and clickable mapped rule IDs that jump to the Rules tab.
- **Documentation:** new [`docs/DETECTION_CATALOGUE.md`](docs/DETECTION_CATALOGUE.md); updated coverage docs, README, architecture, project status and known issues.

### Changed

- Catalog summary and rule counts across docs and UI now reflect 109 built-in rules and the 760-item catalogue.
- `ProcessInfo` serialization includes `isElevated` and `isSystem` (frontend `ProcessInfo` type updated).
- Capture-excluded windows: `WDA_EXCLUDEFROMCAPTURE` (0x11) and `WDA_MONITOR` (0x1) are labelled distinctly; KnownDLL entries are resolved against `KnownDLLPath` and must sit directly in System32/SysWOW64; COM hook dedup prefers user-writable/missing registrations; LSA package paths with `\SystemRoot\`/quotes are resolved.
- File scan records ADS collection failures as one aggregated degraded Collection Issue per scan instead of per file; manual file inspection appends the note to its inspection note.
- `KNOWN_ISSUES.md` removes alternate data stream enumeration from the gap list and documents the remaining ADS and configuration-check limits.

### Fixed — exe logo/icon missing (2027-01-01)

- `src-tauri/icons/icon.ico` was previously assembled with PNG-compressed entries for every size (16–256). Windows only supports PNG-compressed icon entries for 256×256; smaller sizes must be classic 32-bit DIB entries, so Explorer/rc showed the generic blank exe icon. `scripts/make_logo_assets.ps1` now emits 16/24/32/48/64/128 as bottom-up 32-bit BGRA DIB entries (+ AND mask) and keeps PNG only for 256×256 (also fixed PowerShell byte-array unrolling while assembling the ICO). Verified: `icon.ico` parses at 16/32/48/256, `ExtractAssociatedIcon` on the built exe returns the DARK logo at 32×32, and the signed exe still passes `--self-check` (`ok=true`, exit 0) and logs `self_integrity ok=true` on launch.
- Rebuilt artifacts: `darkac-app.exe` = `portable/DARK AC.exe` 14,352,384 bytes, SHA-256 `226B6441E7E3DD235659FDAAC3807E07BDE72A9957C55B2715280BA7AF602F55`; installer 10,417,545 bytes, SHA-256 `9892979570B0047AC0A861C8A1F13CB172376C28CF23BD2EC1E6352FEEE22E0D`.

### Added — anti-tamper / anti-crack self-protection (2027-01-01)

- **`crates/darkac-windows/src/selfguard.rs`**: embedded `.dkguard` guard slot (magic + 32-byte tag + reserved) with obfuscated key-derivation; keyed on-disk SHA-256 over the executable (tag field and PE `.rsrc` zeroed); in-memory `.text` vs disk `.text` byte comparison (detects runtime patches, inline hooks, software breakpoints); `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` on the own process; `verify()` → `SelfGuardReport`.
- **`scripts/sign_exe_integrity.mjs`** (runs via `beforeBundleCommand` in `tauri.conf.json`, manual use + `--verify`): scrubs `RSDS … *.pdb` debug paths from the exe, computes the keyed digest and writes the 32-byte tag into the guard slot. `dumpbin`/Zword: PDB path string count 1 → 0; `.dkguard` section present at `0x140d88000`.
- **App integration**: `SelfIntegrity` DTO + `self_integrity_report()` (adds rule/catalogue invariants: 111 rules, 760 items, 20 families, 111 mapped), `get_self_integrity` command, `--self-check [out.json]` CLI (exit 0 ok / 2 tampered), startup log `self_integrity`, `apply_self_protection()` appends `T-SELF-INTEGRITY-FAILURE` (Detection) / `W-SELF-DEBUGGER-ATTACHED` (Warning) to saved scan results and recomputes stats/integrity. UI: red "Integrity check failed — treat every result from this build as untrusted" banner on every page when `ok=false`; debugger notice.
- **2 new rules (111 total: 20 Information, 77 Warning, 14 Detection):** `T-SELF-INTEGRITY-FAILURE`, `W-SELF-DEBUGGER-ATTACHED`; catalogue F08-07/08/21/23/26 → partial (69 active / 207 partial / 484 not implemented / 111 mapped rules); catalogue snapshot test updated.
- **Build hardening:** release profile `lto = "fat"`, `codegen-units = 1` (still `strip`, `panic = "abort"`, `+crt-static`); REA/Ghidra procedure count 14,927 → 9,126 and strings 6,696 → 5,439 on the hardened exe.
- **Docs/evidence:** new `docs/SECURITY_HARDENING.md` (threat model, layers, verified behaviour, honest limits); REA evidence bundle `docs/DARK_AC_REA_EVIDENCE.json`.
- **Verified:** signed exe `--self-check` ok (exit 0); 1-byte tamper in embedded logo data → exit 2 `executable digest mismatch`, GUI red banner, log `self_integrity warn ok=false`, Quick Scan saved 2 detections (normal 1 + `T-SELF-INTEGRITY-FAILURE`); clean relaunch → `ok=true`, no banner. 141 Rust tests + 15 frontend tests passing. Artifacts: `darkac-app.exe` = `portable/DARK AC.exe` 14,352,384 bytes SHA-256 `3FDD1D47648072DBADE201C8A296A3B6C73A868C19D6E4788F2DD0EEC6972B4B`; installer 10,418,428 bytes SHA-256 `96E16E86C9A7080104B32792D820227D3558170589DD95BAD94ABF456359A2CD`.

### Changed — portable single-file exe (2027-01-01)

- Portable executable is now verified to run as a lone file on a fresh profile: copied `DARK AC.exe` into an empty folder, moved the app's `%APPDATA%` / `%LOCALAPPDATA%` data aside (fresh-machine simulation) and launched it. It created `dark-ac.db` (all tables), `logs\dark-ac.log` (`app_started`), `baselines\` and the WebView2 `EBWebView` folder automatically; the Dashboard rendered the first-run empty state and a Quick Scan completed through the GUI (170 findings: 1 detection / 158 warnings / 11 information, 2.2 s, scan ID `3369ffef-…`), persisted to the new database (1 scan, 170 findings). Original data was restored afterwards.
- Added `.cargo/config.toml` with `+crt-static` for `x86_64-pc-windows-msvc` (static C runtime; exe imports only base Windows DLLs and the OS UCRT API sets — no `VCRUNTIME140.dll`/`MSVCP140.dll`, no .NET, no installer files).
- Added `portable/DARK AC.exe` (single-file copy ready to send) and a **Portable use** section to `README.md` (Windows 10/11 x64; the only OS component needed is the Microsoft Edge WebView2 Runtime, built into Windows 11 and shipped with Edge on Windows 10; first run creates per-user data automatically; runs as standard user).
- Rebuilt artifacts: `darkac-app.exe` / `portable/DARK AC.exe` 14,845,440 bytes, SHA-256 `E12EFD4F2707395B07A13FE0F2211C9A161A1C4828C399761CA569DE75699A72`; installer 10,373,348 bytes, SHA-256 `ABDADDFF175CBBEA65A10BBD078CEB67CF27E68F747A7102A9B3B44DFA6F7F3C`.

### Added — animated DARK logo (2027-01-01)

- **Animated logo mark:** the supplied 350×350 / 180-frame animated GIF is now the DARK AC logo — `src/assets/logo-dark.gif` (plus `logo-dark.png`, the brightest frame, as static fallback). New `LogoMark` component (`src/components/LogoMark.tsx`) renders the GIF with a soft red glow pulse and a periodic diagonal sheen (`logo-breathe` / `logo-sheen` in `src/index.css`); when the Settings "Animations" toggle is off (or `prefers-reduced-motion`), the static frame is shown and the CSS pulse is disabled.
- Wired into the sidebar header (40 px), the non-desktop splash/guard card (56 px) and the About page identity card (56 px), replacing the previous "AC" letter tiles. About page scope text updated for the scoped memory-integrity check.
- **App icons regenerated** from the logo frame via `scripts/make_logo_assets.ps1`: `src-tauri/icons/{32x32.png,128x128.png,128x128@2x.png,icon.png,icon.ico}` (multi-resolution 16–256 ICO), so the exe, window/taskbar icon and NSIS installer use the same logo.
- Release rebuilt (`darkac-app.exe` 14,705,664 bytes, SHA-256 `83F1A009E4470F851907884F87E9D08E00DD4712E6FC1141CE534740BF8F94AF`; installer 10,232,683 bytes, SHA-256 `613F317BF4B5FA07B85A59D4FFFD578605D2B93EC4CCCABEB334EC811CBE676E`). The embedded GIF adds ~7.7 MB to the exe/installer.
- Verified in the running exe: sidebar and About page show the logo; two 48×48 captures of the sidebar logo tile 0.9 s apart differed in 1136 of 2304 pixels (GIF + glow animation playing).
- **Sidebar credit line:** the subtitle under the DARK AC name changed from "Game Integrity Platform" to "Created By : Adithiyan/red.fanboy". It keeps the original single-line subtitle styling (`text-[10.5px] leading-tight text-muted`, no wrap); the header row padding/gap was trimmed slightly (`px-3.5`, `gap-2`) and the subtitle tracking set to `-0.02em` so the longer credit fits on one line exactly like the old subtitle. Release rebuilt (`darkac-app.exe` 14,705,664 bytes, SHA-256 `A334FCF9893CB45850B3E41754F91590B95A679905A83C6999EEF84455252588`; installer 10,232,370 bytes, SHA-256 `6EE44C19F59BAC610786E4DC4E39054CFB53399010801A577FFD0C37334C412D`) and verified in the GUI.

### Added — scoped memory integrity (2027-01-01 master-prompt upgrade pass)

- **Windows memory layer** `crates/darkac-windows/src/memory.rs`: `inspect_process_memory(pid)` (VirtualQueryEx committed-region metadata: base, size, protection label, private/mapped/image type, executable/writable/guard flags; capped at 8192 regions), `enumerate_module_ranges(pid)` (EnumProcessModulesEx + GetModuleInformation-style ranges), and a bounded `ReadProcessMemory` header check (first 64 bytes of private executable regions: MZ + bounded PE signature). Pure `protection_info`/`region_type_label` decoders. New `windows` crate features `Win32_System_Memory`, `Win32_System_Diagnostics_Debug` (no new crates).
- **Scanner stage** `crates/darkac-scanner/src/checks/memory.rs`: deep-only `memory` stage ("Memory integrity (scoped)", category `OverlayMemory`); scope selector = running game processes (13 adapters) + processes flagged by generic name heuristics or user-writable image location, max 24 per scan; per-scoped-process findings for RWX regions, executable regions outside loaded module ranges, and private executable regions with MZ/PE headers; `INFO-MEMORY-INTEGRITY` summary; Collection Issues for unreadable processes and unavailable module ranges. Quick Scan excludes the stage.
- **4 new built-in rules (109 total: 20 Information, 76 Warning, 13 Detection):** `INFO-MEMORY-INTEGRITY`, `W-MEM-RWX-REGION`, `W-MEM-UNBACKED-EXEC-REGION`, `W-MEM-PRIVATE-PE-IMAGE`.
- **Catalogue:** F01-43, F01-44, F01-45, F02-01, F02-04, F02-05, F02-06, F02-07, F02-39, F02-42 moved to `partial` with mapped rules, data sources and honest notes → **69 active, 202 partial, 489 not implemented, 109 mapped rules**; `catalogue.rs` snapshot test updated.
- **Upgrade artifacts:** `docs/DARK_AC_UPGRADE_AUDIT.md` (Phase 0 audit), `docs/DARK_AC_IMPLEMENTATION_PLAN.md` (dependency-aware 23-phase plan with implemented/next/privileged/game-telemetry status), `docs/DARK_AC_COVERAGE_MATRIX.md` (332 prompt capabilities classified: 24 IMPLEMENTED, 120 PARTIALLY_IMPLEMENTED, 155 MISSING, 18 REQUIRES_PRIVILEGED_COMPONENT, 15 REQUIRES_GAME_SPECIFIC_TELEMETRY).
- **Tests (+5 Rust → 138):** protection/type decoders, own-process region inspection + module ranges, invalid-PID error handling, memory scope selector, region overlap and classification (guard pages, module-backed clean, unknown module ranges).

### Fixed (2027-01-01 GUI test of the release exe)

- Dashboard system security status showed `Test Signing` and `Kernel Debugging` as "Enabled" (green) while they were actually disabled; labels now reflect the actual setting (the hypervisor entry reads Present / Not detected) and a unit test covers `tri_state`.
- Process Explorer now loads a process's modules on demand — new async Tauri command `list_process_modules(pid)` (blocking pool), `api.listProcessModules`, and lazy loading with loading/error states in `ProcessExplorer.tsx` — instead of always showing 0 modules.
- Detection Rules "Active rules" hint counted all rules as imported-pack rules because provenance was compared against `"builtin"` instead of `"built-in"`.
- Dashboard scan-activity chart no longer clips 4-digit Y-axis labels (left margin 0).
- `W-PE-DEBUG-PATH` no longer flags bare relative PDB names such as `darkac-app.pdb`; only absolute user-writable PDB paths are reported.

## [1.0.0] — 2026-12-27

First complete release.

### Added

- **Rust workspace** with 9 crates: `darkac-core`, `darkac-windows`, `darkac-forensics`, `darkac-rules`, `darkac-games`, `darkac-risk`, `darkac-scanner`, `darkac-storage`, `darkac-report`, plus the Tauri 2 application in `src-tauri`.
- **Read-only Windows inspection**: running processes and modules, drivers and services, embedded Authenticode verification, Prefetch v30 parsing, Amcache hive parsing, BAM records, Event Log queries (Security/System/Application/Defender), USN journal state and mounted folders, registry artifacts (autoruns, IFEO, COM, file associations, Winlogon, AppInit, RunMRU, PowerShell history/profile, EventLog config), scheduled tasks, USB device history, security posture (Secure Boot, HVCI/VBS, boot options, vulnerable-driver blocklist, ACPI IOMMU tables, hypervisor), TCP endpoints for suspicious processes, SMBIOS and hardware info.
- **Detection engine**: 72 documented built-in rules (14 Information, 45 Warning, 13 Detection); every finding carries evidence, source, path/PID, SHA-256, timestamps, confidence, related findings, recommendation, limitations and a severity explanation; collection issues recorded for every unavailable source.
- **False-positive handling**: legitimate-software catalog, context downgrades, correlation that raises confidence but never severity, and user allowlists (hash / path / name) that downgrade findings to Information with a visible explanation.
- **IOC rule packs** (`darkac.ioc-pack.v1`): SHA-256, file-name, path-fragment and YARA-subset matching with strict import validation, stored provenance, author, version and pack SHA-256. No built-in cheat hashes or cheat names.
- **13 game adapters** (CS2, Valorant, Fortnite, Minecraft, FiveM, Rust, R6 Siege, Roblox, PUBG, Apex Legends, Call of Duty, DayZ, Palworld) with install/launcher discovery, capability matrix, Minecraft mod folder review, FiveM plugin folder review, trusted-baseline comparison and per-game notes.
- **Scan modes**: Quick, Deep and Custom with real progress from completed work units, cancellation support and a panic guard in the scan worker.
- **SQLite local history**: scans, findings, settings, allowlist, rule packs, game profiles; scan comparison; delete scan; clear history; clear all data with the confirmation string `CLEAR ALL DARK AC DATA`.
- **Exports**: JSON (`darkac.export.v1`), CSV (formula-neutralised), standalone offline HTML report, and a generated Java DTO source file.
- **Live monitoring**: filesystem watcher on installed game folders and `%TEMP%`, new-process evaluation, driver and security-posture deltas, pause/resume/stop, event timeline in memory.
- **Tauri 2 desktop app** with 15 pages: Dashboard, Quick Scan, Deep Scan, Live Monitoring, Game Detection, Process Explorer, Driver Analysis, File Analysis, Registry Analysis, Hardware Analysis, Detection Rules, Scan History, Reports, Settings, About DARK AC; Investigation Center drawer; toast notifications; desktop-only guard.
- **Apple-inspired dark UI**: graphite/obsidian/slate themes, glass surfaces, rounded cards, Framer Motion transitions (can be disabled), Recharts analytics, Lucide icons.
- **Tests**: 95 Rust tests and 15 frontend tests (110 total), all passing; workspace clippy clean; formatting clean.
- **Documentation**: `README.md`, `ARCHITECTURE.md`, `DEVELOPMENT_GUIDELINES.md`, `DETECTION_COVERAGE.md`, `PROJECT_STATUS.md`, `TEST_REPORT.md`, `SECURITY_REPORT.md`, `KNOWN_ISSUES.md`, `CHANGELOG.md`, and `docs/{DETECT_AC_RESEARCH,DETECTION_COVERAGE,DETECTION_ENGINE_ARCHITECTURE,IOC_PACKS,REPORT_SCHEMAS}.md`.

### Fixed during development

- Prefetch signature marker byte order (real files were rejected).
- Amcache FileId NUL/escape parsing; SMBIOS field offsets for serial and UUID.
- User-writable path classification for other user profiles and custom folders; non-PE files reported as `unsigned` instead of `invalid` signature.
- HTML report timeline test fixture; rule pack, YARA and path-matching test fixtures.
- Invalid CSS rule generated from a Tailwind candidate picked up from a regex literal.
- All clippy warnings across the workspace.

### Known limitations

See `KNOWN_ISSUES.md`. Main items: GUI not visually inspected during QA, no automated end-to-end scan test, installer not run, live monitoring not runtime-tested, admin-only sources unavailable to standard users, embedded-only signature checks, no memory scanning or kernel drivers (by design).
