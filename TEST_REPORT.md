# Test Report

Test date: 2026-12-27 (release QA); updated 2026-12-29 (detection catalogue and 7 new rules; detection expansion) and 2027-01-01 (GUI end-to-end test of the release exe). Environment: Rust 1.100.1 (MSVC), Node.js 26.15.0, npm 11.21.3. All commands were run in `dark-ac/`. The 2027-01-01 GUI run was on Windows 10 Home 22H2 x64 (build 19045.6466), 1920×1080 at 125% scaling, elevated (administrator) session.

## Update 2027-01-01 — anti-tamper / anti-crack self-protection

Implemented and verified layered self-protection (details in `docs/SECURITY_HARDENING.md`):

- **REA + Zword analysis before hardening:** opened `target/release/darkac-app.exe` (sha256 `e12efd4f…`) in REA (`open_binary`, `binary_overview`: image base `0x140000000`, segments Headers/.text/.rdata/.data/.pdata/.rsrc/.reloc, 14,927 procedures, 6,696 strings) and Zword (`find_string`: rule IDs and the embedded catalogue JSON are plaintext and trivially locatable; `darkac-app.pdb` present).
- **Hardening added:** `.dkguard` guard slot + keyed on-disk SHA-256 (tag & `.rsrc` zeroed), in-memory `.text` vs disk compare, `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`, rule/catalogue invariants (111 rules / 760 items / 20 families / 111 mapped), `--self-check` CLI, UI tamper banner, scan-result injection (`T-SELF-INTEGRITY-FAILURE`, `W-SELF-DEBUGGER-ATTACHED`), automatic signing via Tauri `beforeBundleCommand`, PDB path scrubbing, fat LTO + single codegen unit.
- **Post-hardening Zword/REA:** new exe sha256 `3fdd1d47…`; `.dkguard` segment at `0x140d88000`; `T-SELF-INTEGRITY-FAILURE` present; `darkac-app.pdb` hits = 0; procedures 14,927 → 9,126, strings 6,696 → 5,439. Evidence exported to `docs/DARK_AC_REA_EVIDENCE.json`; binary closed with snapshot `%TEMP%\opencode\darkac-hardened.rea-snapshot`.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets` | Pass, 0 warnings |
| `cargo test --workspace` | **141 passed, 0 failed** (was 138; +3 `darkac-windows::selfguard` tests: guard slot magic, tag location/ambiguity, `verify()` own `.text` == disk) |
| `npm.cmd run typecheck`, `npm.cmd test`, `npm.cmd run build` | Pass; 15 frontend tests |
| `npm.cmd run tauri build` (fat LTO, signer hook) | Exit 0; signer output: `signed … pdbs_scrubbed=1 | sha256=3fdd1d47…`; final exe hash equals signed hash |
| `node scripts/sign_exe_integrity.mjs --verify` | `ok: true` |
| `darkac-app.exe --self-check out.json` | Exit 0; `ok/fileOk/memoryTextOk/rulesOk=true, debuggerAttached=false, guarded=true` |
| Tamper test A (byte flip in `.rdata` import thunk area) | Windows loader rejected the broken exe ("Entry Point Not Found: LoadLibraryExW") — invalid patch location, not an app defect |
| Tamper test B (byte flip inside embedded logo GIF in `.rdata`) | App starts → `--self-check` exit 2 `fileOk=false details=["executable digest mismatch"]`; GUI shows red "Integrity check failed" banner; log `self_integrity level=warn ok=false`; Quick Scan saved 2 detections (normal 1 + `T-SELF-INTEGRITY-FAILURE`) |
| Clean portable exe launch | log `self_integrity level=info ok=true file_ok=true memory_text_ok=true rules_ok=true debugger_attached=false guarded=true`; no banner |
| Artifacts | `darkac-app.exe` = `portable/DARK AC.exe` 14,352,384 bytes SHA-256 `3FDD1D47648072DBADE201C8A296A3B6C73A868C19D6E4788F2DD0EEC6972B4B`; installer 10,418,428 bytes SHA-256 `96E16E86C9A7080104B32792D820227D3558170589DD95BAD94ABF456359A2CD` |

Honest limit: client-side protection raises the cost of cracking and makes casual patching/rule edits detectable (banner, log, injected Detection finding, `--self-check` exit 2), but no offline unsigned client-side binary can be made truly uncrackable; Authenticode signing + publisher-signature verification is the recommended next step.

## Update 2027-01-01 — portable single-file exe verification

Goal: the portable exe can be sent as a single file and used without any other requirements.

- `.cargo/config.toml`: `+crt-static` for `x86_64-pc-windows-msvc`; `dumpbin /dependents` shows only base Windows DLLs + OS UCRT API sets (`api-ms-win-crt-*`), no `VCRUNTIME140.dll` / `MSVCP140.dll`.
- `portable/DARK AC.exe` copied next to `target/release/darkac-app.exe` (identical SHA-256 `E12EFD4F2707395B07A13FE0F2211C9A161A1C4828C399761CA569DE75699A72`, 14,845,440 bytes); installer 10,373,348 bytes, SHA-256 `ABDADDFF175CBBEA65A10BBD078CEB67CF27E68F747A7102A9B3B44DFA6F7F3C`.
- Fresh-machine simulation: copied only `DARK AC.exe` into an empty `%TEMP%\darkac-portable-test` folder, renamed `%APPDATA%\com.darkac.desktop` and `%LOCALAPPDATA%\com.darkac.desktop` aside, launched with that working directory.
  - Process started (window title "DARK AC"), `%APPDATA%\com.darkac.desktop` created automatically with `dark-ac.db` (tables scans, findings, settings, allowlist, rule_packs, game_profiles), `logs\dark-ac.log` (`app_started`), `baselines\`; `%LOCALAPPDATA%\com.darkac.desktop\EBWebView` created.
  - First-run Dashboard rendered ("No scan has been run yet", 0 stored scans, security posture populated, animated logo + single-line credit visible).
  - Quick Scan through the GUI completed in 2.2 s (scan ID `3369ffef-42d3-45af-a343-fdd8b46f8d80`): 170 findings = 1 detection / 158 warnings / 11 information, 744 work units, 9 modules; result page rendered.
  - Database verified: 1 scan, 170 findings persisted with the matching scan ID. Log had no warnings/errors.
  - App closed, temporary fresh data removed, original `%APPDATA%`/`%LOCALAPPDATA%` data restored, temp test folder removed.
- Remaining OS prerequisite (cannot be embedded in one portable exe): Microsoft Edge WebView2 Runtime — built into Windows 11 and shipped with Edge on Windows 10; Windows 10/11 x64 target. No installer, no admin rights, no .NET, no VC++ redistributable, no extra files needed.

## Update 2027-01-01 — animated DARK logo

The supplied animated GIF logo (350×350, 180 frames) was installed as the DARK AC brand mark: `src/assets/logo-dark.gif` + static fallback `src/assets/logo-dark.png`, `LogoMark` component (`src/components/LogoMark.tsx`) with red glow pulse + diagonal sheen CSS animation, wired into the sidebar (40 px), non-desktop splash card (56 px) and About page (56 px); app icons regenerated (`scripts/make_logo_assets.ps1`) to `src-tauri/icons/*`. When Settings → Animations is off (or `prefers-reduced-motion`), the static frame is shown and the CSS pulse is disabled.

| Check | Result |
|---|---|
| `npm.cmd run typecheck` | Exit 0 |
| `npm.cmd test` | 15 passed, 0 failed |
| `npm.cmd run build` | Exit 0; `dist/assets/logo-dark-*.gif` (7.68 MB) and `logo-dark-*.png` emitted |
| `npm.cmd run tauri build` | Exit 0; `darkac-app.exe` 14,705,664 bytes, SHA-256 `83F1A009E4470F851907884F87E9D08E00DD4712E6FC1141CE534740BF8F94AF`; installer 10,232,683 bytes, SHA-256 `613F317BF4B5FA07B85A59D4FFFD578605D2B93EC4CCCABEB334EC811CBE676E` |
| Exe icon fix (2027-01-01) | `icon.ico` rebuilt as classic 32-bit DIB entries for 16/24/32/48/64/128 + PNG 256 (previously PNG-only, which left the exe without a visible logo); verified `System.Drawing.Icon` loads all sizes, `ExtractAssociatedIcon` on the built exe returns the DARK logo, signed exe `--self-check` exits 0 with `ok=true`, portable relaunch logs `self_integrity ok=true`. Artifacts: `darkac-app.exe` = `portable/DARK AC.exe` 14,352,384 bytes SHA-256 `226B6441E7E3DD235659FDAAC3807E07BDE72A9957C55B2715280BA7AF602F55`; installer 10,417,545 bytes SHA-256 `9892979570B0047AC0A861C8A1F13CB172376C28CF23BD2EC1E6352FEEE22E0D`. |
| GUI check (desktop automation) | New exe launched; sidebar and About page show the animated logo; two 48×48 captures of the sidebar logo tile 0.9 s apart differed in 1136 / 2304 pixels → GIF + glow animation confirmed playing. No Rust source changes in this update (138 Rust tests remain passing). |
| Sidebar credit line | The subtitle under "DARK AC" changed from "Game Integrity Platform" to "Created By : Adithiyan/red.fanboy" and keeps the original single-line 10.5px muted subtitle style (`whitespace-nowrap`, tracking `-0.02em`; header padding `px-3.5`, gap `gap-2`). Typecheck/build/tests green; exe + installer rebuilt (`darkac-app.exe` 14,705,664 bytes, SHA-256 `A334FCF9893CB45850B3E41754F91590B95A679905A83C6999EEF84455252588`; installer 10,232,370 bytes, SHA-256 `6EE44C19F59BAC610786E4DC4E39054CFB53399010801A577FFD0C37334C412D`) and verified on screen in the running exe — the credit renders as one line under DARK AC, no truncation. |

## Update 2027-01-01 — master-prompt upgrade pass: scoped memory integrity

First increment of the 23-phase master prompt (see `docs/DARK_AC_UPGRADE_AUDIT.md`, `docs/DARK_AC_IMPLEMENTATION_PLAN.md`, `docs/DARK_AC_COVERAGE_MATRIX.md`). Added the scoped, read-only memory-integrity stage (Deep Scan only; running game processes + flagged/user-writable processes, max 24; `VirtualQueryEx` region metadata, module-range comparison, bounded first-64-byte header read of private executable regions) with 4 new rules (109 total: 20 Information, 76 Warning, 13 Detection) and 10 catalogue items promoted from `not_implemented` to `partial` (69 active / 202 partial / 489 not implemented; 109 mapped rules).

| Check | Command | Result |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` | Exit 0 |
| Rust lints | `cargo clippy --workspace --all-targets` | Exit 0, 0 warnings |
| Rust tests | `cargo test --workspace` | **138 passed, 0 failed** |
| Frontend types/tests/build | `npm.cmd run typecheck`, `npm.cmd test`, `npm.cmd run build` | Pass; 15 tests passed |
| Desktop release build | `npm.cmd run tauri build` | Exit 0; portable exe and NSIS installer rebuilt (hashes in `PROJECT_STATUS.md`) |

New Rust coverage (5 additional tests, 133 → 138): `darkac-windows` 50 → 53 — memory protection/region-type decoders, own-process region inspection + module ranges (executable region overlapping a module), invalid PID error handling; `darkac-scanner` 21 → 23 — memory scope selector (game process / user-writable / name heuristic / cap / exclusions), region overlap + classification (guard pages excluded, module-backed clean, unknown module ranges silent). `darkac-rules` stays 29 with the catalogue snapshot updated to 69/202/489 and 109 mapped rules. Per-crate counts: darkac-app lib 1, forensics 15, games 3, report 4, risk 4, rules 29, scanner 23, storage 6, windows 53 = **138 Rust + 15 frontend = 153 automated tests**. The rebuilt release exe was not re-driven through the GUI in this increment (no frontend or command-surface change since the 2027-01-01 GUI run; new findings appear in Deep Scan results, Investigation drawer and reports automatically).

## Update 2027-01-01 — GUI end-to-end test of the release exe

The rebuilt `target/release/darkac-app.exe` was launched and driven through the real desktop with the `claw-desktop-control` skill (screenshots + observation log). Every page was opened and the main workflows were exercised:

| Area | Result |
|---|---|
| App launch / shell | Starts, window "DARK AC" (1818×1015 physical px), sidebar with all groups (Overview / Scanning / Investigation / Library / Application), footer "Read-only · Offline, Version 1.0.0, No account needed" |
| Dashboard | Renders latest scan, stored-scans count (13), suspicious processes/drivers, game coverage, live-monitoring state, 14-day scan-activity chart, system security status |
| Quick Scan (through GUI) | Completed in 1.7 s: 158 findings = 1 detection / 146 warnings / 11 information, 718 work units, 9 modules; result header, score explanation, top-deduction chips, findings tabs/filter worked |
| Deep Scan (through GUI) | Completed in 18.7 s: 529 findings = 1 detection / 515 warnings / 13 information, 35,058 work units, 11 modules; live progress card with work-unit progress and working Cancel button; new static-PE rule `W-PE-IMPORT-ANOMALY` fired on real files |
| Investigation drawer | Opens on finding click; severity/confidence, rule ID, description, why-flagged, severity explanation, identity (finding ID, rule ID, confidence), evidence table with sources, recommended step, limitations, false-positive/allowlist guidance, Copy path / Copy JSON |
| Live Monitoring | Start → Monitoring (3 s interval, snapshots and events counted), real events captured in the timeline (process started/ended, executable created `darkac_monitor_probe.bat` with "no heuristic, IOC or YARA-subset rule matched", temp script removals) → Pause (status Paused, Resume/Stop) → Resume → Stop (toast "Live monitoring stopped.", footer restored) |
| Detection Rules | Rules tab (106 active = 105 built-in + 1 imported pack rule; hint "105 built-in · 1 from imported packs"), rule row expansion (description, recommendation, limitations, provenance); Catalogue tab: 69 active / 192 partial / 499 not implemented, 261 covered, 105 mapped rules, 20 families; search "Unexpected administrator" → F01-09 Partial with `W-PROCESS-ELEVATED-USER-PATH`, data-source chips and research links; clicking the rule chip jumped to the Rules tab filtered & expanded on that rule |
| Process Explorer | 210 processes (All / User-writable 11 / Unsigned 45 / Invalid 0), filter by name/PID/path, detail panel; lazy module loading now lists 65 loaded modules for its own PID with path, size, location |
| Driver Analysis | 395 driver services, 170 running, 0 vulnerable / invalid / user-writable; filters and search; table with type/start/state/image |
| File Analysis | Empty-path validation banner; single-file inspection of `darkac-app.exe`: metadata, SHA-256 matching the artifact hash, UNSIGNED signature, 0 findings after the PDB-path fix |
| Registry Analysis | 2 autoruns, 227 scheduled tasks (58 hidden), 500 COM entries, 4 associations, 75 findings; tabs and findings filter |
| Hardware Analysis | System, CPU/memory/GPU, SMBIOS identity, TPM "Unknown — not queried", platform security posture (Secure Boot Disabled, Test Signing Disabled), 33 USB devices |
| Game Detection | 13 adapters (0 installed / 0 running), CS2 detail with install locations, process notes and capability matrix; "Run game check" wrote `game=cs2 findings=0 game_checked` to the log |
| Scan History | 13 scans listed; two-scan comparison (Quick base → Deep newer): score change 0, 394 new / 29 resolved / 84 persisting findings |
| Reports | JSON export through the native Save dialog: 1,465,246 bytes, `schema: darkac.export.v1`, 529 findings (1 detection / 515 warning / 13 information), new `W-PE-*` findings present; "Export complete" panel with path, format, size, count and Open location |
| Settings | Animations toggled off → Save → "✓ Saved" + toast "Settings saved locally." + log `settings_saved animations=false`; toggled back on → Save → log `settings_saved animations=true` |
| About DARK AC | Version 1.0.0, Schema 1.0.0, principles, false-positive philosophy, local data locations, disclaimer |

Bugs found during the GUI test and fixed in the same pass:

1. **Dashboard security status labels inverted for "bad-when-enabled" settings.** `Test Signing` and `Kernel Debugging` were shown as "Enabled" (green) while they were actually disabled, because `tri_state()` in `src-tauri/src/lib.rs` returned the "Enabled" label from the good/bad flag instead of the actual value. Fixed: labels now reflect the real setting (Disabled is green for these); the hypervisor entry uses Present / Not detected; unit test added.
2. **Process Explorer "Loaded modules" was always empty** (`list_processes` never populates modules). Fixed: new async Tauri command `list_process_modules(pid)` (runs on the blocking pool), `api.listProcessModules`, and lazy per-process loading with loading/error states in `ProcessExplorer.tsx`.
3. **Detection Rules "Active rules" hint read "0 built-in · 106 from imported packs"** because the frontend compared provenance against `"builtin"` while the backend emits `"built-in"`. Fixed in `DetectionRules.tsx`.
4. **Dashboard scan-activity chart clipped 4-digit Y-axis labels** (1400 displayed as "400") due to a negative left margin. Fixed (left margin 0).
5. **`W-PE-DEBUG-PATH` flagged bare relative PDB names** (for example `darkac-app.pdb` in the release exe). Fixed: only absolute user-writable PDB paths are flagged (`pdb_path_is_user_writable`) with a unit test.

Re-validated after the fixes:

| Check | Command | Result |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` | Exit 0 |
| Rust lints | `cargo clippy --workspace --all-targets` | Exit 0, 0 warnings |
| Rust tests | `cargo test --workspace` | **133 passed, 0 failed** |
| Frontend types | `npm.cmd run typecheck` | Exit 0 |
| Frontend tests | `npm.cmd test` | **15 passed, 0 failed** (2 files) |
| Frontend production build | `npm.cmd run build` | Exit 0, no warnings, `dist/` written |
| Desktop release build | `npm.cmd run tauri build` | Exit 0; `target/release/darkac-app.exe` (6,934,016 bytes, SHA-256 `8471D86A47E7A117D821127EC8F72073621FA4718019DEEB23BC78738B88962C`) and NSIS installer (2,447,605 bytes, SHA-256 `53C9CD2974799C7ACAD7F32277D48AA40DB7962662A7C0B78E2EF5308F018B68`) rebuilt |

Per-crate Rust counts: `darkac-app` (lib) 1, `darkac-forensics` 15, `darkac-games` 3, `darkac-report` 4, `darkac-risk` 4, `darkac-rules` 29, `darkac-scanner` 21, `darkac-storage` 6, `darkac-windows` 50. Total automated tests: **148** (133 Rust + 15 frontend). The rebuilt exe was relaunched and all five fixes were re-verified in the GUI, followed by a fresh Quick Scan (158 findings, 1D/146W/11I, 1.7 s). The NSIS installer was still not executed.

## Update 2026-12-29 — detection expansion (Batches A–F)

Re-verified after the detection expansion (`docs/DETECTION_EXPANSION_PLAN.md`): bounded static PE parser (`darkac-windows::pe`), extended read-only collectors (`darkac-windows::extended`), read-only process token flags (`isElevated`/`isSystem`), process masquerade/lineage/elevated-user-path checks, static PE and file-magic analysis, PowerShell logging/4104 checks, **26 new built-in rules (79 → 105: 19 Information, 73 Warning, 13 Detection)** and the updated 760-item catalogue (**69 active, 192 partial, 499 not implemented; 105 mapped rules**).

| Check | Command | Result |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` | Exit 0 |
| Rust lints | `cargo clippy --workspace --all-targets` | Exit 0, 0 warnings |
| Rust tests | `cargo test --workspace` | **131 passed, 0 failed** |
| Frontend types | `npm.cmd run typecheck` | Exit 0 |
| Frontend tests | `npm.cmd test` | **15 passed, 0 failed** (2 files) |
| Frontend production build | `npm.cmd run build` | Exit 0, no warnings, `dist/` written |
| Desktop release build | `npm.cmd run tauri build` | Exit 0; `target/release/darkac-app.exe` (6,922,752 bytes, SHA-256 `544A41E017ADE621CF036DC32CA2FB2668A7020BA0C33C5D7F36A16D6D5F3A28`) and `target/release/bundle/nsis/DARK AC_1.0.0_x64-setup.exe` (2,443,885 bytes, SHA-256 `1463A6FC43FF8F2778B45FCC8FBD1F7EAB1D960FEB4CAD31A601C893BC59089A`) built. Neither was launched or installed during this update |

New Rust coverage (20 additional tests, 111 → 131): `darkac-windows` 35 → 50 — static PE parser tests (imports with injection primitives, forwarded exports, CodeView PDB path, overlay), system-directory helpers (`is_under_system_dirs`, `is_in_system_directory`), adapter classification and LSA path resolution, command-path normalisation, PCI vendor / VM vendor / INF string helpers, COM-hook dedup preferring risky registrations, and process token flags matching `helpers::is_elevated()`; `darkac-scanner` 15 → 20 — lineage classifier (legitimate-child filters, path-known requirement, script-host/service/browser parents), expected system process paths, magic-vs-extension mismatch on temp files, static PE scan of a synthetic proxy DLL (forwarded export + overlay + budget exhaustion), and `all_scanner_rule_ids_exist` (every rule-ID literal referenced by scanner sources must exist in the built-in catalog, guarding `util::mk` against panics); `darkac-rules` stays at 29 with the catalogue snapshot test updated to 69/192/499 and 105 mapped rules.

Per-crate counts at this update: `darkac-forensics` 15, `darkac-games` 3, `darkac-report` 4, `darkac-risk` 4, `darkac-rules` 29, `darkac-scanner` 20, `darkac-storage` 6, `darkac-windows` 50. Frontend tests remain 15 passing. The GUI was not visually inspected after this update; no memory-scanning, kernel, injection or network capability was added.

## Update 2026-12-29 — detection catalogue + 7 configuration/ADS rules

Re-verified after adding the 20-family/760-item embedded catalogue, 7 Warning rules, read-only configuration collectors, alternate data stream enumeration, `list_detection_catalogue` and the Detection Rules Catalogue tab:

| Check | Command | Result |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` | Exit 0 |
| Rust lints | `cargo clippy --workspace --all-targets` | Exit 0, 0 warnings |
| Rust tests | `cargo test --workspace` | **111 passed, 0 failed** |
| Frontend types | `npm.cmd run typecheck` | Exit 0 |
| Frontend tests | `npm.cmd test` | **15 passed, 0 failed** (2 files) |
| Frontend production build | `npm.cmd run build` | Exit 0, no warnings, `dist/` written |

New Rust coverage (16 additional tests, 95 → 111): `darkac-rules` 23 → 29 (6 catalogue tests: 20 families / 760 items, sequential unique IDs, every covered item maps to a real built-in rule and all 79 built-in rules are mapped, family metadata and HTTPS sources including rejected-404 checks, totals match family sums, and the JSON serialization shape matches the frontend DTO contract); `darkac-scanner` 6 → 15 (6 configuration-check helper tests for hosts/proxy/PAC/DNS/firewall/PATH/Defender exclusions, 2 alternate-data-stream filtering and detection tests, plus the existing file and plan tests); `darkac-windows` 34 → 35 (alternate data stream enumeration on NTFS with graceful absence).

Per-crate counts at this update: `darkac-forensics` 15, `darkac-games` 3, `darkac-report` 4, `darkac-risk` 4, `darkac-rules` 29, `darkac-scanner` 15, `darkac-storage` 6, `darkac-windows` 35. The 2026-12-27 release build/launch results below were not re-run for this update; no previously verified frontend tests were removed.

## 1. Automated checks and results

| Check | Command | Result |
|---|---|---|
| Rust formatting | `cargo fmt --check` | Exit 0 (clean) |
| Rust lints | `cargo clippy --workspace --all-targets` | Exit 0, 0 warnings, 0 errors |
| Rust tests | `cargo test --workspace` | **95 passed, 0 failed** |
| Frontend types | `npx tsc --noEmit` (`npm run typecheck`) | Exit 0 |
| Frontend tests | `npx vitest run` (`npm test`) | **15 passed, 0 failed** (2 files) |
| Frontend production build | `npx vite build` / `npm run build` | Exit 0, no warnings, `dist/` written |
| Desktop release build | `npm run tauri build` | Exit 0; `target/release/darkac-app.exe` and NSIS installer built |

Total automated tests at 2026-12-27: **110 passed, 0 failed** (updated 2026-12-29 after the catalogue pass: **126 passed, 0 failed** — 111 Rust + 15 frontend; updated again after the detection expansion: **146 passed, 0 failed** — 131 Rust + 15 frontend; updated again after the 2027-01-01 GUI test fixes: **148 passed, 0 failed** — 133 Rust + 15 frontend; updated after the master-prompt memory-integrity increment: **153 passed, 0 failed** — 138 Rust + 15 frontend; see the update sections above).

## 2. Rust test breakdown (95 tests)

| Crate | Tests | What is covered |
|---|---|---|
| `darkac-forensics` | 15 | Prefetch v30 synthetic fixture (parses, rejects bad signature, bad MAM flag, unsupported version, tiny input), live Prefetch file when present, FILETIME conversion, Amcache synthetic hive and live hive when present, non-hive rejection, SMBIOS parsing and truncation, SHA-256 reference vector, file size limit, file read error |
| `darkac-games` | 3 | All 13 adapters registered with unique IDs, every adapter has capabilities and limitations, Steam library parser is safe against malformed input |
| `darkac-report` | 4 | JSON export valid and respects scope, CSV escaping and formula neutralisation, HTML standalone and escaped, Java DTO source contains expected classes |
| `darkac-risk` | 4 | Allowlist downgrade + explanation, correlation links findings and raises confidence but not severity, a single finding is not escalated, integrity score formula deterministic |
| `darkac-rules` | 23 | Built-in catalog IDs unique and well formed, heuristics (word boundaries, double extensions, extension classes, obfuscation patterns), legitimate catalog non-duplicate and case-insensitive, vulnerable driver lookup, allowlist validation and matching, IOC pack parse/validate/reject bad schema + bad hash + missing matcher + Information severity, YARA subset parse/accept/reject and text/hex/wide matching, N-of-them counting, RuleSet hash/name/path/YARA match, SHA-256 test |
| `darkac-scanner` | 6 | Quick plan excludes deep-only stages, deep plan includes all stages, custom plan respects categories and targets, every stage category valid, suspicious-file analysis against synthetic benign and suspicious fixtures, string extraction from a synthetic binary |
| `darkac-storage` | 6 | Save/list/get scans, settings persist and validate, allowlist CRUD validates, rule packs round-trip, compare scans, clear-all-data confirmation boundary |
| `darkac-windows` | 34 | Live read-only checks and parsers: registry helpers, system info, hardware info, process enumeration and current-process modules, bogus PID handling, drivers enumeration and path resolution, service state, driver lookup, signature status classification, unsigned temp file, embedded-signed `explorer.exe` verification, event XML parsing and live channel query, PowerShell pattern parsing, autoruns/associations collection, task XML parsing and UTF-16 decode, task store collection, USB vendor/product parsing and bounded enumeration, USN volume path and mount points, network address/port byte order and enumeration, security posture and boot option parsing, user-writable path classification |
| `darkac-core`, `darkac-app` | 0 | No unit tests; compiled and linted as part of the workspace |

Tests that touch the live machine degrade gracefully: the task-store test accepts an empty result only when a Collection Issue is recorded; the embedded-signature test uses `explorer.exe` and skips only if the binary is absent.

## 3. Frontend tests (15 tests)

| File | Tests | What is covered |
|---|---|---|
| `src/lib/format.test.ts` | 7 | Byte sizes, durations, uptime, percentage clamping, integrity score to tone buckets, middle-shortened hashes, label mapping |
| `src/lib/filters.test.ts` | 8 | Default sort by severity, filter by severity, multi-term text search, filter by category, sort by confidence and name, counts by severity, suggested allowlist entries (hash/path/name), filter by risk class and text |

## 4. Fix history during QA (real defects found and fixed)

| Defect | Fix |
|---|---|
| Prefetch signature marker compared in the wrong byte order, so real Prefetch files were rejected | Corrected the `FILE_INFO_MARKER` value in `darkac-forensics::prefetch`; synthetic and live Prefetch tests now pass |
| Amcache FileId parsing failed on NUL/escaped values | Parser fixed and covered by synthetic fixture test |
| SMBIOS field indices were off (serial, UUID) | Parser fixed and covered by test |
| HTML export test fixture had no timestamped evidence, so the timeline section was not rendered | Added a `time` evidence entry to the fixture |
| IOC pack test corrupted the whole pack text instead of the hash, and gave a misleading error expectation | Test now corrupts only the digest and expects a SHA-256/hex error |
| YARA test expected `3 of them` to be rejected, but `N of them` is supported | Test now asserts `N of them` parses and checks genuinely unsupported syntax (`1 of ($a*)`, boolean `and`, `filesize`) |
| RuleSet test JSON had doubled backslashes in `pathContains`, so the path matcher could not match | Corrected the fixture escape |
| `is_user_writable_path` did not treat AppData of other users or non-standard folders as user-writable | Function now classifies by protected vendor directories; tests updated |
| `verify_embedded` reported a non-PE data file as "invalid" signature | Non-PE files now return `unsigned` with an explanation |
| Signature test expected catalog-signed `notepad.exe` to verify as embedded-signed | Test uses `explorer.exe` (embedded signature) and documents catalog-signing behaviour |
| Tasks test failed for a standard user because the Task Scheduler store is admin-only | Test asserts that an empty list is always accompanied by a Collection Issue |
| Drivers test looked for `ntoskrnl` service entry | Test checks running `ntfs` and `tcpip` drivers |
| CSS minifier warning `-: T;` from a Tailwind utility candidate generated from the regex `[-:T]` in `Reports.tsx` | Regex rewritten; production build is warning-free |
| `CopyButton` imported from the wrong component module | Re-exported from `components/bits.tsx` |
| Clippy warnings: unused imports/variables, dead functions, unnecessary `unsafe`, duplicated branches, manual prefix stripping, too many arguments, unused manifest dependencies | Fixed; workspace clippy is clean |

## 5. Release build verification

- `npm run tauri build` completed with exit 0.
- Outputs: `target/release/darkac-app.exe` (release profile) and `target/release/bundle/nsis/DARK AC_1.0.0_x64-setup.exe`.

## 6. Launch check of the built application

The release executable `target/release/darkac-app.exe` was started twice from a terminal:

- The process stayed alive for the full observation window (20 seconds on the second run).
- It wrote one structured log line: `{"event":"app_started","level":"info","detail":"DARK AC 1.0.0 schema 1.0.0",...}` to `%APPDATA%\com.darkac.desktop\logs\dark-ac.log`.
- It created its data directory with `dark-ac.db` (SQLite with WAL files) and the `baselines` folder.
- No stderr output was produced. The process was then terminated by the test operator.

## 7. What was NOT verified

Be aware of these gaps when judging the test results:

- **The GUI was not visually inspected.** No screenshots were taken and no page was clicked through. Widget layout, animation smoothness and readability were reviewed only in code.
- **No complete scan was run through the GUI or through a Tauri command.** The individual collectors are exercised by `darkac-windows` and `darkac-forensics` tests and the scan plan and file checks by `darkac-scanner` tests, but the full `run_scan` pipeline (all stages together, SQLite save, event emission, frontend rendering) has no automated end-to-end test. See `KNOWN_ISSUES.md`.
- **No installer run.** The NSIS installer was built but not executed, so the install/upgrade/uninstall flow is unverified.
- **Live monitoring was not exercised at runtime** (unit-testable pieces only; the watcher thread has no automated test).
- **Export files were verified by unit tests** (JSON structure and scope, CSV escaping, HTML escaping and standalone property, Java DTO content), not by exporting from the running GUI.
- **Offline behaviour** was verified indirectly: no HTTP client or network crate exists in the workspace and the CSP allows only `ipc:`/`http://ipc.localhost` connections. The app was not tested with the network adapter disabled.
- **Only one machine** (Windows 11 x64, standard user) was used. Windows 10 was not tested.
