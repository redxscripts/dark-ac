# Detection Engine Architecture

This document describes how DARK AC collects evidence, decides severity, handles false positives, and produces results. It is the reference for anyone changing detection logic.

## 1. Principles encoded in the engine

1. **Rust owns every detection decision.** The React frontend sends a `ScanRequest` and renders DTOs. It never classifies, scores or filters findings for severity.
2. **Read-only by construction.** Every Windows operation is a query: `RegOpenKeyExW` with `KEY_READ`, `CreateToolhelp32Snapshot`, `EvtQuery`, `WinVerifyTrust`, `GetFirmwareEnvironmentVariableW`, `DeviceIoControl(FSCTL_ENUM_USN_DATA)`, `GetExtendedTcpTable`. No writes, no driver load, no `OpenProcess` with memory rights, no file deletion.
3. **No hidden failure.** Every collector returns `(data, Vec<CollectionIssue>)`. A check that cannot read a source records an issue (severity `info`/`degraded`) with the path and reason. Missing evidence is never reported as "clean".
4. **Severity is a claim about evidence quality.**
   - `Information`: contextual facts and forensic inventory.
   - `Warning`: a heuristic or an unverified anomaly. Always reviewable, always has a legitimate-use note and an allowlist path.
   - `Detection`: only from (a) verified system tampering against a documented Windows default, (b) a user-created game baseline, or (c) an imported rule pack whose rule severity is Detection and whose matcher is a hash or YARA rule.
5. **No built-in cheat database.** Built-in rules describe generic techniques. File-name, hash or YARA match rules ship as user-imported packs with provenance and version.

## 2. Crate map and responsibilities

| Crate | Responsibility |
|---|---|
| `darkac-core` | Data model and DTOs (`Finding`, `Evidence`, `ScanResult`, `ScanRequest`, `Settings`, live inspection types), the stage plan, integrity score computation. Has no Windows API dependency. |
| `darkac-windows` | Thin, safe wrappers around Windows APIs: registry helpers, processes/modules, services/drivers, Authenticode (`WinVerifyTrust`), scheduled tasks, USB history, event logs (`EvtQuery`), USN journal, network TCP table, security posture, system/hardware info, registry artifacts. |
| `darkac-forensics` | Pure parsers: Prefetch (version 30, MAM/XPRESS Huffman), Amcache hive (`InventoryApplicationFile`), SMBIOS firmware table, file utilities (SHA-256 with size limit, PE checks, string extraction). All tested with synthetic fixtures. |
| `darkac-rules` | Rule catalog (`BUILTIN_RULES`, 111 rules: 20 Information, 77 Warning, 14 Detection), embedded 20-family/760-item detection capability catalogue (`catalogue.rs`; 69 active, 207 partial, 484 not implemented), heuristics (file-name/path tokens, script patterns), legitimate-software catalog, vulnerable-driver name list, allowlist matching, IOC pack schema/parser (`darkac.ioc-pack.v1`), YARA-subset parser/matcher, `RuleSet` compile and match index. |
| `darkac-games` | `GameAdapter` trait, 13 adapters, launcher/install discovery (Steam library VDF, Epic, Riot, Xbox, launchers), capability matrix generation, baseline creation/comparison and per-game checks. |
| `darkac-risk` | Evidence correlation, allowlist application, confidence rules, integrity score explanation, severity explanation text. |
| `darkac-scanner` | Orchestrates a scan: stage plan, per-stage collectors and check modules (`checks/{system,processes,persistence,artifacts,files,games}.rs`), live inspection functions (`inspect.rs`), finding construction from the catalog (`util.rs`). |
| `darkac-storage` | SQLite (§ `rusqlite` bundled): scans, findings, settings, allowlist, rule packs, game profiles; history queries and scan comparison. |
| `darkac-report` | Export generators: JSON (`darkac.export.v1`), CSV (formula-injection neutralised), standalone offline HTML, Java DTO source generator (`DarkAcDtos.java`). |
| `src-tauri` (app) | Tauri 2 shell: state, commands, event channels, scan worker thread, live monitor, structured JSON line log. |

The original suggested list of 14 crates was consolidated: process/filesystem/registry/drivers/hardware inspection lives in `darkac-windows` (API access) and `darkac-forensics` (pure parsers), and scan checks live in `darkac-scanner`. There is no separate `darkac-process`, `darkac-filesystem`, `darkac-registry`, `darkac-drivers` or `darkac-hardware` crate; this avoids duplication and keeps every Windows call in one auditable crate.

## 3. Finding model

Every `Finding` (serde `camelCase`) carries these fields (`darkac-core::models::Finding`):

- `id` (UUID), `ruleId` (catalog or pack rule ID), `name`, `severity`, `category`
- `description`, `whyFlagged` (the specific evidence logic), `explanation` (why this severity and confidence)
- `evidence: Vec<Evidence>` with `kind` (`heuristic`, `context`, `forensic`, `verified`, `ioc_hash`, `yara_subset`, `baseline`, `time`, `allowlist`, …), `label`, `value`, `source`, optional `timestamp`
- `evidenceSource` (collector or artifact), `filePath`, `processId`, `processName`, `sha256`, `firstSeen`, `lastSeen`, optional `game`
- `confidence` (`Low`, `Medium`, `High`, `Confirmed`)
- `relatedFindings` (IDs of genuinely related findings; the reason is stated in `explanation`)
- `recommendation`, `limitations`
- `tags` (rule kind such as `heuristic`, `verified`, `ioc_hash`, `baseline`, plus `allowlisted` after an allowlist downgrade)

Signature status, subject and note, legitimate-use explanations and the original severity of an allowlisted finding are carried as evidence entries and text. There are no separate `signature`, `legitimateUse` or `originalSeverity` fields on `Finding`.

All built-in findings are created through `darkac_rules::builtin_finding[_with](rule_id, …)` so a typo cannot silently emit an undocumented rule, and the rule's name, description, recommendation and limitations always match the catalog.

## 4. Scan pipeline

1. `plan_scan(&ScanRequest, &Settings)` builds the stage list with a real work-unit weight per stage. Quick omits deep-only stages; Custom uses the selected categories and targets; empty target lists fall back to documented defaults.
2. Stages run sequentially on a dedicated thread created by the Tauri command (`scan worker`), wrapped in `catch_unwind`. A shared `AtomicBool` cancels between work units.
3. Progress (`ScanProgress`) is emitted when work units complete: files visited, processes inspected, tasks parsed, stages finished. `percent = completed / total` from weights. There is no clock-based progress.
4. Each stage pushes findings into a `FindingSink`. Stages record issues through the same sink.
5. After collection: `darkac_risk::finalize` runs.
   - Deduplicates related findings where a stronger rule supersedes a weaker one from the same evidence.
   - Links genuinely related findings (same file, process or hash) and raises confidence where independent evidence agrees. **Severity is never raised by correlation.**
   - Applies the user allowlist (hash / path / name): the finding becomes Information, gets the `allowlisted` tag, and its `explanation` and evidence record the original severity and the allowlist entry.
   - Computes the integrity score: `100 - 18 × detections − 5 × warnings`, floor 0, plus a label and an explicit statement that the score is not a cheat probability.
6. `ScanResult` is persisted in SQLite, returned to the UI, and used by exports. If a stage fails internally, the scan keeps running and the failure is recorded; if the scan worker panics, the scan ends with an error event and no partial result is saved as complete.

## 5. Severity decision table

| Evidence type | Maximum severity | Rule example |
|---|---|---|
| System context, inventory | Information | `INFO-WINDOWS-VERSION`, `INFO-PREFETCH-EXECUTION` |
| Name/path/attribute heuristic | Warning | `W-SUSPICIOUS-FILENAME`, `W-USER-DIR-DRIVER` |
| Legitimate signature missing (unsigned) | Warning | `W-UNSIGNED-PROCESS`, `W-UNSIGNED-DRIVER` |
| Security control disabled by policy/registry | Warning | `W-DEFENDER-DISABLED`, `W-UAC-DISABLED` |
| Setting that is not a Windows default and has no normal use | Detection | `T-TESTSIGNING-ENABLED`, `T-KERNEL-DEBUG-ENABLED`, `T-INTEGRITY-CHECKS-DISABLED` |
| Log cleared during the current boot session | Detection | `T-EVENTLOG-CLEARED-SESSION` |
| Log cleared before the current session | Warning | `W-EVENTLOG-CLEARED-OLD` |
| Persistence hijack verified active | Detection | `T-IFEO-HIJACK`, `T-COM-HIJACK`, `T-FILE-ASSOC-HIJACK` |
| IFEO debugger created during the current session | Warning | `W-IFEO-DEBUGGER` |
| Prefetch recording disabled/missing on a system that should have it | Detection | `T-PREFETCH-DISABLED`, `T-PREFETCH-FOLDER-MISSING` |
| Game file differs from user-created trusted baseline | Detection | `T-GAME-BASELINE-MISMATCH`, `T-GAME-BASELINE-EXTRA` |
| SHA-256 matches a Detection-severity packed rule | Detection (Confirmed) | `T-HASH-IOC-MATCH` |
| YARA-subset matches a Detection-severity packed rule | Detection | `T-YARA-IOC-MATCH` |
| File name / path / warning pack hash / warning pack YARA | Warning | `W-IOC-FILENAME`, `W-IOC-PATH`, `W-IOC-HASH`, `W-YARA-MATCH` |

In-session determination uses the system boot time (`GetTickCount64`) compared with event or registry timestamps.

## 6. False-positive management

1. **Legitimate catalog (`darkac-rules::legitimate`)** — process names and path fragments for OBS, Discord, Steam, Overwolf, MSI Afterburner, RivaTuner/RTSS, RGB/peripheral tools, hardware monitors, VMs (VMware/VirtualBox/Hyper-V), debuggers (WinDbg, x64dbg, Visual Studio), development tools, accessibility tools, and game launchers with their mod folders. Matching findings receive `legitimateUse` text explaining the normal reason.
2. **Word-boundary heuristics** — cheat keyword matching uses token boundaries so words like "aim" in "aiming.exe" do not match "aimbot"; the heuristics test suite proves the boundary behaviour.
3. **Context downgrades** — debugger/memory tools are Warning + Low confidence by default; running a debugger is not proof of cheating. Overlay software that is legitimately installed is Information unless it is paired with independent evidence.
4. **Correlation without escalation** — `darkac-risk` links related findings and can raise confidence within the same severity. The test `correlation_links_and_raises_confidence_but_not_severity` locks this in.
5. **Allowlist** — user entries (`hash`, `path`, `name`) downgrade matching findings to Information, add the `allowlisted` tag, and keep the original severity and allowlist entry in the evidence and explanation so the downgrade is always visible.
6. **Collection issues over silence** — inaccessible sources (for example `HKLM\SECURITY`, another user's PowerShell history, Task Scheduler store without elevation, protected anti-cheat processes) produce a recorded issue and lower confidence in affected checks.
7. **Signature limits stated** — `W-UNSIGNED-*` notes explain that only the embedded Authenticode signature is checked offline and catalog-only signatures (common for inbox Windows binaries) report as unsigned.

## 7. Rule packs and YARA subset

- Pack file: JSON with `schema: "darkac.ioc-pack.v1"`, `name`, `version`, `author`, `provenance`, `rules[]`. Each rule has `id`, `name`, `description`, `severity`, `confidence`, `category`, optional `recommendation`/`limitations`, and at least one matcher: `hashesSha256` (64 hex), `fileNames`, `pathContains`, `yara`.
- On import, DARK AC computes the SHA-256 of the pack file, validates every field and every YARA condition, rejects Information severity for IOC rules, stores the pack and its hash, and compiles the rules. An invalid pack is rejected with the exact error and nothing is stored.
- YARA subset grammar (documented in `darkac-rules/src/yara.rs`): `rule Name { strings: $a = "text" [nocase] [wide] [ascii] | $b = { 4D 5A ?? 00 } condition: any of them | all of them | N of them | $a }`. Anything else (regex, modules, `filesize`, `at`, wildcard rule sets, boolean operators) is rejected at import time with a clear message.
- Scanning limits: only candidate files (size ≤ `maxHashSizeMb`, default 128 MB; text/YARA input ≤ 8 MB) are read; files stage finding cap 400 per scan. Pack rule matches state which pack, version, author and provenance matched.

## 8. Live monitoring architecture

`src-tauri/src/monitor.rs` runs one background thread with shared state (`MonitorShared`):

- **Filesystem watcher** (`notify`, recursive): the installed game folders (up to 5) and `%TEMP%` (non-recursive) unless the user configured custom directories. Events are debounced (1500 ms) and filtered to executable/script extensions, size ≤ 64 MB; each accepted file is evaluated by `evaluate_new_file` (heuristics + IOC packs) and emitted as an event. Game-directory files that are not executables/scripts are reported as information events (modification context), not evaluated as malware.
- **Snapshot tick** (default 1500 ms, clamped 500–60000 ms): process set diff (new processes are evaluated by `evaluate_process_creation`), driver service set diff and running-state changes (`service_state`), and security posture diff (Secure Boot, test signing, kernel debug, integrity checks, HVCI, VBS, blocklist, UAC).
- **Pause** stops evaluation but does not move the baseline, so changes that happen while paused are reported when monitoring resumes.
- Events are kept in memory (cap 500) and pushed to the UI on `monitor://event`. They are not silently persisted or uploaded. Monitoring never modifies files or processes.

## 9. Storage and reporting

- SQLite file `dark-ac.db` in the app data directory (`%APPDATA%\com.darkac.desktop` or the Tauri-resolved app data dir). Tables: `scans` (config JSON, result JSON, summary columns), `findings` (indexed per scan), `settings`, `allowlist`, `rule_packs`, `game_profiles` (baselines metadata).
- `compare_scans` returns added / removed / severity-changed findings between two stored scans.
- Clear-all-data requires the literal confirmation string `CLEAR ALL DARK AC DATA`.
- Exports are written by the Rust backend to a path chosen in the native save dialog: JSON (`darkac.export.v1`), CSV (UTF-8 BOM optional per format, RFC 4180 quoting, cells starting with `= + - @` prefixed with `'`), HTML (single self-contained file with inline CSS, no scripts, no external resources, escaped content), Java DTO source.

## 10. Logging

The app writes JSON lines to `<data dir>/logs/dark-ac.log` for scan lifecycle events, command failures and monitor lifecycle. No file contents, PowerShell history text or user identifiers are logged beyond what a finding itself contains. No network logging or telemetry exists (`Settings.telemetry` defaults to false and is unused by any network code — DARK AC has no network client at all).
