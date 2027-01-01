# Detection Coverage Matrix

Status vocabulary:

- **Implemented** – real read-only collection and rule evaluation exist, with tests or verified code paths.
- **Partial** – a documented, limited version exists; the limitation is stated in the app and in the finding text.
- **Not implemented** – no check exists. Listed so the gap is explicit.
- **Out of scope** – deliberately excluded by the DARK AC design principles (online, privacy-invasive, kernel-level, or memory-reading techniques).

## 1. Coverage by detect.ac topic group

| Topic group (detect.ac docs) | DARK AC status | Implemented checks / rule IDs | Not implemented or limited |
|---|---|---|---|
| Scan environment | Out of scope | Local scan pipeline and per-stage Collection Issues instead of network failures | PIN/self-scan, network initialisation, remote rule download |
| Accounts & Identity | Out of scope | Only local `username` and computer name as Information context | Account IDs, Epic IDs, multi-account correlation |
| File & Device Activity | Partial | `INFO-DEFENDER-HISTORY`, Minecraft mod inventory (`mod_inventory` capability, `W-MINECRAFT-MOD-KEYWORD`), FiveM plugins folder inventory | AnyDesk/remote-assist logs, download history |
| BAM & Install Date | Partial | `INFO-BAM-EXECUTION`, `W-BAM-EMPTY`, `W-BAM-DISABLED`, BAM/Amcache read failures recorded as issues | Spoofed Windows install date, BAM "cleaner" heuristics |
| EventLog Tampering | Implemented (partial) | `T-EVENTLOG-CLEARED-SESSION`, `W-EVENTLOG-CLEARED-OLD`, `W-EVENTLOG-SERVICE-STOPPED`, `W-POWERSHELL-LOG-SHRUNK` | Locked/denied event log file ("Eventlog Bypass") |
| USN Journal & FAT drives | Partial | Prefetch/BAM execution correlation with suspicious names (`W-EXECUTED-SUSPICIOUS-FILE`), script heuristics (`W-SUSPICIOUS-SCRIPT`), USN journal state per fixed volume (`INFO-USN-JOURNAL-STATE`) | Executed `.bat`/`.cmd`/`.vbs`/AHK inventory from USN, files executed as admin since logon, FAT drive coverage |
| PowerShell Activity | Implemented (partial) | `W-POWERSHELL-HISTORY`, `W-POWERSHELL-PROFILE`, `W-POWERSHELL-LOGGING-OFF`, `W-POWERSHELL-LOG-SHRUNK`, `INFO-POWERSHELL-LOGGING` (script-block/module logging/transcription configuration), `W-POWERSHELL-SCRIPTBLOCK` (suspicious Operational 4104 events when the log is readable) | "History cleared" certainty (recorded only as absent evidence); 4104 content for unreadable logs is a Collection Issue |
| Generic Bypass Indicators | Partial | `T-PREFETCH-DISABLED`, `T-PREFETCH-FOLDER-MISSING`, `INFO-USN-MOUNTED-FOLDER`, `W-RUNMRU-SUSPICIOUS`, `W-ADS-DETECTED` (alternate data stream names and sizes on scanned files; contents are never read), prefetch file validation (bad MAM flag/version rejected) | NVIDIA streamproof registry keys, prefetch "overwritten" forensic heuristic, Windows 11 BAM-only timeline heuristics, full ADS content/execution analysis |
| Services, Tasks & Autoruns | Implemented (partial) | Run/RunOnce, Winlogon, AppInit, IFEO, COM, file associations, startup folders, scheduled tasks, services (`W-AUTORUN-*`, `W-WINLOGON-MODIFIED`, `W-APPINIT-DLL`, `W-COM-SHADOW`, `W-IFEO-DEBUGGER`, `T-IFEO-HIJACK`, `T-COM-HIJACK`, `T-FILE-ASSOC-HIJACK`, `W-SCHED-TASK-*`, `W-SERVICE-*`), SilentProcessExit (`W-SILENT-PROCESS-EXIT`), ShellExecuteHooks / icon overlays / BHOs (`W-SHELL-HOOK-USER`, `W-BHO-USER`), KnownDLLs (`W-KNOWNDLL-ANOMALY`), LSA packages (`W-LSA-PACKAGE-ANOMALY`) | WMI permanent event subscriptions |
| Hardware & Firmware | Partial | Secure Boot, SMBIOS (BIOS/system/board), ACPI DMAR/IVRS presence, CPUID hypervisor (`INFO-SECURITY-POSTURE`), USB device history (`INFO-USB-HISTORY`), registry PCI/display/monitor/input/VM/Thunderbolt inventory (`INFO-DEVICE-INVENTORY`), virtual input devices (`W-VIRTUAL-INPUT-DEVICE`), network adapter inventory with virtual/VPN classification (`INFO-NETWORK-ADAPTERS`) | HDMI fuser detection, DMA card / KMBox USB identification, live device state, EDID, DMA remapping status |
| Process masquerade & lineage | Partial (snapshot only) | `W-PROCESS-MASQUERADE` (standard Windows process name outside System32/SysWOW64; name/image-file mismatch), `W-PROCESS-LINEAGE-ANOMALY` (snapshot parent-child combinations), `W-PROCESS-ELEVATED-USER-PATH` (elevated administrator or LocalSystem process from a user-writable path; read-only token query) | Handle/thread/memory inspection, confirmed PPID spoofing, protected-process token access |
| Static PE & file content | Partial (bytes on disk only) | `W-PE-STRUCTURE-ANOMALY`, `W-PE-EXECUTABLE-SECTION`, `W-PE-IMPORT-ANOMALY`, `W-PE-PROXY-DLL`, `W-PE-OVERLAY`, `W-PE-DEBUG-PATH`, `W-FILE-MAGIC-MISMATCH` on scanned executables (max 300 per scan, 32 MB per file) | In-memory image comparison, section baseline comparison, YARA memory scanning, generic suspicious-string extraction in rules |
| System & trust state | Implemented (heuristic Warnings) | `INFO-SYSTEM-BINARY-INTEGRITY` + `W-SYSTEM-BINARY-TAMPER` (embedded signatures of fixed core System32 binaries), `INFO-APP-CONTROL-POLICY` (AppLocker/WDAC/Smart App Control state), `W-USER-ROOT-CERTIFICATE` (per-user Root store), `W-TIME-SYNC-DISABLED` (W32Time configuration), `W-KNOWNDLL-ANOMALY`, `W-LSA-PACKAGE-ANOMALY` | Catalog signature verification, certificate chain/revocation analysis (offline), policy-change history, TPM/measured boot |
| Drivers & Boot Settings | Implemented (partial) | `W-VULNERABLE-DRIVER`, `W-USER-DIR-DRIVER`, `W-UNSIGNED-DRIVER`, `W-VULN-BLOCKLIST-OFF`, boot options `testsigning`/`debug`/`nointegritychecks` (`T-TESTSIGNING-ENABLED`, `T-KERNEL-DEBUG-ENABLED`, `T-INTEGRITY-CHECKS-DISABLED`) | Boot-driver override heuristics beyond start types, HVCI memory integrity enforcement beyond registry state |
| In-Process Memory Discoveries | Partial | Loaded module inventory per accessible process (`W-SUSPICIOUS-MODULE`, `W-UNSIGNED-MODULE`, game `W-GAME-UNEXPECTED-MODULE`) | Memory reading, injected-DLL forensic history, DNS cache, Explorer history |
| Generic File Tampering | Partial | Prefetch folder missing/disabled, prefetch parse integrity | ICACLS execution rule, prefetch file "typed/modified" USN heuristic |
| Website & Download Activity | Out of scope | — | Browser history, download records, flagged website database |
| Logging & History Bypasses | Partial | Event log cleared (session/old), BAM empty/disabled, PowerShell log shrunk, event log service state | SRUM database tampering, "execution record erased" cleaner correlation |
| Hijacks & Persistence | Implemented (partial) | `T-COM-HIJACK`, `T-IFEO-HIJACK`, `T-FILE-ASSOC-HIJACK`, `W-COM-SHADOW`, `W-IFEO-DEBUGGER` (in-session entries stay Warning) | Fake certificate / signing-tool detection |
| Task & Service Tampering | Out of scope | — | Process/thread tampering, suspended service threads, handle-based game memory reader detection (requires kernel or handle inspection) |
| Hardware Detection (EFI/firmware) | Out of scope | — | EFI bypass, firmware cheat detection |
| Overlays & Streamproof | Partial | `W-OVERLAY-INDICATOR` from process names and execution traces of known overlay/streamproof tools; `INFO-OVERLAY-SOFTWARE` for legitimate overlay software; `W-CAPTURE-EXCLUDED-WINDOW` for visible windows that exclude screen capture (`GetWindowDisplayAffinity`), correlated to owning process/image/signature | NVIDIA streamproof tampering checks, graphics API hooks, full window inventory, Desktop Duplication / Windows Graphics Capture telemetry |
| Drivers & Kernel | Partial | Driver inventory, embedded signature check, vulnerable-driver name list, user-writable driver path | Known cheat driver database, kernel mapper symbol cache traces, locked/unreadable file detection |
| Cheat Execution Evidence | Partial (mechanism) | IOC packs matched against files and execution traces (Prefetch/BAM/Amcache) via `T-HASH-IOC-MATCH`, `W-IOC-HASH`, `W-IOC-FILENAME`, `W-IOC-PATH`, `T-YARA-IOC-MATCH`, `W-YARA-MATCH` | Bundled cheat names, Lsass network endpoint matching |
| Cheat Discovery in Memory/On Disk | Partial | User-imported IOC packs (SHA-256, names, path fragments, YARA subset) scanned on selected files, game folders and candidate locations | Memory strings, Amcache raw hash matching (Amcache stores SHA-1), bundled known-cheat database |
| Misc Bypasses | Partial | `W-SUSPICIOUS-NETWORK` for a suspicious process with a remote TCP connection | Network-share execution history |
| Self-protection (anti-tamper) | Partial | `T-SELF-INTEGRITY-FAILURE` (keyed SHA-256 digest over the exe in the `.dkguard` guard slot, in-memory `.text` vs disk, rule/catalogue invariants; injected into every saved scan when tampered; UI banner; `--self-check`), `W-SELF-DEBUGGER-ATTACHED` (`IsDebuggerPresent` / `CheckRemoteDebuggerPresent` on own process); release profile fat LTO + single codegen unit + stripped symbols; PDB path scrubbed by the build signer | Code signing / publisher signature verification, server attestation, kernel-mode debugger detection, resource-section tampering, self-checks that a determined attacker cannot patch out |
| Memory integrity (scoped, Deep Scan) | Partial | `INFO-MEMORY-INTEGRITY` (scoped region metadata summary), `W-MEM-RWX-REGION` (writable+executable regions), `W-MEM-UNBACKED-EXEC-REGION` (executable regions outside loaded module ranges), `W-MEM-PRIVATE-PE-IMAGE` (private executable region with MZ/PE header). Scope: running game processes and flagged/user-writable processes, max 24; `VirtualQueryEx` metadata + bounded 64-byte header read | Code-page hashing, in-memory section validation beyond the header, thread/stack inspection, write-to-execute history, kernel callbacks, protected processes (unreadable → Collection Issue) |
| Configuration & network settings | Implemented (heuristic Warnings) | `W-HOSTS-FILE-ENTRY` (hosts file), `W-PROXY-CONFIGURED` (WinINET proxy/PAC), `W-DNS-CONFIG` (static TCP/IP NameServer), `W-FIREWALL-DISABLED` (three firewall profiles), `W-PATH-ANOMALY` (machine/user PATH), `W-DEFENDER-EXCLUSION` (policy and local Defender exclusions), `W-ADS-DETECTED` (alternate data streams on scanned files) | WinHTTP and per-app proxy settings, DHCP/DoH resolver state, DNS cache, live firewall rules and third-party firewalls, historical configuration changes, ADS contents |

## 2. Coverage of the 28 required Windows forensic areas

| # | Capability | Status | Where it lives |
|---|---|---|---|
| 1 | Running processes | Implemented | `darkac-windows::processes::enumerate_processes` |
| 2 | Loaded modules | Implemented (limited by anti-cheat process protection) | `darkac-windows::processes::modules_for_pid` |
| 3 | Executable metadata | Implemented | `darkac-windows::system`, module/process records, bounded static PE parsing in `darkac-windows::pe` |
| 4 | File signatures | Implemented (embedded Authenticode, offline WinVerifyTrust; catalog signatures not checked) | `darkac-windows::signature` |
| 5 | File hashes | Implemented (SHA-256, size limit from Settings) | `darkac-forensics::fileutil`, `darkac-rules::sha256_hex` |
| 6 | Execution traces | Implemented | Prefetch, BAM, Amcache parsers in `darkac-forensics` |
| 7 | Prefetch | Implemented (version 30 MAM-compressed; other versions rejected with an issue) | `darkac-forensics::prefetch` |
| 8 | Amcache | Implemented (`InventoryApplicationFile` entries, SHA-1 values; live hive needs admin) | `darkac-forensics::amcache` |
| 9 | BAM | Implemented (bam/dam UserSettings; empty/disabled analysis) | `darkac-scanner::checks::artifacts::collect_bam`, `run_bam` |
| 10 | Windows Event Logs | Implemented (Security, System, Application, Windows Defender channels; read-only `EvtQuery`) | `darkac-windows::events` |
| 11 | USN Journal | Partial (journal state, volume mount points, read-only query utility) | `darkac-windows::usn` |
| 12 | Registry artifacts | Implemented (autoruns, IFEO, COM, associations, Winlogon, AppInit, RunMRU, PowerShell, EventLog config) | `darkac-windows::registry_artifacts` |
| 13 | Scheduled tasks | Implemented (Task Scheduler XML files; store usually needs admin → issue recorded for standard users) | `darkac-windows::tasks` |
| 14 | Windows services | Implemented | `darkac-windows::drivers`, `darkac-scanner::checks::{processes, persistence}` |
| 15 | Driver inventory | Implemented | `darkac-windows::drivers::enumerate_drivers` |
| 16 | Driver signatures | Implemented (embedded only) | `darkac-windows::signature`, `drivers` |
| 17 | Autoruns | Implemented | `darkac-windows::registry_artifacts::collect_autoruns` |
| 18 | PowerShell history | Implemented (PSReadLine history + profile files) | `darkac-windows::registry_artifacts::collect_powershell` |
| 19 | USB device history | Implemented (registry `Enum\USB` / `USBSTOR`) | `darkac-windows::usb` |
| 20 | Windows Defender history | Implemented (Defender Operational log, Event IDs 1116/1117) | `darkac-windows::events`, `darkac-scanner::checks::artifacts::run_logs` |
| 21 | Startup persistence | Implemented | `darkac-windows::registry_artifacts`, `darkac-scanner::checks::persistence` |
| 22 | System security settings | Implemented | `darkac-windows::security::collect_posture`; configuration checks in `darkac-scanner::checks::config` (hosts, proxy/PAC, static DNS, firewall profiles, PATH, Defender exclusions) |
| 23 | Secure Boot | Implemented | `darkac-windows::security` (`GetFirmwareEnvironmentVariableW`, `SecureBoot` UEFI variable) |
| 24 | Memory Integrity (HVCI) | Implemented (registry `DeviceGuard` state; not live enforcement) | `darkac-windows::security` |
| 25 | Code Integrity | Partial (boot options `testsigning`, `debug`, `nointegritychecks`, vulnerable-driver blocklist; no live Code Integrity event parsing) | `darkac-windows::security` |
| 26 | IOMMU and DMA state | Partial (ACPI DMAR/IVRS table presence only, with an explicit note that enforcement cannot be verified from user mode) | `darkac-windows::security` |
| 27 | Suspicious file locations | Implemented | `darkac-scanner::checks::files` (including `W-ADS-DETECTED` via `darkac-windows::files::list_alternate_data_streams`; stream names and sizes only) |
| 28 | Suspicious network metadata | Partial (TCP endpoint table for suspicious processes only) | `darkac-windows::network`, `darkac-scanner::checks::processes` |

## 3. Scan modes and stages

| Stage | Quick | Deep | Custom |
|---|---|---|---|
| System integrity (version, posture, Defender, UAC, security settings) | yes | yes | per category |
| Running processes & modules & network endpoints | yes | yes | per category |
| Drivers | yes | yes | per category |
| Persistence (autoruns, tasks, services, PowerShell, RunMRU, EventLog config) | no | yes | per category |
| Event logs | no | yes | per category |
| Prefetch | no | yes | per category |
| BAM | no | yes | per category |
| File system scan (candidate locations, drives/directories, custom files) | no | yes | per category |
| Game adapters (installs, running processes, game directories, mods/plugins, baselines) | process-level only | yes | per category |
| Amcache | no | yes | per category |
| USN journal state | no | yes | per category |
| Custom scan targets | drives, directories, files, games, categories | — | all lists optional; empty lists fall back to defaults |

Real progress is computed from completed work units (files visited, processes inspected, stages finished). Nothing is time-based or simulated.

## 4. Game adapter coverage

All 13 adapters share the capability set produced by `darkac_games::base_capabilities`, and each adapter can add or adjust rows. The Game Detection page renders the matrix for the selected game from backend data.

| Game | Adapter id | Anti-cheat context recorded | Notable capability differences |
|---|---|---|---|
| Counter-Strike 2 | `cs2` | VAC (not queried) | Steam library discovery, file checks under install directory |
| Valorant | `valorant` | Riot Vanguard | Running-process check downgraded to Limited (Vanguard blocks inspection); Vanguard service state shown as context only |
| Fortnite | `fortnite` | Easy Anti-Cheat | Epic launcher folders; protected process modules may be inaccessible |
| Minecraft | `minecraft` | None by default | **Mods folder review supported** (`mods/*.jar` listed, `W-MINECRAFT-MOD-KEYWORD` for suspicious mod file names) |
| FiveM | `fivem` | Cfx.re anti-cheat | **Plugins folder review supported** |
| Rust | `rust` | Easy Anti-Cheat | Steam install discovery; module enumeration may be limited |
| Rainbow Six Siege | `r6` | BattlEye | Ubisoft Connect / Steam paths |
| Roblox | `roblox` | Hyperion (Byfron) | Process check Limited; player folder discovery |
| PUBG | `pubg` | BattlEye | Steam install discovery |
| Apex Legends | `apex` | Easy Anti-Cheat | Steam install discovery |
| Call of Duty | `cod` | Ricochet / EAC | Launcher-dependent paths; only Steam/Epic/common folders checked |
| DayZ | `dayz` | BattlEye | Steam install discovery |
| Palworld | `palworld` | None (dedicated servers) | Xbox App / Microsoft Store packaged paths may deny read access; failures recorded |

Capability levels shown per game: `Supported`, `Partial`, `Limited`, `Not supported`. Live game memory reading is always **Limited** and explained: DARK AC does not read or inject into game processes.

## 5. Rule pack capabilities (user-imported)

Schema `darkac.ioc-pack.v1` (see [`IOC_PACKS.md`](IOC_PACKS.md)):

| Matcher | Finding when pack rule severity = Warning | Finding when pack rule severity = Detection |
|---|---|---|
| SHA-256 hash | `W-IOC-HASH` (Warning) | `T-HASH-IOC-MATCH` (Detection, Confirmed) |
| File name | `W-IOC-FILENAME` (Warning) | `W-IOC-FILENAME` (still Warning; a name alone is never Detection-grade) |
| Path fragment | `W-IOC-PATH` (Warning) | `W-IOC-PATH` (still Warning; a path alone is never Detection-grade) |
| YARA subset | `W-YARA-MATCH` (Warning) | `T-YARA-IOC-MATCH` (Detection) |

Limits: SHA-256 only for hashes; YARA subset supports text strings with `nocase`/`wide`/`ascii`, hex byte patterns with wildcards, and conditions `any of them`, `all of them`, `N of them`, single-string matches. No regex, no modules, no external includes, max input 8 MB per file. Pack provenance/author/version is stored and shown on every finding.

## 6. Detection capability catalogue (20 families, 760 items)

Beyond the topic groups above, DARK AC ships a structured research catalogue of 20 detection families and 760 individual capabilities. Each item is marked **Active**, **Partial** or **Not implemented**, with the data sources, a specific note and, where coverage exists, the built-in rule IDs that implement it. As of catalogue version 1.0.0 (after the 2026-12-29 detection expansion, the 2027-01-01 memory-integrity increment and the 2027-01-01 self-protection increment): **69 active, 207 partial, 484 not implemented**, and all **111 built-in rules** (20 Information, 77 Warning, 14 Detection) map to at least one item. The prompt-level capability matrix is in [`docs/DARK_AC_COVERAGE_MATRIX.md`](DARK_AC_COVERAGE_MATRIX.md).

- Source of truth: [`docs/DETECTION_CATALOGUE.md`](DETECTION_CATALOGUE.md) and `crates/darkac-rules/data/detection_catalogue.json`.
- In the app: **Detection Rules → Catalogue** (backed by the read-only `list_detection_catalogue` command).
- Not implemented items are documented gaps and are never treated as clean; the list of major gap clusters is in `docs/DETECTION_CATALOGUE.md` §6.

## 7. Explicit non-goals

- No built-in cheat hash or cheat name database.
- No kernel driver, no process injection, no memory reading, no game process modification.
- No network access during scanning; no telemetry; no accounts.
- No automatic deletion, quarantine or remediation.
- No ADS content extraction, no registry/file modification, and no configuration "fix" actions: configuration findings are Warnings for a human investigator.
