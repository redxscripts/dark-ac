# DETECTION COVERAGE

Status of every detection DARK AC 1.0 can produce. The topic-by-topic comparison with detect.ac and the list of non-goals are in [`docs/DETECTION_COVERAGE.md`](docs/DETECTION_COVERAGE.md). The engine design behind these rules is in [`docs/DETECTION_ENGINE_ARCHITECTURE.md`](docs/DETECTION_ENGINE_ARCHITECTURE.md).

## 1. Summary

- **111 built-in rules** in the catalog (`darkac-rules::BUILTIN_RULES`): **20 Information**, **77 Warning**, **14 Detection**.
- **20-family, 760-item detection capability catalogue** embedded from `crates/darkac-rules/data/detection_catalogue.json` and shown in **Detection Rules → Catalogue**: **69 active**, **207 partial**, **484 not implemented**, with all 111 built-in rules mapped. See [`docs/DETECTION_CATALOGUE.md`](docs/DETECTION_CATALOGUE.md).
- **4 pack-driven rule IDs** are reused for user-imported IOC packs (hash / name / path / YARA subset). DARK AC ships **no cheat hashes or cheat names**.
- **2 game-baseline rules** produce Detection only when the user created a baseline from a known-clean installation.
- Every finding is created from the catalog, so ID, name, description, recommendation and limitations are always documented and consistent.
- **Quick Scan** runs system, process, driver and game-process checks. **Deep Scan** adds persistence, event logs, Prefetch, BAM, Amcache, USN state, file scan and full game checks. **Custom Scan** runs the chosen categories and targets.

## 2. Built-in rule catalog

Basis: `context` = system/context fact, `forensic` = parsed artifact inventory, `heuristic` = pattern or attribute indicator, `verified` = verified tampering or trusted-pack/baseline evidence.

### Information (20)

| Rule ID | Name | Category | Basis |
|---|---|---|---|
| `INFO-WINDOWS-VERSION` | Windows Version | SystemInfo | context |
| `INFO-SECURITY-POSTURE` | Security Posture Summary | KernelIntegrity | context |
| `INFO-AUTORUNS` | Autorun Entries Collected | Persistence | forensic |
| `INFO-SCHEDULED-TASKS` | Scheduled Tasks Collected | ScheduledTasks | forensic |
| `INFO-PREFETCH-EXECUTION` | Recently Executed Programs (Prefetch) | Prefetch | forensic |
| `INFO-BAM-EXECUTION` | Recently Executed Programs (BAM) | AmcacheBam | forensic |
| `INFO-AMCACHE-INVENTORY` | Amcache Application Inventory | AmcacheBam | forensic |
| `INFO-USB-HISTORY` | USB Device History | UsbHistory | forensic |
| `INFO-DEFENDER-HISTORY` | Defender Threat History | EventLogs | forensic |
| `INFO-USN-JOURNAL-STATE` | USN Journal State | UsnJournal | context |
| `INFO-USN-MOUNTED-FOLDER` | Volume Mounted In A Folder | UsnJournal | context |
| `INFO-GAME-DETECTED` | Game Installation Detected | GameArtifacts | context |
| `INFO-GAME-RUNNING` | Game Process Running | GameArtifacts | context |
| `INFO-OVERLAY-SOFTWARE` | Overlay-Capable Software Running | OverlayMemory | context |
| `INFO-SYSTEM-BINARY-INTEGRITY` | Core Windows Binary Signature Summary | SystemIntegrity | context |
| `INFO-APP-CONTROL-POLICY` | Application Control Policy State | SystemIntegrity | context |
| `INFO-NETWORK-ADAPTERS` | Network Adapter Inventory | NetworkActivity | context |
| `INFO-DEVICE-INVENTORY` | PCI, Display and Input Device Inventory | HardwareFirmware | context |
| `INFO-POWERSHELL-LOGGING` | PowerShell Logging Configuration | PowerShell | context |
| `INFO-MEMORY-INTEGRITY` | Memory Integrity Scope Summary | OverlayMemory | context |

### Warning (77)

| Rule ID | Name | Category | Basis |
|---|---|---|---|
| `W-SUSPICIOUS-FILENAME` | Suspicious File Name | SuspiciousFiles | heuristic |
| `W-DOUBLE-EXTENSION` | Double File Extension | SuspiciousFiles | heuristic |
| `W-HIDDEN-EXECUTABLE` | Hidden Or System Executable | SuspiciousFiles | heuristic |
| `W-EXEC-FROM-USER-DIR` | Program Running From User-Writable Location | ProcessExecution | heuristic |
| `W-UNSIGNED-PROCESS` | Unsigned Process From User-Writable Location | ProcessExecution | heuristic |
| `W-EXECUTED-SUSPICIOUS-FILE` | Suspicious Program Executed Recently | ProcessExecution | heuristic |
| `W-DEBUGGER-RUNNING` | Debugger Or Memory Tool Running | ProcessExecution | heuristic |
| `W-OVERLAY-INDICATOR` | Overlay Or Stream-Proof Indicator | OverlayMemory | heuristic |
| `W-SUSPICIOUS-MODULE` | DLL Loaded From User-Writable Location | DllInjection | heuristic |
| `W-UNSIGNED-MODULE` | Unsigned DLL Loaded Into Another Process | DllInjection | heuristic |
| `W-VULNERABLE-DRIVER` | Known Vulnerable Driver Present | DriverAnalysis | heuristic |
| `W-USER-DIR-DRIVER` | Driver Loaded From User-Writable Location | DriverAnalysis | heuristic |
| `W-UNSIGNED-DRIVER` | Unsigned Kernel Driver | DriverAnalysis | heuristic |
| `W-AUTORUN-USER-DIR` | Autorun Points To User-Writable Location | Persistence | heuristic |
| `W-AUTORUN-SCRIPT` | Autorun Runs Script Host Or Encoded Command | Persistence | heuristic |
| `W-WINLOGON-MODIFIED` | Winlogon Value Modified | Persistence | heuristic |
| `W-APPINIT-DLL` | AppInit_DLLs Injection Configured | Persistence | heuristic |
| `W-COM-SHADOW` | Per-User COM Registration Of Interest | Persistence | heuristic |
| `W-IFEO-DEBUGGER` | Image File Execution Options Debugger Set | Persistence | heuristic |
| `W-SCHED-TASK-SUSPICIOUS` | Scheduled Task Runs Suspicious Command | ScheduledTasks | heuristic |
| `W-SCHED-TASK-HIDDEN` | Hidden Scheduled Task | ScheduledTasks | heuristic |
| `W-SERVICE-USER-DIR` | Service Binary In User-Writable Location | Services | heuristic |
| `W-SERVICE-RECENT-INSTALL` | Service Installed Recently | Services | heuristic |
| `W-POWERSHELL-HISTORY` | Suspicious PowerShell History Entry | PowerShell | heuristic |
| `W-POWERSHELL-PROFILE` | Suspicious PowerShell Profile | PowerShell | heuristic |
| `W-POWERSHELL-LOGGING-OFF` | PowerShell Script Block Logging Disabled | PowerShell | heuristic |
| `W-POWERSHELL-LOG-SHRUNK` | PowerShell Event Log Size Reduced | EventLogs | heuristic |
| `W-EVENTLOG-SERVICE-STOPPED` | Windows Event Log Service Is Not Running | EventLogs | heuristic |
| `W-RUNMRU-SUSPICIOUS` | Suspicious Windows Run Dialog Entry | AntiForensics | heuristic |
| `W-BAM-EMPTY` | BAM History Is Empty | AntiForensics | heuristic |
| `W-BAM-DISABLED` | BAM Execution Logging Disabled | AntiForensics | heuristic |
| `W-DEFENDER-DISABLED` | Windows Defender Disabled By Policy | SystemIntegrity | heuristic |
| `W-UAC-DISABLED` | User Account Control Disabled | SystemIntegrity | heuristic |
| `W-VULN-BLOCKLIST-OFF` | Vulnerable Driver Blocklist Disabled | DriverAnalysis | heuristic |
| `W-SUSPICIOUS-NETWORK` | Suspicious Process Has Remote Connection | NetworkActivity | heuristic |
| `W-IOC-FILENAME` | IOC File Name Match (Community Pack) | CheatLoader | heuristic (pack) |
| `W-IOC-PATH` | IOC Path Match (Community Pack) | CheatLoader | heuristic (pack) |
| `W-IOC-HASH` | IOC Hash Match (Warning Severity Pack) | CheatLoader | heuristic (pack) |
| `W-YARA-MATCH` | YARA-Style Rule Match On File | CheatLoader | heuristic (pack) |
| `W-SUSPICIOUS-SCRIPT` | Script Contains Suspicious Commands | SuspiciousFiles | heuristic |
| `W-SUSPICIOUS-LNK` | Shortcut Points To Script Host Or Hidden Command | SuspiciousFiles | heuristic |
| `W-MINECRAFT-MOD-KEYWORD` | Suspicious Minecraft Mod File | GameArtifacts | heuristic |
| `W-GAME-SUSPICIOUS-FILE` | Suspicious File In Game Directory | GameArtifacts | heuristic |
| `W-GAME-UNEXPECTED-MODULE` | Unexpected Loaded Module In Game Process | GameArtifacts | heuristic |
| `W-EVENTLOG-CLEARED-OLD` | Event Log Cleared Before Current Session | EventLogs | heuristic |
| `W-HOSTS-FILE-ENTRY` | Non-Default Hosts File Mapping | NetworkActivity | heuristic |
| `W-PROXY-CONFIGURED` | System Proxy Or PAC Configured | NetworkActivity | heuristic |
| `W-DNS-CONFIG` | Unusual Static DNS Override | NetworkActivity | heuristic |
| `W-FIREWALL-DISABLED` | Windows Firewall Profile Disabled | SystemIntegrity | heuristic |
| `W-PATH-ANOMALY` | Suspicious PATH Configuration | SystemIntegrity | heuristic |
| `W-DEFENDER-EXCLUSION` | Microsoft Defender Exclusion Configured | SystemIntegrity | heuristic |
| `W-ADS-DETECTED` | Alternate Data Stream On Scanned File | SuspiciousFiles | heuristic |
| `W-SYSTEM-BINARY-TAMPER` | Core Windows Binary Signature Invalid Or Missing | SystemIntegrity | verification |
| `W-PROCESS-MASQUERADE` | Windows Process Name Running From Unexpected Location | ProcessExecution | heuristic |
| `W-PROCESS-ELEVATED-USER-PATH` | Elevated Or SYSTEM Process From User-Writable Path | ProcessExecution | heuristic |
| `W-PROCESS-LINEAGE-ANOMALY` | Suspicious Process Parent-Child Relationship | ProcessExecution | heuristic |
| `W-PE-STRUCTURE-ANOMALY` | PE Header, Section Or Entry-Point Anomaly | SuspiciousFiles | static_pe |
| `W-PE-EXECUTABLE-SECTION` | Writable-Executable Or High-Entropy Executable Section | SuspiciousFiles | static_pe |
| `W-PE-IMPORT-ANOMALY` | Malformed Import Table Or High-Risk Import Combination | SuspiciousFiles | static_pe |
| `W-PE-PROXY-DLL` | System-Name DLL Outside System Directory Or Forwarding Exports | SuspiciousFiles | static_pe |
| `W-PE-OVERLAY` | Executable Has Appended Overlay Data | SuspiciousFiles | static_pe |
| `W-PE-DEBUG-PATH` | PE Debug Path Points Into A User-Writable Folder | SuspiciousFiles | static_pe |
| `W-FILE-MAGIC-MISMATCH` | File Signature Does Not Match Extension | SuspiciousFiles | heuristic |
| `W-KNOWNDLL-ANOMALY` | KnownDLL Entry Missing Or Outside System Directory | SystemIntegrity | configuration |
| `W-LSA-PACKAGE-ANOMALY` | LSA Security/Authentication Package Anomaly | SystemIntegrity | configuration |
| `W-SILENT-PROCESS-EXIT` | SilentProcessExit Monitor Process Configured | Persistence | configuration |
| `W-SHELL-HOOK-USER` | Shell Extension Hook In User-Writable Or Missing Location | Persistence | configuration |
| `W-BHO-USER` | Browser Helper Object In User-Writable Or Missing Location | Persistence | configuration |
| `W-USER-ROOT-CERTIFICATE` | Certificate In Per-User Root Store | SystemIntegrity | configuration |
| `W-TIME-SYNC-DISABLED` | Windows Time Synchronization Disabled | SystemIntegrity | configuration |
| `W-VIRTUAL-INPUT-DEVICE` | Virtual, Remote Or Emulated Input Device Present | HardwareFirmware | inventory |
| `W-CAPTURE-EXCLUDED-WINDOW` | Window Excluded From Screen Capture | OverlayMemory | window_metadata |
| `W-POWERSHELL-SCRIPTBLOCK` | Suspicious PowerShell Script Block Event | PowerShell | event_log |
| `W-MEM-RWX-REGION` | Writable-Executable Memory Region In Scoped Process | OverlayMemory | heuristic |
| `W-MEM-UNBACKED-EXEC-REGION` | Executable Memory Outside Loaded Modules | OverlayMemory | heuristic |
| `W-MEM-PRIVATE-PE-IMAGE` | Private Executable Memory With PE Header | OverlayMemory | heuristic |
| `W-SELF-DEBUGGER-ATTACHED` | Debugger Attached To DARK AC Process | SystemIntegrity | heuristic |

### Detection (14)

| Rule ID | Name | Category | Basis |
|---|---|---|---|
| `T-TESTSIGNING-ENABLED` | Test Signing Enabled | KernelIntegrity | verified |
| `T-KERNEL-DEBUG-ENABLED` | Kernel Debugging Enabled | KernelIntegrity | verified |
| `T-INTEGRITY-CHECKS-DISABLED` | Driver Signature Enforcement Disabled | KernelIntegrity | verified |
| `T-EVENTLOG-CLEARED-SESSION` | Event Log Cleared During Current Session | EventLogs | verified |
| `T-PREFETCH-DISABLED` | Prefetch / SysMain Recording Disabled | Prefetch | verified |
| `T-PREFETCH-FOLDER-MISSING` | Prefetch Folder Missing | Prefetch | verified |
| `T-IFEO-HIJACK` | IFEO Debugger Launch Hijack | Persistence | verified |
| `T-COM-HIJACK` | COM Hijack Found | Persistence | verified |
| `T-FILE-ASSOC-HIJACK` | File Type Handler Hijack | Persistence | verified |
| `T-HASH-IOC-MATCH` | Known Cheat File Hash Match (Trusted Rule Pack) | CheatLoader | verified (pack hash) |
| `T-YARA-IOC-MATCH` | YARA Rule Match (Detection Severity Pack) | CheatLoader | verified (pack YARA) |
| `T-GAME-BASELINE-MISMATCH` | Game File Modified Against Trusted Baseline | GameArtifacts | verified (baseline) |
| `T-GAME-BASELINE-EXTRA` | Unexpected File In Game Directory (Trusted Baseline) | GameArtifacts | verified (baseline) |
| `T-SELF-INTEGRITY-FAILURE` | DARK AC Self-Integrity Verification Failed | SystemIntegrity | tampering (self-guard) |

## 3. Allowlist effects

User allowlist entries (`hash`, `path`, `name`) downgrade matching findings to Information, add the `allowlisted` tag, and keep the original severity and the allowlist entry in the evidence and explanation, so the downgrade stays visible. Correlation never escalates severity (see `darkac-risk` tests).

## 4. Known detection limits

- Embedded Authenticode only: catalog-signed Windows binaries can report `unsigned` (stated in the finding note).
- Prefetch parser supports version 30 (MAM-compressed) only; other versions are rejected and recorded.
- Amcache parsing reads `InventoryApplicationFile` (file SHA-1 values); the live hive usually needs administrator rights.
- Scheduled task XML files and the Amcache hive are usually readable only with administrator rights; for standard users the scan records a Collection Issue.
- Alternate data streams are enumerated by name and size on files already examined by the file scan; stream contents are never read or executed, and common metadata streams (`:$DATA`, `Zone.Identifier`, `encryptable`, Office/OLE summary and structured-storage streams) are ignored. Unsupported filesystems (FAT/exFAT) yield no streams.
- Configuration checks (`W-HOSTS-FILE-ENTRY`, `W-PROXY-CONFIGURED`, `W-DNS-CONFIG`, `W-FIREWALL-DISABLED`, `W-PATH-ANOMALY`, `W-DEFENDER-EXCLUSION`) read current static files/registry values only. They are heuristic Warnings with legitimate-use explanations; they do not inspect WinHTTP or per-app proxy settings, DHCP/DNS cache state, live firewall rules, third-party firewalls, historical changes or PATH execution behaviour.
- Defender exclusions are aggregated into one Warning classified High for broad patterns, Medium for user-writable locations and Low for specific exclusions.
- Static PE analysis (`W-PE-*`, `W-FILE-MAGIC-MISMATCH`) reads file bytes only, never maps or executes a file, and is bounded to 300 executables per scan and 32 MB per file; skipped files are recorded as Collection Issues. Overlay, high-entropy/`W+X` sections, forwarding exports and imports of injection primitives also occur in legitimate packers, installers, debuggers and overlay tools, so these remain heuristics.
- Process checks (`W-PROCESS-MASQUERADE`, `W-PROCESS-LINEAGE-ANOMALY`, `W-PROCESS-ELEVATED-USER-PATH`) use a point-in-time Toolhelp snapshot; parent PIDs can be stale and token elevation/LocalSystem identity is queried read-only and is unavailable for protected processes. Masquerade is High only for a standard Windows process name in the wrong folder; a name/image-file mismatch alone is Medium.
- Configuration/trust checks (`W-KNOWNDLL-ANOMALY`, `W-LSA-PACKAGE-ANOMALY`, `W-SILENT-PROCESS-EXIT`, `W-SHELL-HOOK-USER`, `W-BHO-USER`, `W-USER-ROOT-CERTIFICATE`, `W-TIME-SYNC-DISABLED`) inspect the 64-bit registry view, current state only (no change history), and report third-party entries with legitimate-use explanations. Embedded-signature checks of System32 binaries treat catalog-only `unsigned` results as documented, never as tampering; only invalid/missing core binaries raise `W-SYSTEM-BINARY-TAMPER`.
- Device/network inventory (`INFO-NETWORK-ADAPTERS`, `INFO-DEVICE-INVENTORY`, `W-VIRTUAL-INPUT-DEVICE`) is registry-based (no live device state, EDID, DMA remapping status or driver provenance) and classifies virtual/VPN adapters by description/provider keywords.
- `W-CAPTURE-EXCLUDED-WINDOW` correlates visible capture-excluded windows (`GetWindowDisplayAffinity`) to their owning process; windows owned by higher-integrity processes may not be readable and no screen capture is performed. `W-POWERSHELL-SCRIPTBLOCK` reads PowerShell Operational 4104 events only when the log is readable (otherwise a Collection Issue).
- Memory integrity inspection is **scoped and read-only** (Deep Scan only; running game processes + processes flagged by name heuristics or user-writable image location; max 24 processes). It uses `VirtualQueryEx` region metadata, `EnumProcessModulesEx` module ranges and a bounded read of the first 64 bytes of private executable regions (MZ + bounded PE signature). No code-page hashing, no thread/stack inspection, no write-to-execute history, no memory writes and no kernel component; protected processes are Collection Issues. RWX pages, unbacked executable regions and private PE headers also occur in browsers, JIT runtimes, packers and security products.
- Self-protection (`T-SELF-INTEGRITY-FAILURE`, `W-SELF-DEBUGGER-ATTACHED`) covers DARK AC's own executable only: keyed SHA-256 digest over the on-disk exe (`.dkguard` slot, PE `.rsrc` excluded because the installer bundler rewrites resources), in-memory `.text` vs disk `.text`, debugger indicators and built-in rule/catalogue invariants. It is client-side and unsigned: a determined attacker can patch out the checks; `--self-check` and the UI banner report tampering but cannot make tampering impossible.
- No kernel drivers (callbacks/objects/IRP), no firmware/EFI/TPM measurement parsing, no browser history, no SRUM, no WMI event subscription checks. Full list: [`docs/DETECTION_COVERAGE.md`](docs/DETECTION_COVERAGE.md), [`docs/DETECTION_CATALOGUE.md`](docs/DETECTION_CATALOGUE.md) and [`docs/DARK_AC_COVERAGE_MATRIX.md`](docs/DARK_AC_COVERAGE_MATRIX.md).
