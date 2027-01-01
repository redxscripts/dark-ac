//! Built-in rule catalog and the combined rule set (built-in + community packs).

use crate::ioc::{parse_confidence, parse_severity, CompiledPackRule, LoadedPack};
use crate::yara::{match_rule, parse_yara, YaraRule};
use darkac_core::{Category, Confidence, RuleInfo, Severity};
use serde::Serialize;

pub const BUILTIN_PACK_NAME: &str = "DARK AC Built-in Rules";
pub const BUILTIN_PACK_VERSION: &str = "1.0.0";

pub struct BuiltinRule {
    pub id: &'static str,
    pub name: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub kind: &'static str,
    pub description: &'static str,
    pub recommendation: &'static str,
    pub limitations: &'static str,
}

macro_rules! rule {
    ($id:expr, $name:expr, $cat:expr, $sev:expr, $conf:expr, $kind:expr, $desc:expr, $rec:expr, $lim:expr) => {
        BuiltinRule {
            id: $id,
            name: $name,
            category: $cat,
            severity: $sev,
            confidence: $conf,
            kind: $kind,
            description: $desc,
            recommendation: $rec,
            limitations: $lim,
        }
    };
}

const LIM_NONE: &str =
    "None specific to this rule beyond the shared forensic limitations in the report.";
const REC_REVIEW: &str = "Review the evidence, confirm the file or setting is expected, and correlate with the other findings before drawing a conclusion.";
const REC_ALLOW: &str = "If this is legitimate software on this PC, add it to the local allowlist so future scans explain it instead of warning.";

use Category as C;
use Confidence as K;
use Severity as S;

/// Every built-in rule that DARK AC 1.0 can emit. The scanner references these IDs directly.
pub const BUILTIN_RULES: &[BuiltinRule] = &[
    // ---------- Information ----------
    rule!("INFO-WINDOWS-VERSION", "Windows Version", C::SystemInfo, S::Information, K::High, "context", "Windows edition, version and build number read from the registry.", "No action needed; this is context for other findings.", LIM_NONE),
    rule!("INFO-SECURITY-POSTURE", "Security Posture Summary", C::KernelIntegrity, S::Information, K::High, "context", "Secure Boot, HVCI/VBS, firmware type, test signing, vulnerable driver blocklist and IOMMU table presence.", "Use this as context when reviewing kernel and driver findings.", "Registry values reflect configuration, not necessarily the live kernel state."),
    rule!("INFO-AUTORUNS", "Autorun Entries Collected", C::Persistence, S::Information, K::High, "context", "Summary of autorun entries found in Run keys, Winlogon, AppInit, startup folders and IFEO.", "Review the full autorun list in Registry Analysis.", LIM_NONE),
    rule!("INFO-SCHEDULED-TASKS", "Scheduled Tasks Collected", C::ScheduledTasks, S::Information, K::High, "context", "Summary of scheduled task definitions read from the Task Scheduler store.", "Check hidden tasks and tasks that launch scripts.", "Only tasks stored under System32\\Tasks are read; tasks in other stores are not covered."),
    rule!("INFO-PREFETCH-EXECUTION", "Recently Executed Programs (Prefetch)", C::Prefetch, S::Information, K::High, "forensic", "Programs recorded in Windows Prefetch, with last run times and run counts.", "Use the timeline to confirm when a suspicious program ran.", "Prefetch can be disabled or cleaned; SSD systems may keep fewer entries."),
    rule!("INFO-BAM-EXECUTION", "Recently Executed Programs (BAM)", C::AmcacheBam, S::Information, K::High, "forensic", "Programs recorded by the Background Activity Moderator with last execution times.", "Compare BAM entries with Prefetch and installed files.", "BAM keeps a limited number of recent executions per user."),
    rule!("INFO-AMCACHE-INVENTORY", "Amcache Application Inventory", C::AmcacheBam, S::Information, K::High, "forensic", "Applications and file hashes (SHA-1) recorded by Windows Application Compatibility (Amcache).", "Search the inventory for tools that are no longer on disk.", "Only the InventoryApplicationFile and InventoryApplication keys are parsed."),
    rule!("INFO-USB-HISTORY", "USB Device History", C::UsbHistory, S::Information, K::High, "forensic", "USB devices recorded in the registry, including storage serial numbers.", "Check for unexpected devices used during the session.", "Install timestamps are not decoded in this version."),
    rule!("INFO-DEFENDER-HISTORY", "Defender Threat History", C::EventLogs, S::Information, K::Medium, "forensic", "Malware detections recorded by Microsoft Defender in its Operational log.", "Review the detected file path and time; old detections are not current activity.", "Depends on the Defender Operational log being enabled and readable."),
    rule!("INFO-USN-JOURNAL-STATE", "USN Journal State", C::UsnJournal, S::Information, K::High, "context", "State of the NTFS USN change journal on fixed volumes.", "Use with other anti-forensic findings; a missing journal alone is not tampering proof.", "Reading the journal requires administrator rights; a query failure is recorded separately."),
    rule!("INFO-USN-MOUNTED-FOLDER", "Volume Mounted In A Folder", C::UsnJournal, S::Information, K::High, "context", "A volume is mounted inside a folder instead of using a drive letter.", "Confirm the mount is expected (for example a system recovery partition).", "Mounted folders are legitimate in many configurations."),
    rule!("INFO-GAME-DETECTED", "Game Installation Detected", C::GameArtifacts, S::Information, K::High, "context", "A supported game or launcher was found on this PC.", "Run a game-focused scan from the Game Detection page for deeper checks.", "Installation detection uses known folders and launcher metadata."),
    rule!("INFO-GAME-RUNNING", "Game Process Running", C::GameArtifacts, S::Information, K::High, "context", "A supported game process is running and was inspected.", "Keep the game running during a scan to inspect its modules.", LIM_NONE),
    rule!("INFO-OVERLAY-SOFTWARE", "Overlay-Capable Software Running", C::OverlayMemory, S::Information, K::High, "context", "Legitimate software known to use overlays or graphics hooks is running.", "No action needed unless an overlay is unexpected for this user.", LIM_NONE),
    rule!("INFO-SYSTEM-BINARY-INTEGRITY", "Core Windows Binary Signature Summary", C::SystemIntegrity, S::Information, K::High, "context", "Embedded Authenticode verdicts for a fixed set of core System32 binaries (ntdll, kernel32, kernelbase, advapi32, user32, gdi32, shell32, ole32, combase, rpcrt4, lsass, services, winlogon, svchost, csrss, smss).", "Use as context for tamper findings; catalog-only signatures report unsigned and are not treated as clean or tampered.", "Only embedded signatures are verified offline. Many inbox Windows binaries are catalog-signed and therefore appear unsigned here; catalog signatures and revocation are not checked."),
    rule!("INFO-APP-CONTROL-POLICY", "Application Control Policy State", C::SystemIntegrity, S::Information, K::Medium, "context", "Reads AppLocker policy keys, Code Integrity policy values and the DeviceGuard configuration key presence.", "Compare with the expected policy for this PC; this is configuration context, not proof that a policy was enforced at boot.", "Policy state is read from registry configuration only. WDAC boot enforcement, policy file signature and Smart App Control cloud state are not verified."),
    rule!("INFO-NETWORK-ADAPTERS", "Network Adapter Inventory", C::NetworkActivity, S::Information, K::High, "context", "Network adapters registered under the network class key, classified as physical, virtual or VPN by descriptive keywords.", "Use as context for proxy, hosts and remote-access findings.", "Classification is keyword-based on adapter descriptions and provider names; it does not test the live adapter state or packet path."),
    rule!("INFO-DEVICE-INVENTORY", "PCI, Display and Input Device Inventory", C::HardwareFirmware, S::Information, K::High, "context", "PCI vendor/device/subsystem IDs, ClassGUID, display and monitor device registry entries, HID/USB/ROOT input devices, VM device IDs and Thunderbolt/USB4 service presence.", "Use as hardware context for DMA, virtualisation and input-device findings.", "Registry inventory reflects installed device instances; descriptions from INF resource strings may be generic and live device state is not tested."),
    rule!("INFO-POWERSHELL-LOGGING", "PowerShell Logging Configuration", C::PowerShell, S::Information, K::High, "context", "Script Block Logging, Module Logging and Transcription policy values under the PowerShell policy key.", "Compare with the expected audit policy for this PC; disabled logging is not proof of tampering.", "Absent policy values are reported as not configured; this records configuration, not whether events are currently being written."),
    rule!("INFO-MEMORY-INTEGRITY", "Memory Integrity Scope Summary", C::OverlayMemory, S::Information, K::Medium, "context", "Scoped read-only memory-region metadata summary for running game processes and processes flagged by name or user-writable location: committed regions enumerated, executable regions, private executable regions, RWX regions, unbacked executable regions and private PE-header images.", "Use the memory findings as scoped indicators only; processes that could not be opened are listed as collection issues, not as clean.", "Deep Scan only. VirtualQueryEx region metadata plus a bounded header read (first 64 bytes of private executable regions); no code-page hashing, no thread start-address inspection, no kernel callbacks and no memory writes. Scope is limited to running game processes and processes flagged by name or user-writable location."),

    // ---------- Warnings: files & processes ----------
    rule!("W-SUSPICIOUS-FILENAME", "Suspicious File Name", C::SuspiciousFiles, S::Warning, K::Medium, "heuristic", "A file name contains a cheat, bypass or injector keyword.", REC_ALLOW, "A name alone never proves cheating; generic words such as 'macro' or 'hack' can appear in legitimate tools."),
    rule!("W-DOUBLE-EXTENSION", "Double File Extension", C::SuspiciousFiles, S::Warning, K::Medium, "heuristic", "A file name hides an executable or script behind a document extension (for example invoice.pdf.exe).", REC_REVIEW, "Some legitimate archives and installers use double extensions."),
    rule!("W-HIDDEN-EXECUTABLE", "Hidden Or System Executable", C::SuspiciousFiles, S::Warning, K::Medium, "heuristic", "An executable in a user-writable location has the hidden or system attribute set.", REC_REVIEW, "Some legitimate installers and game files set these attributes."),
    rule!("W-EXEC-FROM-USER-DIR", "Program Running From User-Writable Location", C::ProcessExecution, S::Warning, K::Medium, "heuristic", "A running process was started from a folder normal users can write to (Temp, AppData, Downloads, or a custom folder).", REC_REVIEW, "Many legitimate portable apps and game launchers run from these folders."),
    rule!("W-UNSIGNED-PROCESS", "Unsigned Process From User-Writable Location", C::ProcessExecution, S::Warning, K::Medium, "heuristic", "A running process from a user-writable location has no valid embedded Authenticode signature.", REC_REVIEW, "Catalog-signed Windows files and custom builds can appear unsigned; catalog signatures are not checked."),
    rule!("W-EXECUTED-SUSPICIOUS-FILE", "Suspicious Program Executed Recently", C::ProcessExecution, S::Warning, K::Medium, "heuristic", "Prefetch, BAM or the Defender history records an execution of a program with a suspicious name.", REC_REVIEW, "Execution records do not show whether the program was actually used against a game."),
    rule!("W-DEBUGGER-RUNNING", "Debugger Or Memory Tool Running", C::ProcessExecution, S::Warning, K::Low, "heuristic", "A debugger, memory scanner or process-inspection tool is running.", "Confirm the user has a legitimate development or research reason for the tool.", "These tools are legitimate software and commonly used by developers and modders."),
    rule!("W-OVERLAY-INDICATOR", "Overlay Or Stream-Proof Indicator", C::OverlayMemory, S::Warning, K::Low, "heuristic", "A running program or prefetch record has overlay or stream-proof related keywords in its name.", REC_REVIEW, "Overlay and capture-blocking features are also used by recording and streaming tools."),

    // ---------- Warnings: modules & drivers ----------
    rule!("W-SUSPICIOUS-MODULE", "DLL Loaded From User-Writable Location", C::DllInjection, S::Warning, K::Medium, "heuristic", "A process has a DLL loaded from a folder normal users can write to.", REC_REVIEW, "Games and launchers legitimately load mods and plugins from these folders."),
    rule!("W-UNSIGNED-MODULE", "Unsigned DLL Loaded Into Another Process", C::DllInjection, S::Warning, K::Medium, "heuristic", "A process outside user-writable folders has an unsigned DLL loaded from a user-writable folder.", "Identify the DLL and confirm which program installed it.", "Some legitimate overlay, accessibility and mod DLLs are unsigned."),
    rule!("W-VULNERABLE-DRIVER", "Known Vulnerable Driver Present", C::DriverAnalysis, S::Warning, K::Medium, "heuristic", "A driver whose file name is on public vulnerable-driver lists is registered or loaded.", "Check which hardware or tuning tool owns the driver. If it is not expected, investigate its origin.", "The list is name-based; legitimate hardware and monitoring tools ship several of these drivers."),
    rule!("W-USER-DIR-DRIVER", "Driver Loaded From User-Writable Location", C::DriverAnalysis, S::Warning, K::High, "heuristic", "A kernel driver image is located in a folder normal users can write to.", "Inspect the driver file, its signer and what created it.", "Some legitimate development drivers are loaded from custom folders."),
    rule!("W-UNSIGNED-DRIVER", "Unsigned Kernel Driver", C::DriverAnalysis, S::Warning, K::Medium, "heuristic", "A registered driver file has no valid embedded signature and is not a Microsoft catalog file.", REC_REVIEW, "Catalog-signed drivers appear unsigned because catalogs are not checked; cross-check with the signature information."),

    // ---------- Warnings: persistence ----------
    rule!("W-AUTORUN-USER-DIR", "Autorun Points To User-Writable Location", C::Persistence, S::Warning, K::Medium, "heuristic", "An autorun entry launches a program from a folder normal users can write to.", REC_REVIEW, "Many legitimate apps install per-user updaters under AppData."),
    rule!("W-AUTORUN-SCRIPT", "Autorun Runs Script Host Or Encoded Command", C::Persistence, S::Warning, K::High, "heuristic", "An autorun entry launches PowerShell, WScript, mshta, cmd or similar with hidden/encoded/obfuscated arguments.", "Inspect the full command line and the file it references.", "Some legitimate installers and management scripts use script hosts."),
    rule!("W-WINLOGON-MODIFIED", "Winlogon Value Modified", C::Persistence, S::Warning, K::High, "heuristic", "The Winlogon Shell or Userinit value differs from the Windows default.", "Identify the added program and confirm it is expected.", "Some corporate and OEM images customize Winlogon values."),
    rule!("W-APPINIT-DLL", "AppInit_DLLs Injection Configured", C::Persistence, S::Warning, K::Medium, "heuristic", "AppInit_DLLs is configured, which injects a DLL into most user-mode programs.", "Identify the DLL and remove it only after confirming it is unwanted.", "Legitimate legacy software and some accessibility tools use AppInit_DLLs."),
    rule!("W-COM-SHADOW", "Per-User COM Registration Of Interest", C::Persistence, S::Warning, K::Medium, "heuristic", "A per-user COM class registration shadows a machine-wide CLSID or points to a user-writable server.", "Check the CLSID and server path against the owning application.", "Some applications legitimately register per-user COM classes."),
    rule!("W-IFEO-DEBUGGER", "Image File Execution Options Debugger Set", C::Persistence, S::Warning, K::High, "heuristic", "Windows is configured to start a debugger whenever a specific program starts.", "Confirm the debugger is a legitimate development tool chosen by the user.", "Developers legitimately use IFEO debuggers on their own machines."),
    rule!("W-SCHED-TASK-SUSPICIOUS", "Scheduled Task Runs Suspicious Command", C::ScheduledTasks, S::Warning, K::High, "heuristic", "A scheduled task launches a script host, encoded command, user-writable program or obfuscated command.", "Open the task file and confirm what it runs and why.", "Some software updaters legitimately launch scripts from AppData."),
    rule!("W-SCHED-TASK-HIDDEN", "Hidden Scheduled Task", C::ScheduledTasks, S::Warning, K::Medium, "heuristic", "A scheduled task is marked hidden and runs from a user-writable location or script host.", "Review the task trigger and command.", "Hidden tasks are used by some legitimate software too."),
    rule!("W-SERVICE-USER-DIR", "Service Binary In User-Writable Location", C::Services, S::Warning, K::High, "heuristic", "A Windows service or driver runs its binary from a folder normal users can write to.", "Inspect the binary and the service registration.", "Some development and portable tools register services from custom folders."),
    rule!("W-SERVICE-RECENT-INSTALL", "Service Installed Recently", C::Services, S::Warning, K::Medium, "forensic", "The System event log records a new service installation (event 7045) within the last 7 days.", "Confirm the service belongs to software the user installed.", "Event 7045 can be absent if auditing was disabled."),

    // ---------- Warnings: logging & history ----------
    rule!("W-POWERSHELL-HISTORY", "Suspicious PowerShell History Entry", C::PowerShell, S::Warning, K::High, "heuristic", "The PowerShell command history contains commands commonly used to disable protections, hide activity or download code.", "Read the full command and check what it changed.", "History may contain commands copied from troubleshooting guides."),
    rule!("W-POWERSHELL-PROFILE", "Suspicious PowerShell Profile", C::PowerShell, S::Warning, K::High, "heuristic", "A PowerShell profile script contains suspicious commands.", "Inspect the profile file contents.", "Developers sometimes put unusual helpers in profiles."),
    rule!("W-POWERSHELL-LOGGING-OFF", "PowerShell Script Block Logging Disabled", C::PowerShell, S::Warning, K::Medium, "heuristic", "PowerShell script block logging is explicitly disabled by policy.", "Confirm the policy was set deliberately (for example by a managed device policy).", "Script block logging is off by default on Windows."),
    rule!("W-POWERSHELL-LOG-SHRUNK", "PowerShell Event Log Size Reduced", C::EventLogs, S::Warning, K::Medium, "heuristic", "The Windows PowerShell event log maximum size is set very small, which forces quick rollover of history.", "Compare with the Windows default of 15 MB.", "Disk-space tuning tools can reduce log sizes."),
    rule!("W-EVENTLOG-SERVICE-STOPPED", "Windows Event Log Service Is Not Running", C::EventLogs, S::Warning, K::High, "context", "The Windows Event Log service is not running, so new events are not recorded.", "Restart the service if it was stopped unexpectedly.", "A heavily stripped or managed system can disable the service deliberately."),
    rule!("W-RUNMRU-SUSPICIOUS", "Suspicious Windows Run Dialog Entry", C::AntiForensics, S::Warning, K::Medium, "heuristic", "A command typed into the Windows Run box contains hidden, encoded or download-related arguments.", "Confirm who typed the command and what it did.", "Run history is per-user and can be cleared."),
    rule!("W-BAM-EMPTY", "BAM History Is Empty", C::AntiForensics, S::Warning, K::Low, "heuristic", "The Background Activity Moderator key exists but contains no execution records.", "Check whether the PC was recently reset or the profile is new.", "Fresh user profiles can legitimately have no BAM records."),
    rule!("W-BAM-DISABLED", "BAM Execution Logging Disabled", C::AntiForensics, S::Warning, K::High, "heuristic", "The Background Activity Moderator driver service is disabled.", "Re-enable the service (Start = 2) if it was changed without a reason.", "Some privacy or optimization tools disable activity logging."),
    rule!("W-DEFENDER-DISABLED", "Windows Defender Disabled By Policy", C::SystemIntegrity, S::Warning, K::Medium, "context", "Windows Defender real-time protection is disabled through policy or settings.", "Confirm who disabled it; managed devices may be controlled by policy.", "Third-party antivirus and managed policies legitimately disable Defender."),
    rule!("W-UAC-DISABLED", "User Account Control Disabled", C::SystemIntegrity, S::Warning, K::Medium, "context", "EnableLUA is 0, so User Account Control is off.", "Re-enable UAC unless a specific application requires it off.", "Some legacy game setups recommend disabling UAC."),
    rule!("W-VULN-BLOCKLIST-OFF", "Vulnerable Driver Blocklist Disabled", C::DriverAnalysis, S::Warning, K::Medium, "context", "The Microsoft vulnerable driver blocklist is disabled.", "Re-enable the blocklist unless a policy requires it off.", "Older Windows builds may not have the blocklist enabled by default."),

    // ---------- Warnings: network, scripts, games ----------
    rule!("W-SUSPICIOUS-NETWORK", "Suspicious Process Has Remote Connection", C::NetworkActivity, S::Warning, K::Medium, "heuristic", "A process that already has warning-level findings has an established connection to a remote address.", REC_REVIEW, "Network connections are not proof of cheating; many normal apps connect to remote servers."),
    rule!("W-IOC-FILENAME", "IOC File Name Match (Community Pack)", C::CheatLoader, S::Warning, K::Medium, "ioc_filename", "A file name matches a rule from an imported community IOC pack with warning severity.", "Review the pack's provenance and the file before taking action.", "File names are not unique; verify the hash and context."),
    rule!("W-IOC-PATH", "IOC Path Match (Community Pack)", C::CheatLoader, S::Warning, K::Medium, "ioc_path", "A path matches a rule from an imported community IOC pack with warning severity.", "Review the pack's provenance and the matched path.", "Path fragments can match legitimate software folders."),
    rule!("W-IOC-HASH", "IOC Hash Match (Warning Severity Pack)", C::CheatLoader, S::Warning, K::High, "ioc_hash", "A file's SHA-256 hash matches a warning-severity rule in an imported community IOC pack.", "Review the pack's provenance and the file before taking action.", "The pack author chose warning severity, so this is an indicator rather than a confirmed detection."),
    rule!("W-YARA-MATCH", "YARA-Style Rule Match On File", C::CheatLoader, S::Warning, K::Medium, "yara_subset", "A file contains strings that match a YARA-subset rule from a rule pack.", "Inspect the file and the matched rule before drawing a conclusion.", "The subset engine is simpler than full YARA; matches are indicators, not proof."),
    rule!("W-SUSPICIOUS-SCRIPT", "Script Contains Suspicious Commands", C::SuspiciousFiles, S::Warning, K::Medium, "yara_subset", "A script file contains commands commonly used for hiding activity, downloading code or changing system protections.", "Read the script before running it.", "Script files can be legitimate administration or modding tools."),
    rule!("W-SUSPICIOUS-LNK", "Shortcut Points To Script Host Or Hidden Command", C::SuspiciousFiles, S::Warning, K::Medium, "heuristic", "A shortcut (.lnk) references a script host, encoded command, or user-writable executable.", "Open the shortcut's target properties without running it.", "Some legitimate installers ship shortcuts to scripts."),
    rule!("W-MINECRAFT-MOD-KEYWORD", "Suspicious Minecraft Mod File", C::GameArtifacts, S::Warning, K::Medium, "heuristic", "A Minecraft mod file name contains cheat-related keywords.", "Confirm the mod source; remove mods the user did not intentionally install.", "Mod names alone are not proof; some utility mods use similar words."),
    rule!("W-GAME-SUSPICIOUS-FILE", "Suspicious File In Game Directory", C::GameArtifacts, S::Warning, K::Medium, "heuristic", "A file in a game directory has a cheat-related name, a double extension, or a hidden executable attribute.", "Identify the file and where it came from.", "Mods and community tools legitimately add files to some game folders."),
    rule!("W-GAME-UNEXPECTED-MODULE", "Unexpected Loaded Module In Game Process", C::GameArtifacts, S::Warning, K::Medium, "heuristic", "A running game process has a module loaded from a user-writable location or with a suspicious name.", REC_REVIEW, "Overlays (OBS, Discord, Steam, Overwolf) legitimately inject DLLs into games."),

    // ---------- Warnings: configuration, trust & alternate data streams ----------
    rule!("W-HOSTS-FILE-ENTRY", "Non-Default Hosts File Mapping", C::NetworkActivity, S::Warning, K::Medium, "heuristic", "The Windows hosts file maps a hostname to an IP address other than the default localhost entries.", REC_REVIEW, "Hosts entries are commonly used for ad-blocking, local development and enterprise redirection; they are not proof of cheating."),
    rule!("W-PROXY-CONFIGURED", "System Proxy Or PAC Configured", C::NetworkActivity, S::Warning, K::Low, "heuristic", "Internet Settings configure an enabled proxy server or an AutoConfigURL (PAC) script.", REC_REVIEW, "Proxies and PAC files are normal on managed, corporate and privacy-focused systems; loopback proxies can be local debugging tools."),
    rule!("W-DNS-CONFIG", "Unusual Static DNS Override", C::NetworkActivity, S::Warning, K::Low, "heuristic", "A static DNS server is configured as a loopback, wildcard or private-range address, which can redirect name resolution.", REC_REVIEW, "Local resolvers (for example Pi-hole) and corporate DNS legitimately use private or loopback addresses."),
    rule!("W-FIREWALL-DISABLED", "Windows Firewall Profile Disabled", C::SystemIntegrity, S::Warning, K::Medium, "heuristic", "Windows Firewall is disabled for a network profile (Domain, Private/Standard or Public).", "Re-enable Windows Firewall unless a third-party firewall or managed policy owns filtering.", "Third-party firewalls and managed policies commonly disable the built-in Windows Firewall."),
    rule!("W-PATH-ANOMALY", "Suspicious PATH Configuration", C::SystemIntegrity, S::Warning, K::Medium, "heuristic", "The machine or user PATH contains a relative/empty entry, a risky Temp/Downloads/Public location, or a user-writable entry before System32.", REC_REVIEW, "Developer tools and package managers legitimately add user-writable directories to the user PATH."),
    rule!("W-DEFENDER-EXCLUSION", "Microsoft Defender Exclusion Configured", C::SystemIntegrity, S::Warning, K::Medium, "heuristic", "Microsoft Defender has a configured path, extension or process exclusion.", REC_REVIEW, "Exclusions are often added for game folders, development tools or performance reasons; broad or user-writable exclusions are more concerning."),
    rule!("W-ADS-DETECTED", "Alternate Data Stream On Scanned File", C::SuspiciousFiles, S::Warning, K::Medium, "heuristic", "A scanned file has a non-default alternate data stream other than the common Zone.Identifier marker.", REC_REVIEW, "Some applications store metadata in custom data streams; a stream is only an indicator and its content is not executed or read beyond size metadata."),

    // ---------- Warnings: extended read-only checks ----------
    rule!("W-SYSTEM-BINARY-TAMPER", "Core Windows Binary Signature Invalid Or Missing", C::SystemIntegrity, S::Warning, K::High, "verification", "A core System32 binary is missing or its embedded Authenticode signature is invalid (bad digest, untrusted chain or explicit distrust).", "Investigate the file's origin and run Windows system-file verification if the finding is unexpected. DARK AC will not repair or replace it.", "Only embedded signatures of a fixed binary list are checked; catalog-signed binaries appear unsigned and are deliberately not flagged as tampered."),
    rule!("W-PROCESS-MASQUERADE", "Windows Process Name Running From Unexpected Location", C::ProcessExecution, S::Warning, K::High, "heuristic", "A process using the name of a standard Windows executable (for example svchost.exe, lsass.exe or services.exe) is running outside System32/SysWOW64.", "Verify the process path with Task Manager or Process Explorer; malware sometimes reuses trusted process names.", "Process snapshots can miss protected processes and path lookup can fail; a non-system path is a strong indicator but some Windows components live elsewhere (for example explorer.exe in the Windows directory)."),
    rule!("W-PROCESS-ELEVATED-USER-PATH", "Elevated Or SYSTEM Process From User-Writable Path", C::ProcessExecution, S::Warning, K::Medium, "heuristic", "A process running with an elevated administrator token or as LocalSystem has its image in a user-writable directory (such as AppData, Temp, Downloads or Public).", "Identify the program and confirm the user or an installer started it deliberately, then verify its signer.", "Installers, updaters and some development tools run elevated from user-writable folders legitimately; token elevation is queried read-only and protected processes may not be readable."),
    rule!("W-PROCESS-LINEAGE-ANOMALY", "Suspicious Process Parent-Child Relationship", C::ProcessExecution, S::Warning, K::Medium, "heuristic", "The process snapshot shows a risky parent-child pair: a document/browser/communication program or script host launching a script host or user-writable executable, or a service/network process spawning a user-writable child.", "Identify what launched the child process and whether the user intentionally opened that document or ran that tool.", "Parent PID is read from a point-in-time Toolhelp snapshot and can be stale if the real parent exited; APIs such as office and browsers legitimately launch helpers."),
    rule!("W-PE-STRUCTURE-ANOMALY", "PE Header, Section Or Entry-Point Anomaly", C::SuspiciousFiles, S::Warning, K::Medium, "static_pe", "A PE file has structurally inconsistent headers, out-of-bounds or overlapping sections, an entry point outside executable sections, or an inconsistent SizeOfImage/SizeOfHeaders.", "Review the file's origin and check it against a clean copy; do not run an untrusted executable.", "Static parsing only; packed/protected legitimate software can trigger structural anomalies and no files are executed."),
    rule!("W-PE-EXECUTABLE-SECTION", "Writable-Executable Or High-Entropy Executable Section", C::SuspiciousFiles, S::Warning, K::Medium, "static_pe", "A PE executable section is both writable and executable, or an executable section has high entropy (packed or encrypted code).", "Check whether the file is expected packed software; verify its signer and origin.", "Compilers, protectors, installers and DRM often produce packed or W+X sections legitimately; this is never a Detection on its own."),
    rule!("W-PE-IMPORT-ANOMALY", "Malformed Import Table Or High-Risk Import Combination", C::SuspiciousFiles, S::Warning, K::Medium, "static_pe", "A PE import directory is malformed/unmapped, or the import table combines process-injection or process-hollowing API primitives.", "Identify the binary and its signer; debuggers, security tools and game overlays can import these APIs legitimately.", "Import names are parsed statically from disk; packing can hide imports and legitimate debuggers, accessibility tools and security products use the same APIs."),
    rule!("W-PE-PROXY-DLL", "System-Name DLL Outside System Directory Or Forwarding Exports", C::SuspiciousFiles, S::Warning, K::High, "static_pe", "A user-writable or non-system folder contains a DLL named like a Windows system DLL, or a non-system DLL forwards its exports.", "Inspect the DLL and the directory it was loaded from; verify whether a legitimate application installed it.", "Some legitimate applications ship private copies of system-named DLLs; the verdict combines path and export-table evidence only."),
    rule!("W-PE-OVERLAY", "Executable Has Appended Overlay Data", C::SuspiciousFiles, S::Warning, K::Low, "static_pe", "A PE file has a significant overlay of bytes beyond its last section and certificate table.", "Check where the file came from and whether its signer is expected.", "Installers, self-extracting archives and signed software with custom metadata legitimately carry overlays."),
    rule!("W-PE-DEBUG-PATH", "PE Debug Path Points Into A User-Writable Folder", C::SuspiciousFiles, S::Warning, K::Low, "static_pe", "A CodeView/RSDS debug record contains a PDB path inside a user profile, Temp, Downloads or another user-writable location.", "Use the build path as context only; confirm the binary's origin and signature.", "Release builds often retain developer PDB paths from build agents and user profiles; this is a weak contextual indicator."),
    rule!("W-FILE-MAGIC-MISMATCH", "File Signature Does Not Match Extension", C::SuspiciousFiles, S::Warning, K::Medium, "heuristic", "A file with an executable extension does not start with MZ, or a file with a document/data/script extension starts with MZ executable magic.", "Inspect the file without running it and verify where it came from.", "A few legitimate script wrappers or placeholder executables can have unusual magic bytes; non-MZ executable-extension files are flagged only when readable and non-empty."),
    rule!("W-KNOWNDLL-ANOMALY", "KnownDLL Entry Missing Or Outside System Directory", C::SystemIntegrity, S::Warning, K::High, "configuration", "A KnownDLLs registry entry resolves to a missing file or to a path outside System32/SysWOW64, or KnownDLLPath points outside the system directory.", "Inspect the KnownDLLs key and remove unexpected entries only after confirming they were not placed by a legitimate application.", "KnownDLLs is a Windows DLL search-order mechanism; registry state is read only and some enterprise or development setups customize it."),
    rule!("W-LSA-PACKAGE-ANOMALY", "LSA Security/Authentication Package Anomaly", C::SystemIntegrity, S::Warning, K::Medium, "configuration", "An LSA security, authentication or notification package cannot be resolved to a system DLL, points to a user-writable location, or is not a standard Windows package name.", "Identify the software that registered the package; EDR, VPN and smart-card products legitimately add LSA packages.", "Third-party security and authentication products commonly install LSA packages; unresolved/user-writable paths are stronger than an unknown package name alone."),
    rule!("W-SILENT-PROCESS-EXIT", "SilentProcessExit Monitor Process Configured", C::Persistence, S::Warning, K::Medium, "configuration", "An Image File Execution Options SilentProcessExit entry defines a MonitorProcess, which can launch a debugger/monitor when the named process exits.", "Confirm which application configured the monitor process and whether it is a legitimate debugger.", "Debugging and monitoring tools legitimately configure SilentProcessExit for crash collection."),
    rule!("W-SHELL-HOOK-USER", "Shell Extension Hook In User-Writable Or Missing Location", C::Persistence, S::Warning, K::Medium, "configuration", "A ShellExecuteHooks or ShellIconOverlayIdentifiers CLSID resolves to an InprocServer32 DLL in a user-writable location or a missing file.", "Identify the shell extension and its parent application.", "Legitimate shell extensions and overlay handlers are often installed per-user; verify the signer and origin."),
    rule!("W-BHO-USER", "Browser Helper Object In User-Writable Or Missing Location", C::Persistence, S::Warning, K::Medium, "configuration", "A Browser Helper Object CLSID registered under Explorer resolves to a DLL in a user-writable location or a missing file.", "Identify the browser add-on and its parent application; remove it only if unexpected.", "Some legitimate browser toolbars and password managers register BHOs; user-writable paths are also normal for per-user installs."),
    rule!("W-USER-ROOT-CERTIFICATE", "Certificate In Per-User Root Store", C::SystemIntegrity, S::Warning, K::Medium, "configuration", "The current user's Root certificate store contains at least one certificate; clean Windows profiles normally have no per-user root certificates.", "Inspect each thumbprint in certmgr.msc and remove certificates that were not deliberately installed.", "Per-user roots are legitimate for local development, proxies, enterprise management and some privacy tools; DARK AC does not parse certificate subjects or verify trust."),
    rule!("W-TIME-SYNC-DISABLED", "Windows Time Synchronization Disabled", C::SystemIntegrity, S::Warning, K::Low, "configuration", "The W32Time service is disabled (Start=4), its Parameters\\Type is NoSync, or the NtpClient provider is disabled.", "Confirm time synchronization is intentionally disabled; VMs and managed domain systems may use a different time source.", "Domain controllers, VMs and managed systems often disable or redirect time synchronization; this is contextual for timeline evidence."),
    rule!("W-VIRTUAL-INPUT-DEVICE", "Virtual, Remote Or Emulated Input Device Present", C::HardwareFirmware, S::Warning, K::Low, "inventory", "A HID, USB or ROOT keyboard/mouse/input device description or instance path indicates a virtual, remote, RDP, emulated or VM input device.", "Confirm virtual/remote input is expected (remote desktop, VM, virtual gamepad or accessibility tool).", "Virtual machines, remote desktop sessions, virtual gamepads and accessibility software legitimately expose virtual input devices."),
    rule!("W-CAPTURE-EXCLUDED-WINDOW", "Window Excluded From Screen Capture", C::OverlayMemory, S::Warning, K::Low, "window_metadata", "A visible top-level window reports GetWindowDisplayAffinity WDA_EXCLUDEFROMCAPTURE or WDA_MONITOR.", "Identify the window owner and decide whether capture exclusion is expected (streaming/recording overlay, privacy tool or security software).", "Capture exclusion is used legitimately by streaming tools, privacy filters and DRM applications; it is only a low-confidence overlay indicator."),
    rule!("W-POWERSHELL-SCRIPTBLOCK", "Suspicious PowerShell Script Block Event", C::PowerShell, S::Warning, K::High, "event_log", "A PowerShell Operational log event 4104 (script block logging) contains commands commonly used to hide activity, download code or disable protections.", "Read the full script block event and confirm what ran; the event log may not be enabled.", "Depends on Script Block Logging being enabled and the Operational log being readable; matching is keyword-based and legitimate administration scripts can match."),

    // ---------- Detections ----------
    rule!("T-TESTSIGNING-ENABLED", "Test Signing Enabled", C::KernelIntegrity, S::Detection, K::Confirmed, "tampering", "Windows started with TESTSIGNING in SystemStartOptions, so unsigned kernel drivers can load.", "Restart with test signing disabled and review why it was enabled.", "SystemStartOptions must be readable; a missing value is reported as unknown, not clean."),
    rule!("T-KERNEL-DEBUG-ENABLED", "Kernel Debugging Enabled", C::KernelIntegrity, S::Detection, K::Confirmed, "tampering", "Windows started with kernel debugging enabled (DEBUG in SystemStartOptions).", "Disable kernel debugging and investigate who enabled it.", "Developers enable kernel debugging on test machines."),
    rule!("T-INTEGRITY-CHECKS-DISABLED", "Driver Signature Enforcement Disabled", C::KernelIntegrity, S::Detection, K::Confirmed, "tampering", "Windows started with integrity checks disabled (NOINTEGRITYCHECKS or DISABLE_INTEGRITY_CHECKS).", "Remove the boot option and restart.", LIM_NONE),
    rule!("T-EVENTLOG-CLEARED-SESSION", "Event Log Cleared During Current Session", C::EventLogs, S::Detection, K::High, "tampering", "The Security log (event 1102) or System log (event 104) was cleared after the current boot.", "Treat earlier events as unreliable and preserve the current logs before further use.", "Requires reading the Security log (administrator rights). Without it the check is reported as unavailable."),
    rule!("T-PREFETCH-DISABLED", "Prefetch / SysMain Recording Disabled", C::Prefetch, S::Detection, K::High, "tampering", "Prefetch recording is disabled in the registry (EnablePrefetcher = 0) or the SysMain service is disabled.", "Re-enable Prefetch unless the system runs on an SSD and was tuned deliberately.", "Some optimizers and SSD tuning guides disable Prefetch/SysMain on purpose."),
    rule!("T-PREFETCH-FOLDER-MISSING", "Prefetch Folder Missing", C::Prefetch, S::Detection, K::Medium, "tampering", "The Windows Prefetch folder does not exist.", "Check whether Prefetch was disabled or the folder was removed.", "Windows can run without Prefetch on servers and heavily tuned systems."),
    rule!("W-EVENTLOG-CLEARED-OLD", "Event Log Cleared Before Current Session", C::EventLogs, S::Warning, K::Low, "forensic", "The Security log (event 1102) or System log (event 104) was cleared at some time before the current boot.", "Review why the log was cleared and whether retention policy explains it.", "Cleared logs are sometimes caused by maintenance or log-size limits; without a baseline the time of clearing cannot be tied to a user."),
    rule!("W-MEM-RWX-REGION", "Writable-Executable Memory Region In Scoped Process", C::OverlayMemory, S::Warning, K::Medium, "heuristic", "A scoped process has a committed memory region that is both writable and executable (for example PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY).", "Identify the process and the region; JIT runtimes, browsers, overlays and some protectors allocate RWX memory legitimately. Compare with the process signer, loaded modules and behaviour.", "Snapshot of VirtualQueryEx region protections only; no write-to-execute transition history and no code-page hash. Browsers, .NET/JIT runtimes and graphics drivers commonly use RWX pages."),
    rule!("W-MEM-UNBACKED-EXEC-REGION", "Executable Memory Outside Loaded Modules", C::OverlayMemory, S::Warning, K::Medium, "heuristic", "A scoped process has a committed executable memory region whose address range does not overlap any loaded module reported by module enumeration.", "Confirm whether the region belongs to a JIT code cache, graphics driver or legitimate runtime that allocates executable memory outside modules; correlate with the process signer and module list.", "Module ranges come from EnumProcessModulesEx. Manually mapped or unlinked modules are what this indicator looks for, but JIT caches and some drivers legitimately allocate executable memory outside modules."),
    rule!("W-MEM-PRIVATE-PE-IMAGE", "Private Executable Memory With PE Header", C::OverlayMemory, S::Warning, K::Medium, "heuristic", "A private, committed, executable memory region begins with an MZ header (and a PE signature when readable) although no module image backs that region.", "Investigate as a possible manually mapped or reflectively loaded image; confirm the process signer and whether the memory belongs to a legitimate runtime, packer or security product.", "Only the first 64 bytes of private executable regions are read plus a bounded PE signature check; encrypted, obfuscated or headerless images are not detected. Some packers and security products map PE images privately."),
    rule!("W-SELF-DEBUGGER-ATTACHED", "Debugger Attached To DARK AC Process", C::SystemIntegrity, S::Warning, K::Medium, "heuristic", "A debugger is attached to the DARK AC process (IsDebuggerPresent or CheckRemoteDebuggerPresent reports true).", "Close the debugger before relying on scan results. Running under a debugger is legitimate during development and troubleshooting, but a debugger can alter or observe the scan.", "Only the standard user-mode debugger APIs are checked; kernel debuggers, hypervisor-based debuggers and some instrumentation tools evade them. Debugger attachment is expected in development builds."),
    rule!("T-IFEO-HIJACK", "IFEO Debugger Launch Hijack", C::Persistence, S::Detection, K::High, "tampering", "An Image File Execution Options Debugger value points to a program in a user-writable location.", "Inspect the target program; remove the Debugger value if it is not a known debugger.", "Legitimate debuggers are usually installed in Program Files or Windows Kits."),
    rule!("T-COM-HIJACK", "COM Hijack Found", C::Persistence, S::Detection, K::High, "tampering", "A per-user COM registration shadows a machine-wide CLSID and loads its server from a user-writable location.", "Identify the owning application and remove the per-user registration if unexpected.", "Some applications install per-user COM servers in AppData legitimately."),
    rule!("T-FILE-ASSOC-HIJACK", "File Type Handler Hijack", C::Persistence, S::Detection, K::High, "tampering", "The handler for .cpl, .msi, .reg or .inf no longer runs the standard Windows program.", "Restore the default handler for the extension.", "Corporate images can change file associations deliberately."),
    rule!("T-HASH-IOC-MATCH", "Known Cheat File Hash Match (Trusted Rule Pack)", C::CheatLoader, S::Detection, K::Confirmed, "ioc_hash", "A file's SHA-256 hash matches a Detection-grade rule in an imported, provenance-recorded IOC pack.", "Preserve the file for review and check the pack's provenance. DARK AC will not delete it.", "Depends on the accuracy of the imported pack; built-in rules contain no cheat hashes."),
    rule!("T-YARA-IOC-MATCH", "YARA Rule Match (Detection Severity Pack)", C::CheatLoader, S::Detection, K::High, "yara_subset", "A file contains a pattern that matches a Detection-grade YARA-subset rule from an imported IOC pack.", "Preserve the file for review and check the pack's provenance and rule text.", "The subset engine is simpler than full YARA; a content match is strong evidence only when the rule is specific and the pack is trusted."),
    rule!("T-GAME-BASELINE-MISMATCH", "Game File Modified Against Trusted Baseline", C::GameArtifacts, S::Detection, K::Confirmed, "baseline", "A game file's SHA-256 differs from the hash recorded in a user-imported trusted baseline for that game.", "Verify the game installation (for example with the launcher's file check) and review what changed.", "Only files listed in the trusted baseline are checked."),
    rule!("T-GAME-BASELINE-EXTRA", "Unexpected File In Game Directory (Trusted Baseline)", C::GameArtifacts, S::Detection, K::Confirmed, "baseline", "A file exists in a game directory that is not listed in the user-imported trusted baseline.", "Identify the file and where it came from before removing it.", "Baseline must be captured from a clean installation and kept current after game updates."),
    rule!("T-SELF-INTEGRITY-FAILURE", "DARK AC Self-Integrity Verification Failed", C::SystemIntegrity, S::Detection, K::Confirmed, "tampering", "DARK AC verified its own executable and found tampering: the on-disk file no longer matches the embedded keyed integrity digest, the in-memory code section differs from the file on disk (runtime patch or breakpoint), or a built-in rule/catalogue invariant failed.", "Replace the executable with an unmodified copy obtained from a trusted source; do not trust results produced by a modified build and re-run the scan.", "Client-side self-checks can be neutralised by a determined attacker who patches out the verification code itself; there is no server attestation and the build is not code-signed. A failure is strong evidence of tampering, but absence of a failure is not proof of authenticity."),
];

/// Build a Finding pre-filled from the built-in catalog (name, category, description,
/// recommendation, limitations, default severity/confidence and severity explanation).
/// Returns None when the rule id is not in the catalog, so a typo can never silently
/// produce an undocumented finding.
pub fn builtin_finding(rule_id: &str) -> Option<darkac_core::Finding> {
    let r = BUILTIN_RULES.iter().find(|r| r.id == rule_id)?;
    Some(builtin_finding_from(r, r.severity, r.confidence))
}

/// Same as [`builtin_finding`] but with an explicit severity/confidence chosen by the caller.
/// The explanation always states what was overridden and why the rule allows it.
pub fn builtin_finding_with(
    rule_id: &str,
    severity: Severity,
    confidence: Confidence,
) -> Option<darkac_core::Finding> {
    let r = BUILTIN_RULES.iter().find(|r| r.id == rule_id)?;
    Some(builtin_finding_from(r, severity, confidence))
}

fn builtin_finding_from(
    r: &BuiltinRule,
    severity: Severity,
    confidence: Confidence,
) -> darkac_core::Finding {
    let mut f = darkac_core::Finding::new(r.id, r.name, severity, r.category);
    f.description = r.description.to_string();
    f.recommendation = r.recommendation.to_string();
    f.limitations = r.limitations.to_string();
    f.confidence = confidence;
    let mut explanation = format!(
        "Classified as {} with {} confidence. Rule basis: {}. Limitation: {}",
        severity.as_str(),
        confidence.as_str(),
        r.description,
        r.limitations
    );
    if severity != r.severity || confidence != r.confidence {
        explanation.push_str(&format!(
            " This finding uses {} / {} instead of the rule default {} / {} because of the specific evidence described in 'why flagged'.",
            severity.as_str(), confidence.as_str(), r.severity.as_str(), r.confidence.as_str()
        ));
    }
    f.explanation = explanation;
    f.tags.push(r.kind.to_string());
    f
}

pub fn builtin_rule_infos() -> Vec<RuleInfo> {
    BUILTIN_RULES
        .iter()
        .map(|r| RuleInfo {
            id: r.id.to_string(),
            name: r.name.to_string(),
            category: r.category,
            severity: r.severity,
            confidence: r.confidence,
            kind: r.kind.to_string(),
            pack: BUILTIN_PACK_NAME.to_string(),
            pack_version: BUILTIN_PACK_VERSION.to_string(),
            provenance: "built-in".to_string(),
            description: r.description.to_string(),
            recommendation: r.recommendation.to_string(),
            limitations: r.limitations.to_string(),
            enabled: true,
        })
        .collect()
}

/// A matched IOC pack rule (hash, file name or path).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IocMatch {
    pub ioc_rule_id: String,
    pub name: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub pack_name: String,
    pub pack_version: String,
    pub provenance: String,
    pub author: String,
    pub recommendation: String,
    pub limitations: String,
    pub matcher: String,
}

#[derive(Debug, Clone)]
pub struct CompiledYara {
    pub rule: YaraRule,
    pub meta: IocMatch,
}

/// Result of a YARA-subset content match.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct YaraMatch {
    pub yara_rule: String,
    pub ioc_rule_id: String,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub pack_name: String,
    pub pack_version: String,
    pub provenance: String,
    pub recommendation: String,
    pub limitations: String,
}

#[derive(Clone)]
pub struct RuleSet {
    pub packs: Vec<LoadedPack>,
    pub compiled: Vec<CompiledPackRule>,
    pub yara: Vec<CompiledYara>,
}

impl RuleSet {
    pub fn new(packs: Vec<LoadedPack>) -> Result<Self, String> {
        let mut compiled = Vec::new();
        let mut yara = Vec::new();
        for lp in &packs {
            for r in &lp.pack.rules {
                let severity =
                    parse_severity(&r.severity).map_err(|e| format!("{}: {}", lp.pack.name, e))?;
                let confidence = parse_confidence(&r.confidence)
                    .map_err(|e| format!("{}: {}", lp.pack.name, e))?;
                if let Some(src) = &r.yara {
                    for yr in
                        parse_yara(src).map_err(|e| format!("{}/{}: {}", lp.pack.name, r.id, e))?
                    {
                        let yara_name = yr.name.clone();
                        yara.push(CompiledYara {
                            rule: yr,
                            meta: IocMatch {
                                ioc_rule_id: r.id.clone(),
                                name: r.name.clone(),
                                description: r.description.clone(),
                                severity,
                                confidence,
                                category: r.category,
                                pack_name: lp.pack.name.clone(),
                                pack_version: lp.pack.version.clone(),
                                provenance: lp.pack.provenance.clone(),
                                author: lp.pack.author.clone(),
                                recommendation: if r.recommendation.is_empty() {
                                    REC_REVIEW.to_string()
                                } else {
                                    r.recommendation.clone()
                                },
                                limitations: if r.limitations.is_empty() {
                                    LIM_NONE.to_string()
                                } else {
                                    r.limitations.clone()
                                },
                                matcher: format!("yara:{}", yara_name),
                            },
                        });
                    }
                }
                compiled.push(CompiledPackRule::new(lp, r, severity, confidence));
            }
        }
        Ok(Self {
            packs,
            compiled,
            yara,
        })
    }

    pub fn empty() -> Self {
        Self {
            packs: Vec::new(),
            compiled: Vec::new(),
            yara: Vec::new(),
        }
    }

    pub fn rule_infos(&self) -> Vec<RuleInfo> {
        let mut out = builtin_rule_infos();
        for lp in &self.packs {
            for r in &lp.pack.rules {
                let severity = parse_severity(&r.severity).unwrap_or(Severity::Warning);
                let confidence = parse_confidence(&r.confidence).unwrap_or(Confidence::Low);
                out.push(RuleInfo {
                    id: r.id.clone(),
                    name: r.name.clone(),
                    category: r.category,
                    severity,
                    confidence,
                    kind: if !r.hashes_sha256.is_empty() {
                        "ioc_hash".into()
                    } else if r.yara.is_some() {
                        "yara_subset".into()
                    } else if !r.file_names.is_empty() {
                        "ioc_filename".into()
                    } else {
                        "ioc_path".into()
                    },
                    pack: lp.pack.name.clone(),
                    pack_version: lp.pack.version.clone(),
                    provenance: lp.pack.provenance.clone(),
                    description: r.description.clone(),
                    recommendation: r.recommendation.clone(),
                    limitations: r.limitations.clone(),
                    enabled: true,
                });
            }
        }
        out
    }

    pub fn hash_matches(&self, sha256: &str) -> Vec<IocMatch> {
        let h = sha256.to_ascii_lowercase();
        let mut out = Vec::new();
        for c in &self.compiled {
            if c.rule
                .hashes_sha256
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&h))
            {
                let mut m = c.meta.clone();
                m.matcher = format!("sha256:{}", h);
                out.push(m);
            }
        }
        out
    }

    pub fn filename_matches(&self, name: &str) -> Vec<IocMatch> {
        let lower = name.to_ascii_lowercase();
        let mut out = Vec::new();
        for c in &self.compiled {
            if c.rule
                .file_names
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&lower))
            {
                let mut m = c.meta.clone();
                m.matcher = format!("filename:{}", name);
                out.push(m);
            }
        }
        out
    }

    pub fn path_matches(&self, path: &str) -> Vec<IocMatch> {
        let lower = path.replace('/', "\\").to_ascii_lowercase();
        let mut out = Vec::new();
        for c in &self.compiled {
            if let Some(frag) = c
                .rule
                .path_contains
                .iter()
                .find(|f| lower.contains(&f.replace('/', "\\").to_ascii_lowercase()))
            {
                let mut m = c.meta.clone();
                m.matcher = format!("path:{}", frag);
                out.push(m);
            }
        }
        out
    }

    pub fn yara_matches(&self, data: &[u8]) -> Vec<YaraMatch> {
        let mut out = Vec::new();
        for cy in &self.yara {
            if match_rule(&cy.rule, data) {
                out.push(YaraMatch {
                    yara_rule: cy.rule.name.clone(),
                    ioc_rule_id: cy.meta.ioc_rule_id.clone(),
                    name: cy.meta.name.clone(),
                    severity: cy.meta.severity,
                    confidence: cy.meta.confidence,
                    category: cy.meta.category,
                    pack_name: cy.meta.pack_name.clone(),
                    pack_version: cy.meta.pack_version.clone(),
                    provenance: cy.meta.provenance.clone(),
                    recommendation: cy.meta.recommendation.clone(),
                    limitations: cy.meta.limitations.clone(),
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ioc::parse_pack;

    #[test]
    fn builtin_catalog_ids_are_unique_and_well_formed() {
        let mut ids: Vec<&str> = BUILTIN_RULES.iter().map(|r| r.id).collect();
        let total = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(total, ids.len(), "duplicate built-in rule ids");
        for r in BUILTIN_RULES {
            assert!(
                r.id.starts_with("INFO-") || r.id.starts_with("W-") || r.id.starts_with("T-"),
                "bad rule prefix {}",
                r.id
            );
            assert!(!r.name.is_empty() && !r.description.is_empty());
            if r.severity == Severity::Detection {
                assert!(
                    r.id.starts_with("T-"),
                    "detection rule {} must use T- prefix",
                    r.id
                );
            }
        }
        assert!(builtin_rule_infos().len() >= 40);
    }

    #[test]
    fn pack_rules_match_by_hash_name_and_path() {
        let hash = crate::sha256_hex(b"fixture bytes");
        let json = format!(
            r#"{{
              "schema": "darkac.ioc-pack.v1", "name": "Unit Pack", "version": "1.2.0", "author": "QA", "provenance": "unit test fixture",
              "rules": [
                {{ "id": "U-1", "name": "Fixture", "description": "fixture rule", "severity": "detection", "confidence": "confirmed", "category": "cheat_loader",
                   "hashesSha256": ["{}"], "fileNames": ["Fixture.exe"], "pathContains": ["\\DarkACFixtures\\"],
                   "yara": "rule FixtureRule {{ strings: $a = \"DARKAC_MARKER\" nocase condition: any of them }}" }}
              ]
            }}"#,
            hash
        );
        let (pack, sha) = parse_pack(&json).unwrap();
        let set = RuleSet::new(vec![LoadedPack::from_pack(pack, sha, None)]).unwrap();
        assert_eq!(set.hash_matches(&hash).len(), 1);
        assert_eq!(set.filename_matches("fixture.exe").len(), 1);
        assert_eq!(
            set.path_matches("C:\\Users\\x\\DarkACFixtures\\a.bin")
                .len(),
            1
        );
        assert!(set.path_matches("C:\\Windows\\a.bin").is_empty());
        let y = set.yara_matches(b"xx darkac_marker yy");
        assert_eq!(y.len(), 1);
        assert_eq!(y[0].yara_rule, "FixtureRule");
        assert_eq!(y[0].severity, Severity::Detection);
        assert!(set.yara_matches(b"nothing").is_empty());
        assert!(set
            .rule_infos()
            .iter()
            .any(|r| r.id == "U-1" && r.pack == "Unit Pack"));
    }
}
