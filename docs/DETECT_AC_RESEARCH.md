# detect.ac Research Notes

Research date: 2026-12-27
Reference: <https://detect.ac/docs> ("Detection Docs: Every Scan Flag Explained")

## 1. Scope and method

- The public documentation index at `detect.ac/docs` was reviewed. It lists **197 total flags**: **34 Information**, **96 Warning**, **67 Detection**, grouped into named categories, with a short explanation for each flag.
- Only the public documentation was studied. No proprietary source code, private detection signatures, backend responses, checklists or assets were accessed or copied. No cheat software was downloaded.
- Some documented flags are marked as emitted only by specific game builds (for example "Beta Fortnite / FiveM / Siege / FreeFire" or "FiveM / Siege / DayZ / Counter-Strike"). DARK AC does not claim per-build parity with any private scanner.
- The reference scanner described in these docs is a **PIN based scan sent to a backend** ("Self scanning detected: the PIN was used to scan the PC of the account that created it"; "Networking Initialization Failed: the scanner could not set up its network connection"; "Detection Rules Download Failed: the scanner could not download its latest detection rules"). DARK AC is deliberately the opposite architecture: **local, offline, read-only, account-free**, with every decision made by the Rust engine on the local machine.

## 2. Severity model in the reference

| Level | Meaning in the reference docs | DARK AC equivalent |
|---|---|---|
| Information | Context: system state, identifiers, benign activity. | `Information`: context or forensic inventory. Never counted as cheating. |
| Warning | "Usually suspicious behaviour that needs a closer look. Not immediately bannable on its own, but should be reviewed - especially in combination with other flags." | `Warning`: suspicious indicator with an explanation, legitimate-use note and an allowlist path. |
| Detection | "High-confidence evidence of cheating, active bypasses, or tampering - these are the actionable findings." | `Detection`: only from verified tampering against known Windows defaults, a user-created game baseline, or a trusted imported rule pack with Detection severity. |

Several reference flags change severity with evidence ("Some forms show as a Warning", "Shown as Information when only a smaller change to a log file is seen", "Created and Deleted traces show as a Warning"). DARK AC copies this **evidence-dependent severity** principle (for example `T-IFEO-HIJACK` versus `W-IFEO-DEBUGGER` for an entry created during the current session, and `T-EVENTLOG-CLEARED-SESSION` versus `W-EVENTLOG-CLEARED-OLD`).

## 3. Categories seen in the reference documentation

The documentation groups flags into these themes (the names below are the headings and topic groups shown on the page at research time; flag counts are the totals in those groups where the page listed them):

| Topic group in the reference | Example documented flags | Evidence the reference relies on |
|---|---|---|
| Scan environment (Info 4 / Warning 4 / Detection 4) | Self Scanning Detected, Networking Initialization Failed, Detection Rules Download Failed | The reference's own online scan pipeline and rule download |
| Accounts & Identity (Info 5) | Epic ID Found, User Logon Time | Account identifiers stored on disk, session anchor time |
| File & Device Activity (Info 11) | File Transferred Over Anydesk, Downloaded / Saved File, Malicious File (Defender History), Minecraft Mods, Custom Detection | AnyDesk history, download records, Defender history, launcher mod folders, user scripts |
| BAM & Install Date (4+ flags) | Amcache Not Found, Service Modified (BAM driver), BAM Has Been Cleaned, Spoofed Windows Install Date | Amcache hive, BAM driver state, BAM registry data, Windows install date vs other timestamps |
| EventLog Tampering (5) | Eventlog Bypass (log file locked), Eventlog Has Been Stopped | Event log file state and Event Log service state |
| USN Journal & FAT Drives (10) | File Ran With Modified Extension, Suspicious File Ran As Admin Since Logon, Executed .bat / .cmd File, Executed VBS Script, Suspicious Executed File, Possible AHK Bypass Script Found | USN journal, execution records, file history |
| PowerShell Activity (6) | Possible Suspicious Powershell Command, Potentially Malicious Powershell Profile, PowerShell History / Profile Changed | PSReadLine history file, profile scripts, timestamps |
| Generic Bypass Indicators (11) | Possible Bypass Method (volume without drive letter), Possible Prefetch Bypass, Suspicious Alternate Data Stream, NVIDIA Streamproof Bypass (Registry Modified), Run History Cleared | Mount manager, prefetch files, ADS enumeration, NVIDIA registry keys, RunMRU |
| Services, Tasks & Autoruns (7) | Suspicious Autoruns Entry, Suspicious WMI Instruction Found, Suspicious Task, Obfuscated Task Found | Autorun locations, WMI permanent event subscriptions, Task Scheduler store |
| Hardware & Firmware (8) | Possible HDMI Fuser Detected, Possible Spoofed DMA Found, Possible DMA Card Or KMBox USB Found, Secure Boot Disabled, Registry Software Device Found | Display/EDID data, PCI/USB device descriptors, device database, Secure Boot state, registry-enumerated devices |
| Drivers & Boot Settings (7) | Vulnerable Driver Found, Boot Driver Override Found | Driver inventory, public vulnerable-driver list, service start configuration |
| In-Process Memory Discoveries (12) | Previously Injected DLL, App Has Suspicious Data Usage, Found In Dnscache, Explorer History Strings Erased | Process memory/heap strings, SRUM, DNS cache, Explorer history |
| Generic File Tampering (4) | Prefetch File Typed / Modified, ICACLS.EXE Used | Prefetch file metadata, USN journal, execution records |
| Website & Download Activity | User Visited Website, File Downloaded | Browser history and download records |
| Logging & History Bypasses (9) | Logging Disabled, Cleared Event Log Since Logon (Critical), SRUM Database Tampering, Execution Record Erased | Event log metadata, SRUM database, execution artifact continuity |
| Hijacks & Persistence (7) | COM Hijack Found, IFEO Bypass Found, Fake Certificate Found | COM registration vs known defaults, IFEO debugger values, certificate stores and signing tools |
| Task & Service Tampering (5) | Suspended Thread, Process Tampering Running, Game Memory Reader Running | Thread/handle inspection of running processes |
| Hardware Detection (7, Beta) | EFI Bypass, Firmware Cheat Found | Firmware/boot records, SPI/firmware inspection |
| Overlays & Streamproof (4) | NVIDIA Streamproof Bypass (Tampered) | NVIDIA process/registry integrity |
| Drivers & Kernel (4) | Cheat Driver Running Or Found, Kernel Mapper Symbol Cache Found, Read Blocked File Found | Known-cheat driver database, kernel mapper artefacts, locked-file detection |
| Cheat Execution Evidence (5) | Cheat Ran Since Logon, Cheat Found In Lsass.exe | Named cheat/cleaner execution records and network endpoints from a private signature service |
| Cheat Discovery in Memory / On Disk (1 + 6) | Custom String Found (Detection), Known Cheat Or Bypass Found, Cheat Hash Found In Amcache Raw Data, Custom Amcache Hash Found, Custom Rule (YARA) | Memory scanning, private file-name database, Amcache raw data, YARA rules |
| Misc Bypasses (3) | Network Path Visited | Shell bags / user assistant records, network shares |

## 4. What DARK AC implements independently

DARK AC re-implements the **technique**, not the reference's data. Where the reference depends on a cloud signature database, kernel visibility, memory reading or browser data, DARK AC either implements a weaker read-only, offline alternative or leaves it out and says so.

| Area | Independent DARK AC implementation |
|---|---|
| Execution history | Own parsers for Prefetch (MAM compressed, version 30), Amcache (`InventoryApplicationFile`), BAM (`bam`/`dam` UserSettings). Synthetic fixture tests prove the parsers. |
| Persistence | Run/RunOnce, Winlogon Shell/Userinit, AppInit_DLLs, IFEO debuggers, COM registration (HKCU\Software\Classes\CLSID shadowing), file association handlers (`.exe`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`), startup folders, scheduled tasks (Task Scheduler XML), services. |
| Event logs | Read-only queries for Event ID 104 (log cleared), 1102 (audit log cleared), 7045 (service installed), 7040 (service start type changed), 4103/4104 (PowerShell), Defender 1116/1117. |
| Kernel posture | `bcdedit`-free registry boot options (`TestSigning`, `Debug`, `nointegritychecks`), Secure Boot UEFI variable, HVCI/VBS, vulnerable-driver blocklist state, ACPI DMAR/IVRS table presence, CPUID hypervisor bit. |
| Driver inventory | Enumeration from `HKLM\SYSTEM\CurrentControlSet\Services`, path resolution, existence, running state, embedded Authenticode verification, public vulnerable-driver name list. |
| Suspicious files | Name/path heuristics with word-boundary token matching, double extensions, hidden/system executables in user-writable folders, script content heuristics, `.lnk` target analysis, alternate data stream name/size enumeration on scanned NTFS files (contents are never read). |
| Configuration & network settings | Read-only hosts-file mapping review, WinINET proxy/PAC inspection, static DNS override review, Windows Firewall profile state, machine/user PATH anomalies and Defender exclusions, all reported as Warnings with legitimate-use context. |
| Game integrity | 13 game adapters; optional SHA-256 baselines created from a clean install; unexpected-file and modified-file findings are Detection severity only when a trusted baseline exists. |
| IOC matching | User-imported `darkac.ioc-pack.v1` packs: SHA-256, file names, path fragments and a documented YARA-subset matcher. Provenance, author and version are stored and shown. |
| Live monitoring | `notify` watchers on game folders and `%TEMP%`, periodic process/driver/security deltas, and evaluation of new executables and scripts. |

## 5. What DARK AC deliberately does not reproduce

These are **not** claimed as features:

- **Cloud/PIN scanning, remote backend, rule download.** DARK AC never uploads, never requires an account, and works with no network.
- **Private cheat name/signature databases.** DARK AC ships **no built-in cheat hashes or cheat names**. Detection-grade file findings only come from rule packs the user imports with recorded provenance, or from a baseline the user created.
- **Memory scanning or reading game processes.** DARK AC does not open game processes with memory-read rights and does not inject. External cheat overlays and in-memory signatures are out of scope.
- **Kernel drivers, firmware/EFI parsing, DMA card fingerprinting, HDMI fuser detection.** All require hardware databases, kernel components or reboot-level visibility that a read-only user-mode tool cannot provide safely.
- **Browser history, download databases, DNS cache, SRUM, Explorer history, AnyDesk logs, account IDs.** These are personal data unrelated to system integrity; DARK AC does not collect them.
- **WMI permanent event subscription persistence, alternate data stream content analysis (only stream names and sizes are enumerated), SRUM database tampering, install-date spoofing, AHK-specific rules, known-cheat Lsass network endpoints.** Not implemented; listed as limitations in the coverage matrix and the 760-item detection capability catalogue (`docs/DETECTION_CATALOGUE.md`).

## 6. False-positive lessons taken from the reference docs

The reference repeatedly frames findings as "a lead, not proof" (DMA devices, Secure Boot, vulnerable drivers, injected DLLs, mods, AutoHotkey). DARK AC encodes that stance in code:

- Every built-in rule has a written limitation and recommendation in the rule catalog.
- A single suspicious indicator stays a Warning. Correlation can raise **confidence** and add related-finding links, but never turns a Warning into a Detection.
- Legitimate software (OBS, Discord, Steam, Overwolf, MSI Afterburner, RivaTuner, RGB tools, debuggers, VMs, launcher mod folders) is recognised in `darkac-rules::legitimate`, and the finding text names the legitimate use.
- User allowlists (hash / path / name) downgrade matching process, module and file findings transparently; the finding stays visible with its original severity recorded.
- Missing evidence is recorded as a Collection Issue (for example an unreadable scheduled-task store for a standard user), never as a clean result.

## 7. Coverage matrix location

The full implementation status matrix (per topic group, per Windows capability, and per game) is in [`docs/DETECTION_COVERAGE.md`](DETECTION_COVERAGE.md). The rule catalog is in [`DETECTION_COVERAGE.md`](../DETECTION_COVERAGE.md).
