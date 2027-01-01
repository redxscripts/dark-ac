# Detection Capability Catalogue

DARK AC ships a research-backed **20-family, 760-item detection capability catalogue**. It states, item by item, whether DARK AC evaluates that capability, covers it only partially, or does not implement it at all. It is coverage documentation, not a detection engine: the catalogue never changes what a scan checks, and an item marked Not implemented is a documented gap — never a clean result.

| Where | What |
|---|---|
| Source JSON | `crates/darkac-rules/data/detection_catalogue.json` (schema `darkac.detection-catalogue.v1`) |
| Rust loader | `crates/darkac-rules/src/catalogue.rs` — `load_catalogue`, `catalogue()`, `EXPECTED_FAMILY_COUNTS` |
| Embedded at build time | `include_str!` in `darkac-rules` (works fully offline) |
| Tauri command | `list_detection_catalogue` (read-only, no arguments) |
| UI | **Detection Rules → Catalogue** tab: family and status filters, search, coverage bars, mapped rules, data sources, notes, research source links |

Coverage counts are computed by the loader from the item statuses; they are not stored in the JSON file, so they cannot drift out of sync with the items. The `darkac-rules` tests validate family and item counts, sequential IDs (`F01-01` … `F20-35`), non-empty notes and data sources, HTTPS research citations, and that every covered item maps to a real built-in rule and every built-in rule is mapped somewhere.

## 1. Status vocabulary

| Status | Meaning |
|---|---|
| **Active** | A read-only collector and built-in rule evaluate this capability directly (for example, a registry value, file attribute, signature check or parsed artifact). Limitations that remain are stated in the item note and the rule's limitations text. |
| **Partial** | A limited version exists. The item note states exactly what is checked and what is not. Partial coverage is never presented as complete. |
| **Not implemented** | No check exists. Listed so the gap is explicit; it maps to no rule. |

## 2. Current snapshot (catalogue version 1.0.0, 2026-12-29)

- **20 families**, **760 items**
- **69 active** (9.1 %), **207 partial** (27.2 %), **484 not implemented** (63.7 %)
- **276 items** have some coverage (active or partial)
- **111 built-in rules** exist in `darkac-rules::BUILTIN_RULES` (20 Information, 77 Warning, 14 Detection) and all 111 map to at least one catalogue item
- 7 built-in rules added with the first catalogue pass: `W-HOSTS-FILE-ENTRY`, `W-PROXY-CONFIGURED`, `W-DNS-CONFIG`, `W-FIREWALL-DISABLED`, `W-PATH-ANOMALY`, `W-DEFENDER-EXCLUSION`, `W-ADS-DETECTED`
- 26 built-in rules added with the 2026-12-29 expansion (5 Information, 21 Warning), listed in section 4
- 4 built-in rules added with the 2027-01-01 memory-integrity increment (1 Information, 3 Warning), listed in section 5
- 2 built-in rules added with the 2027-01-01 self-protection increment (1 Warning, 1 Detection): `W-SELF-DEBUGGER-ATTACHED`, `T-SELF-INTEGRITY-FAILURE`

The catalogue is deliberately conservative: when a capability is only partly checked, it is marked Partial with the missing part spelled out, not Active. Everything in section 2 was previously `not_implemented`; items that still cannot be implemented under DARK AC's read-only, offline, user-mode, no-memory-access constraints remain `not_implemented` with a specific reason.

### Coverage by family

| Family | Title | Items | Active | Partial | Not implemented |
|---|---|---:|---:|---:|---:|
| F01 | Process and user-mode detection | 70 | 5 | 19 | 46 |
| F02 | Memory and runtime manipulation detection | 50 | 0 | 7 | 43 |
| F03 | Kernel and driver detection | 50 | 1 | 16 | 33 |
| F04 | Boot, UEFI, firmware and hypervisor detection | 40 | 8 | 10 | 22 |
| F05 | DMA, PCIe and external hardware detection | 40 | 4 | 11 | 25 |
| F06 | Anti-forensics and Windows artifact tampering detection | 65 | 13 | 21 | 31 |
| F07 | Persistence and system configuration detection | 45 | 22 | 8 | 15 |
| F08 | Anti-cheat protection and interference detection | 35 | 0 | 7 | 28 |
| F09 | Graphics, overlays and rendering manipulation | 30 | 1 | 6 | 23 |
| F10 | Network and communication detection | 30 | 2 | 4 | 24 |
| F11 | Game executable and file-integrity detection | 40 | 1 | 26 | 13 |
| F12 | Cheat loader, injector and tooling detection | 30 | 3 | 15 | 12 |
| F13 | Behavioural and game-session detection | 55 | 0 | 0 | 55 |
| F14 | Macro, scripting, AI and computer-vision detection | 30 | 0 | 5 | 25 |
| F15 | Virtualisation and external assistance detection | 20 | 0 | 6 | 14 |
| F16 | Anti-forensics and trace-cleaning detection | 30 | 1 | 15 | 14 |
| F17 | Certificate, trust and security bypass detection | 20 | 2 | 9 | 9 |
| F18 | Application and operating-system integrity detection | 20 | 0 | 6 | 14 |
| F19 | Anti-cheat-specific game protection | 25 | 0 | 10 | 15 |
| F20 | Advanced evidence correlation and detection quality | 35 | 6 | 6 | 23 |
| **Total** | | **760** | **69** | **207** | **484** |

## 3. Configuration and ADS checks (first catalogue pass)

These are read-only collectors only; nothing is modified, and every finding is a **Warning** with the legitimate-use explanation attached.

| Rule ID | Category | What is read | When it fires | Confidence |
|---|---|---|---|---|
| `W-HOSTS-FILE-ENTRY` | NetworkActivity | `%SystemRoot%\System32\drivers\etc\hosts` | Active mapping other than default loopback/localhost entries. One aggregated finding; evidence capped at 30 entries plus a count note. | High if a game, anti-cheat, security or Windows Update domain is redirected; otherwise Medium |
| `W-PROXY-CONFIGURED` | NetworkActivity | HKCU `Internet Settings` (`ProxyEnable`, `ProxyServer`, `AutoConfigURL`) | Enabled proxy with a server, or an AutoConfigURL (PAC) is set. | Medium for loopback/local proxy or local/`file://` PAC; otherwise Low |
| `W-DNS-CONFIG` | NetworkActivity | Static `NameServer` under `Tcpip\Parameters`, `Tcpip6\Parameters` and their `Interfaces\{guid}` keys (never `DhcpNameServer`) | Static resolver is loopback, wildcard, private-range, link-local or ULA. Public DNS and DHCP-provided DNS are ignored. | Medium for loopback/wildcard; Low for private-range only |
| `W-FIREWALL-DISABLED` | SystemIntegrity | `FirewallPolicy\{Domain,Standard,Public}Profile\EnableFirewall` | At least one profile explicitly has `EnableFirewall = 0`. | High if all three profiles are disabled; otherwise Medium |
| `W-PATH-ANOMALY` | SystemIntegrity | Machine and user `Path` registry values | Empty or relative entry, entry inside Temp/Downloads/Public, or a user-writable machine entry before the first `…\Windows\System32` entry. | Medium |
| `W-DEFENDER-EXCLUSION` | SystemIntegrity | Defender Exclusions `Paths`, `Extensions`, `Processes` under policy and local keys (64- and 32-bit views, deduplicated) | Any configured exclusion. One aggregated finding; each exclusion classified broad / user-writable / specific. | High for broad (drive root, wildcard, executable/script extensions, script-host processes, sensitive roots); Medium for user-writable path; Low for specific |
| `W-ADS-DETECTED` | SuspiciousFiles | NTFS alternate data streams of files examined by the file scan (names and sizes only via `FindFirstStreamW` / `FindNextStreamW`) | A stream other than the default `:$DATA`, `Zone.Identifier`, `encryptable`, Office/OLE summary streams and standard Office structured-storage streams. Stream contents are never read or executed. | Medium |

All six configuration checks run in the **system** scan stage (Quick, Deep and Custom when `SystemIntegrity` or `NetworkActivity` is selected). ADS enumeration runs per file in the file scan stage. Collection failures are recorded as Collection Issues: a missing hosts file is unavailable, unreadable configuration or PATH values are degraded, and ADS enumeration failures are aggregated into one degraded issue per scan rather than one per file.

## 4. Detection expansion (2026-12-29)

The expansion plan in [`DETECTION_EXPANSION_PLAN.md`](DETECTION_EXPANSION_PLAN.md) added read-only collectors that require no memory access, kernel code, injection or network lookups. It covers **55 additional catalogue items** (active +17, partial +38, including 4 items upgraded from partial to active) and raises catalogued coverage from 206 to 261 items (`69 active / 192 partial / 499 not_implemented`).

### New collectors

| Module | What it reads |
|---|---|
| `darkac-windows::pe` | Bounded static PE32/PE32+ parser on file bytes: headers, sections, entropy, imports, exports/forwarders, CodeView PDB path and overlay. Never maps or executes a file |
| `darkac-windows::extended` | Core System32 binary embedded signatures, AppLocker/WDAC/Smart App Control state, KnownDLLs (resolving `KnownDLLPath`), LSA packages/providers, SilentProcessExit, COM ShellExecuteHooks/BHOs/shell icon overlays, per-user Root certificates, W32Time state, network adapters, PCI/display/monitor/HID/VM device inventory, Thunderbolt/USB4 indicators, capture-excluded window metadata (`EnumWindows` + `GetWindowDisplayAffinity`) |
| `darkac-windows::processes` | Adds read-only token flags (`TokenElevation` and LocalSystem SID `S-1-5-18` via `OpenProcessToken`/`GetTokenInformation`) to the existing Toolhelp process snapshot |
| `darkac-scanner::checks::extended` | Process masquerade, lineage and elevated-user-path checks; static PE and file-magic analysis; PowerShell logging summary and 4104 script-block events; system/trust/Persistence/device/capture-exclusion stage |
| `darkac-scanner::checks::files` | Shared-budget `analyze_file_with_budget` that adds PE findings and magic mismatch beside hashing/ADS; caps at 300 executables per scan and 32 MB per file, recording skipped files as Collection Issues |

### New built-in rules (26: 5 Information, 21 Warning)

| Rule ID | Category | What it reports |
|---|---|---|
| `INFO-SYSTEM-BINARY-INTEGRITY` | SystemIntegrity | Embedded-signature summary for the fixed core System32 binary set (`valid`, catalog-only `unsigned`, `invalid`, `missing`, `unknown`) |
| `INFO-APP-CONTROL-POLICY` | SystemIntegrity | AppLocker policy keys, WDAC/DeviceGuard values and Smart App Control state |
| `INFO-NETWORK-ADAPTERS` | NetworkActivity | Network adapters classified physical / virtual / VPN by description and provider keywords |
| `INFO-DEVICE-INVENTORY` | HardwareFirmware | PCI devices with validated vendor/device/subsystem IDs and ClassGUID, display adapters, monitor/display devices, input devices, VM PCI IDs, Thunderbolt/USB4 indicators |
| `INFO-POWERSHELL-LOGGING` | PowerShell | Script block logging, module logging and transcription configuration |
| `W-SYSTEM-BINARY-TAMPER` | SystemIntegrity | Core Windows binary missing or with an invalid embedded signature (catalog-only `unsigned` never flags) |
| `W-PROCESS-MASQUERADE` | ProcessExecution | Standard Windows process name running outside System32/SysWOW64 (High), or process name differing from its image file name (Medium) |
| `W-PROCESS-ELEVATED-USER-PATH` | ProcessExecution | Elevated administrator or LocalSystem process whose image is in a user-writable location (High for LocalSystem, Medium for elevated administrator) |
| `W-PROCESS-LINEAGE-ANOMALY` | ProcessExecution | Document/browser/script/service parent spawning a script host or a non-legitimate user-writable child from the snapshot |
| `W-PE-STRUCTURE-ANOMALY` | SuspiciousFiles | Malformed/truncated PE header, section-table bounds, overlapping sections, invalid data directory, entry point outside executable sections |
| `W-PE-EXECUTABLE-SECTION` | SuspiciousFiles | Writable+executable section or very high-entropy executable section |
| `W-PE-IMPORT-ANOMALY` | SuspiciousFiles | Malformed import table or import combination of injection/hollowing/memory-write primitives |
| `W-PE-PROXY-DLL` | SuspiciousFiles | System-named DLL outside System32/SysWOW64 and/or DLL with forwarding exports |
| `W-PE-OVERLAY` | SuspiciousFiles | More than 4 KB of appended overlay data after the last section and certificate table |
| `W-PE-DEBUG-PATH` | SuspiciousFiles | CodeView PDB path in a user-writable location |
| `W-FILE-MAGIC-MISMATCH` | SuspiciousFiles | Executable extension without MZ header, or recognisable PE/container content behind a document/data/script extension |
| `W-KNOWNDLL-ANOMALY` | SystemIntegrity | KnownDLLs entry that is missing or resolves outside System32/SysWOW64 (including `KnownDLLPath`) |
| `W-LSA-PACKAGE-ANOMALY` | SystemIntegrity | LSA Security/Authentication/Notification package that is missing or does not resolve into the system directory |
| `W-SILENT-PROCESS-EXIT` | Persistence | SilentProcessExit `MonitorProcess` configuration |
| `W-SHELL-HOOK-USER` | Persistence | ShellExecuteHooks / shell icon overlay resolving to a user-writable or missing server |
| `W-BHO-USER` | Persistence | Browser Helper Object resolving to a user-writable or missing server |
| `W-USER-ROOT-CERTIFICATE` | SystemIntegrity | Certificate present in the per-user Root store (typically empty on clean profiles) |
| `W-TIME-SYNC-DISABLED` | SystemIntegrity | W32Time disabled/not synchronising or NtpClient disabled |
| `W-VIRTUAL-INPUT-DEVICE` | HardwareFirmware | HID/USB/ROOT input device whose registry text matches virtual/remote/emulated keywords |
| `W-CAPTURE-EXCLUDED-WINDOW` | OverlayMemory | Visible top-level window excluding screen capture (`WDA_EXCLUDEFROMCAPTURE` / `WDA_MONITOR`), correlated to owning process/image/signature |
| `W-POWERSHELL-SCRIPTBLOCK` | PowerShell | Suspicious commands in PowerShell Operational 4104 script-block events when the log is readable |

All new findings are Information or Warning; none is a Detection. Limits (heuristics, point-in-time snapshots, 64-bit registry view, static bytes only, Embedded Authenticode only) are stated in each rule's limitations and in `DETECTION_COVERAGE.md`.

## 5. Memory integrity increment (2027-01-01)

The first increment of the master-prompt upgrade (see `docs/DARK_AC_UPGRADE_AUDIT.md`, `docs/DARK_AC_IMPLEMENTATION_PLAN.md`, `docs/DARK_AC_COVERAGE_MATRIX.md`) adds a **scoped, read-only memory-integrity stage** (`checks/memory.rs`, `darkac-windows::memory`). It runs in **Deep Scan only** and inspects only running game processes (13 adapters) plus processes flagged by generic name heuristics or a user-writable image location, capped at **24 processes** per scan. It uses `VirtualQueryEx` region metadata, `EnumProcessModulesEx` module ranges and a bounded read of the first 64 bytes of private executable regions (MZ header + bounded PE signature). Protected or unreadable processes become Collection Issues and are never treated as clean.

| Rule ID | Severity | What it reports |
|---|---|---|
| `INFO-MEMORY-INTEGRITY` | Information | Scope summary: selected/inspected/failed processes, committed regions, executable and private-executable regions, RWX count, unbacked executable count, private PE-header count (per-process evidence rows) |
| `W-MEM-RWX-REGION` | Warning (Medium) | Committed writable+executable region in a scoped process |
| `W-MEM-UNBACKED-EXEC-REGION` | Warning (Medium) | Committed executable region whose range does not overlap any loaded module range |
| `W-MEM-PRIVATE-PE-IMAGE` | Warning (Medium) | Private executable region whose first bytes begin with MZ/PE although no module backs it |

Catalogue items moved from `not_implemented` to `partial` with these rules: **F01-43, F01-44, F01-45, F02-01, F02-04, F02-05, F02-06, F02-07, F02-39, F02-42** (counts: 69 active / 202 partial / 489 not implemented; 109 mapped rules). Limits: no code-page hashing, no in-memory section validation beyond the header, no thread/stack inspection, no write-to-execute history, no kernel callbacks; RWX pages and unbacked executable regions are normal in browsers, JIT runtimes, packers and some security products (Medium confidence, legitimate-use notes attached).

**Self-protection increment (2027-01-01):** two more built-in rules were added: `T-SELF-INTEGRITY-FAILURE` (Detection — the DARK AC exe fails its embedded keyed digest, in-memory `.text` vs disk comparison or rule/catalogue invariants; mapped to F08-07, F08-08, F08-21, F08-23 → partial) and `W-SELF-DEBUGGER-ATTACHED` (Warning — a debugger is attached to the DARK AC process; mapped to F08-26 → partial). Current totals: **69 active / 207 partial / 484 not implemented / 111 mapped rules**. Details and honest limits: `docs/SECURITY_HARDENING.md`.

## 6. Research sources and citations

Every family in the catalogue JSON carries a `sources` array of HTTPS links, shown in the UI and verifiable offline in the JSON. The research drew on:

- **MITRE ATT&CK** technique and sub-technique pages (for example T1547 boot/logon autostart, T1112 registry modification, T1070 indicator removal, T1562 impairment of defenses, T1055 process injection, T1014 rootkits, T1543 create/modify system process, T1546 event-triggered execution, T1497 sandbox evasion, T1553 subvert trust controls).
- **Microsoft Learn** documentation for the Windows mechanisms behind the checks: `FindFirstStreamW`/`FindNextStreamW`, Windows Defender exclusions and `MpPreference`, Windows Firewall with Advanced Security registry policy, TCP/IP `NameServer` configuration, Internet Settings proxy/PAC values, hosts file location, Secure Boot, VBS/HVCI and Windows event log behavior.
- **Khronos Vulkan Loader** documentation for implicit-layer and environment-variable behaviour referenced in the graphics/overlay family.

During research, URLs that returned 404 were discarded and are not cited; a `darkac-rules` test guards against those rejected URLs being cited again. Citations identify the public documentation used to scope an item; they do not imply endorsement, and DARK AC does not fetch them at runtime.

## 7. Updating the catalogue

1. Edit `crates/darkac-rules/data/detection_catalogue.json` (or regenerate it with the same schema and ordering). Keep item IDs sequential and unique (`Fxx-yy`), and keep notes specific about what is and is not checked.
2. Only `active` and `partial` items may list `ruleIds`; every listed ID must exist in `BUILTIN_RULES`. A `partial` item must explain its limit in `note`.
3. Keep the `sources` for each family pointing at real, HTTPS documentation.
4. Run `cargo test -p darkac-rules`. The tests recompute every count, require all 760 items and 20 families, require every covered item to map to a rule and every built-in rule to be mapped.
5. Update this document, `docs/DETECTION_COVERAGE.md`, `DETECTION_COVERAGE.md` and the snapshot counts if statuses changed.

The JSON file stores `schema`, `version`, `generated`, `title`, `description`, `statusDefinitions`, and `families` (each with `id`, `number`, `title`, `description`, `sources`, `items`). Coverage and totals are computed in Rust and omitted from the file; the TypeScript DTO in `src/lib/types.ts` mirrors the computed output returned by `list_detection_catalogue`.

## 8. Explicit gaps (summary)

The 484 Not implemented items are the authoritative gap list; the largest clusters are:

- **Memory and runtime manipulation (F02):** scoped region metadata and a bounded 64-byte private-region header read exist (4 rules above), but there is no code-page hashing, no runtime code-section integrity monitoring, no thread/stack/return-address inspection, no handle-based memory access telemetry and no kernel callbacks. 43 of 50 F02 items remain not implemented.
- **Kernel and driver detection (F03):** no kernel driver, no live kernel callback/object enumeration, no driver-load telemetry beyond user-mode inventory and registry/event evidence.
- **Firmware, boot and hypervisor (F04):** no TPM measurement log or event parsing, no EFI variable parsing beyond the Secure Boot state, no hypervisor memory introspection.
- **DMA, PCIe and external hardware (F05):** registry PCI/device inventory exists (`INFO-DEVICE-INVENTORY`, `W-VIRTUAL-INPUT-DEVICE`), but there is no device firmware inspection, EDID/HDMI capture detection, DMA security-level or device-change history.
- **Behavioural and game-session detection (F13):** no in-game behavioural analytics, aim/input telemetry or session correlation.
- **Other explicit gaps:** WMI permanent event subscriptions, SRUM, ShellBags, Shimcache, UserAssist, RecentDocs, Jump Lists, browser history/download databases, certificate change history and revocation (offline), SFC/DISM component store checks, Windows Update state, live device/network telemetry, and online reputation or network reputation lookups (out of scope by design: offline only).

These gaps are not failures of the catalogue; they are the honest boundary of a read-only, offline, user-mode tool. See [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md) and [`docs/DETECTION_COVERAGE.md`](DETECTION_COVERAGE.md).
