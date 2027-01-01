# DARK AC Detection Expansion Plan

Date: 2026-12-29
Status: executed — Batches A–E implemented and Batch F (catalogue, docs, tests, release) completed in the same change set. Result: 26 new built-in rules (79 → 105: 19 Information, 73 Warning, 13 Detection); catalogue coverage 69 active, 192 partial, 499 not implemented (206 → 261 covered items); 131 Rust tests and 15 frontend tests passing; workspace clippy clean; release exe and NSIS installer rebuilt. Items that require memory reading, kernel code, injection, network lookups or bundled cheat data remain `not_implemented` as listed in section 2.

## 1. Goal and non-negotiable constraints

Goal: expand DARK AC from 79 built-in rules / 206 covered catalogue items toward the maximum honest coverage of the 20-family, 760-item detection catalogue, and document every remaining gap precisely.

DARK AC must stay:

- **Read-only** - no modification, quarantine, deletion, service/registry writes or automatic remediation.
- **Offline** - no network lookups, reputation services, certificate revocation fetches or telemetry.
- **User-mode only** - no kernel driver, no kernel callbacks, no hypervisor or firmware introspection.
- **No process-memory access** - no `ReadProcessMemory`, no PEB/TEB parsing, no memory scanning or patching, no handle duplication for memory access.
- **No injection / hooking / API interception** - no DLL injection, no thread creation in other processes, no detours.
- **No bundled cheat hashes or cheat names** - heuristics use generic behavioural keywords already present in `darkac-rules`; community hashes stay user-imported.
- **Severity vocabulary unchanged** - only `Information`, `Warning` and `Detection`; weak indicators never become Detections.
- **Allowlist and scoring unchanged** - allowlisted findings are downgraded to Information; integrity score formula is not changed.
- **Coverage honesty** - an item is `active` only when a real collector and built-in rule evaluate it directly, `partial` when a stated limitation remains, and `not_implemented` otherwise. Gaps are never reported as clean.

## 2. Why "every method" cannot mean all 760 items

The catalogue intentionally contains methods that require capabilities DARK AC forbids by design. These stay `not_implemented` with explicit reasons:

- **F02 (all 50):** game/process memory integrity, page protection, stacks, heaps, runtime function checks, memory telemetry.
- **F13 (all 55):** in-game behavioural telemetry, aim/input/server-authoritative analytics.
- **Most of F01 memory/hook items:** cross-process memory access, remote threads/APCs, reflective/manual mapping, hollowing/doppelganging/herpaderping, PEB/TEB/loader-list checks, API/IAT/EAT hook detection, syscall anomalies, debugger interference.
- **Most of F03 kernel internals:** kernel callback/object/device/IRP inspection, kernel memory and code-section integrity.
- **F04 measured boot / TPM event log / bootkit memory / firmware attestation:** requires TPM/event parsing, firmware variables or measured-boot verification beyond read-only user-mode registry/state inspection. (Simple state is already covered; no fake claim of measurement verification.)
- **F05/F09/F10/F15 hardware/telemetry blocks:** input report patterns, synthetic input source identification, GPU firmware, shader/pipeline integrity, desktop duplication / graphics capture context, game-server endpoint consistency, malicious infrastructure reputation.
- **F06 browser history/download/cache DBs, F08 anti-cheat telemetry/process access/memory, F11 memory YARA, F12 hidden/prevalence/cheat-specific names/archives/registry keys, F16/F20 machine-learning and human review:** out of scope or require forbidden access/telemetry/bundled cheat data.
- **F17-03 certificate revocation:** offline constraint.
- **F19 server-side / memory / heartbeat / session scoring:** out of scope.

## 3. Feasible expansion batches

Each batch is implemented in dedicated read-only collectors with unit tests and catalogue mappings.

### Batch A - Static PE and file-content verification (no memory access)

New module `darkac-windows::pe` parses PE headers, sections, imports, exports, debug directory and overlay from bytes on disk.

Rules:

- `W-PE-STRUCTURE-ANOMALY` - invalid/truncated headers, section table/raw bounds, overlapping sections, entry point outside executable sections, invalid data directories.
- `W-PE-EXECUTABLE-SECTION` - writable+executable sections or very high entropy executable sections.
- `W-PE-IMPORT-ANOMALY` - malformed import table or high-risk import combination (process-injection primitives).
- `W-PE-PROXY-DLL` - a DLL named like a Windows system DLL lives outside System32/SysWOW64, or a non-system DLL forwards exports; known DLL proxy indicator.
- `W-PE-OVERLAY` - substantial appended data after the last section.
- `W-PE-DEBUG-PATH` - PDB path exposes a user-writable build path.
- `W-FILE-MAGIC-MISMATCH` - executable magic behind a non-executable extension, or non-PE content using an executable extension.

Catalogue: F01-42, F01-66..70, F11-20..23, F11-38/39, F12-10/23 (plus existing partial items upgraded only where genuinely proven).

### Batch B - Process lineage and masquerade (snapshot only)

New read-only checks on the existing Toolhelp process snapshot (no handles/memory/threads):

- `W-PROCESS-MASQUERADE` - known Windows process names running outside their expected system folder or with an invalid signature.
- `W-PROCESS-LINEAGE-ANOMALY` - suspicious parent/child combinations from the snapshot (for example Office/browser/script host spawning script hosts or user-writable binaries, system process spawning from user-writable path, orphan indicators where meaningful).

Catalogue: F01-01/02/03/04/05, partial F01-09.

### Batch C - System/trust/persistence configuration

New collector `darkac-windows::extended` and scanners:

- `INFO-SYSTEM-BINARY-INTEGRITY` + `W-SYSTEM-BINARY-TAMPER` - embedded signature check of a fixed set of core System32 binaries; only invalid signatures/missing core binaries flag, catalog-only `unsigned` results are documented and never treated as tamper.
- `W-KNOWNDLL-ANOMALY` - KnownDLLs entries missing or pointing outside System32/SysWOW64.
- `W-LSA-PACKAGE-ANOMALY` - LSA Security/Authentication/Notification packages that do not resolve to a system DLL; expected Windows defaults plus legitimate third-party note. Missing/unresolvable entries reported separately from third-party ones.
- `W-SILENT-PROCESS-EXIT` - SilentProcessExit MonitorProcess configuration (Image File Execution Options-style persistence).
- `W-SHELL-HOOK-USER` - ShellExecuteHooks entries resolving to a user-writable/missing server.
- `W-BHO-USER` - Browser Helper Objects resolving to a user-writable/missing server.
- `W-USER-ROOT-CERTIFICATE` - certificates present in the per-user Root store (clean profiles normally have none), with thumbprints as evidence.
- `INFO-APP-CONTROL-POLICY` - AppLocker/WDAC/Smart App Control policy state summary (configuration observation, not tamper proof).
- `W-TIME-SYNC-DISABLED` - W32Time configured not to synchronize or disabled.

Catalogue: F07-20, F07-23/24/25/29/30/31/32/33/34, F17-01/07/08/11..14, F18-01/02/10, F01-30/51/52/53, F06-33.

### Batch D - Devices, network adapters, windows and capture exclusion

Read-only collectors via registry and documented user32 APIs:

- `INFO-NETWORK-ADAPTERS` - network adapter inventory with virtual/VPN classification (TAP/TUN/WireGuard/OpenVPN/Tailscale/ZeroTier/Hyper-V/VMware/VirtualBox/Npcap/loopback).
- `INFO-DEVICE-INVENTORY` - PCI device inventory and vendor/device/subsystem ID validation, ClassGUID, display/HID samples, VM device ID detection (VirtualBox/VMware/Virtio/Hyper-V/QEMU), Thunderbolt/USB4 controller/service presence.
- `W-VIRTUAL-INPUT-DEVICE` - virtual/remote/emulated HID input device names/paths.
- `W-CAPTURE-EXCLUDED-WINDOW` - visible top-level windows with `GetWindowDisplayAffinity` excluding capture (`WDA_EXCLUDEFROMCAPTURE` / `WDA_MONITOR`), correlated to process name/path/signature.

Catalogue: F05-01..04, F05-09/32, F05-26/27/29/36/40 partial where inventory only, F09-27/28, F10-10/11, F14-12, F15-03/05/07.

### Batch E - PowerShell, event log and anti-forensic configuration

- `INFO-POWERSHELL-LOGGING` - script block, module logging and transcription configuration.
- `W-POWERSHELL-SCRIPTBLOCK` - suspicious commands in PowerShell Operational 4104 script block events (if log readable; otherwise collection issue).
- Existing PowerShell history/log-size rules kept unchanged.

Catalogue: F06-46/47/48.

### Batch F - Catalogue, docs, tests and release

1. Update `detection_catalogue.json` statuses, mapped ruleIds, dataSources and notes only for rules that truly evaluate the item; keep all blocked items `not_implemented` with specific notes.
2. Update `catalogue.rs` invariant test for the new mapped-rule count and coverage snapshot.
3. Update `docs/DETECTION_CATALOGUE.md`, `docs/DETECTION_COVERAGE.md`, root `DETECTION_COVERAGE.md`, `README.md`, `ARCHITECTURE.md`, `PROJECT_STATUS.md`, `CHANGELOG.md`, `KNOWN_ISSUES.md`, `TEST_REPORT.md` counts.
4. Validate: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`, `npm.cmd run typecheck`, `npm.cmd test`, `npm.cmd run build`.
5. Rebuild portable exe and NSIS installer with `npm.cmd run tauri build`; report hashes/sizes.

## 4. Acceptance criteria

- Every new rule ID exists in `BUILTIN_RULES`, is emitted only by a real collector/analyzer, and is mapped to at least one catalogue item.
- Every collector is read-only and offline; no process memory APIs, drivers, injection, network calls, bundled cheat hashes/names.
- New code has unit tests for parsers/classifiers; workspace tests and clippy pass with zero warnings.
- Catalogue counts recomputed and match docs; no `not_implemented` item maps rules and no covered item lacks a rule.
- Final report lists exact new coverage numbers, implemented batches, and the remaining hard-blocked categories without claiming all 760 methods are implemented.
