# DARK AC — Advanced Game Integrity & Anti-Cheat Analysis Platform

DARK AC is a standalone, offline, read-only Windows desktop application for game integrity and anti-cheat investigation. It inspects the local PC, explains every severity, handles false positives carefully and exports local reports. It needs no account, no subscription and no internet connection.

- **Platform:** Windows 10 / 11 (x64), built with Tauri 2 (WebView2) and Rust.
- **Backend:** Rust owns all detection, inspection, scoring, storage and reporting.
- **Frontend:** React 19 + TypeScript + Vite + Tailwind CSS + Framer Motion + Recharts + Lucide icons.
- **Privacy:** No telemetry, no network client, no accounts, no upload. Reports are written only to the path you choose.

## Features

- **15 pages:** Dashboard, Quick Scan, Deep Scan, Live Monitoring, Game Detection, Process Explorer, Driver Analysis, File Analysis, Registry Analysis, Hardware Analysis, Detection Rules, Scan History, Reports, Settings, About DARK AC.
- **Scan modes:** Quick, Deep and Custom (drives, directories, files, games, categories), with progress from real completed work units.
- **Detection engine:** 111 documented built-in rules (20 Information, 77 Warning, 14 Detection); Information / Warning / Detection classes; every finding has evidence, source, path/PID, SHA-256 where applicable, first/last seen, confidence, related findings, recommendation, limitations and a severity explanation.
- **20-family detection capability catalogue (760 items):** an offline, embedded research catalogue that marks each capability **Active**, **Partial** or **Not implemented** with data sources, a specific note and mapped built-in rules. Currently 69 active, 207 partial and 484 documented gaps; all 111 built-in rules are mapped. Browse it in **Detection Rules → Catalogue** or read [`docs/DETECTION_CATALOGUE.md`](docs/DETECTION_CATALOGUE.md).
- **Anti-tamper self-protection:** keyed SHA-256 digest of the exe in an embedded `.dkguard` guard slot (signed automatically at build time), in-memory `.text` vs disk comparison against runtime patches/breakpoints, debugger detection, and built-in rule/catalogue invariants. Tampering shows an integrity banner, logs a warning, injects `T-SELF-INTEGRITY-FAILURE` (Detection) into every saved scan and is reported by `DARK AC.exe --self-check`. See [`docs/SECURITY_HARDENING.md`](docs/SECURITY_HARDENING.md).
- **Scoped memory integrity (Deep Scan):** read-only `VirtualQueryEx` memory-region metadata for running game processes and processes flagged by name heuristics or a user-writable image location (max 24 per scan), with module-range comparison and a bounded first-64-byte header read of private executable regions — `W-MEM-RWX-REGION`, `W-MEM-UNBACKED-EXEC-REGION`, `W-MEM-PRIVATE-PE-IMAGE`, `INFO-MEMORY-INTEGRITY`. No memory writes, no code-page hashing, no kernel component. Full upgrade plan: [`docs/DARK_AC_IMPLEMENTATION_PLAN.md`](docs/DARK_AC_IMPLEMENTATION_PLAN.md).
- **Configuration checks (read-only Warnings with legitimate-use context):** hosts file mappings, WinINET proxy/PAC, static DNS overrides, Windows Firewall profiles, PATH anomalies, Defender exclusions and NTFS alternate data streams on scanned files (names/sizes only — contents are never read).
- **Detection expansion (read-only, no memory access):** bounded static PE analysis (headers, sections, entropy, imports, exports/forwarders, PDB path, overlay) and file magic-vs-extension checks; process masquerade, lineage and elevated/SYSTEM-user-path checks from the Toolhelp snapshot with read-only token flags; core System32 binary signature summary; KnownDLLs, LSA packages, SilentProcessExit, ShellExecuteHooks/BHOs, per-user Root certificates, W32Time, AppLocker/WDAC/Smart App Control state; network adapter and PCI/display/input/VM device inventory; capture-excluded window metadata (`GetWindowDisplayAffinity`); PowerShell logging configuration and suspicious 4104 script-block events. See [`docs/DETECTION_EXPANSION_PLAN.md`](docs/DETECTION_EXPANSION_PLAN.md).
- **False-positive management:** legitimate-software catalog, context downgrades, correlation that raises confidence but never severity, and user allowlists (hash / path / name) that downgrade transparently.
- **Forensics:** processes and modules, drivers and embedded signatures, Prefetch, Amcache, BAM, Event Logs, USN journal state, registry artifacts, scheduled tasks, services, autoruns, PowerShell history, USB history, Defender history, security posture (Secure Boot, HVCI/VBS, boot options, IOMMU ACPI tables, hypervisor), TCP endpoints for suspicious processes.
- **13 game adapters:** CS2, Valorant, Fortnite, Minecraft, FiveM, Rust, R6 Siege, Roblox, PUBG, Apex Legends, Call of Duty, DayZ, Palworld, each with a capability matrix and stated limits. Minecraft mod folders and FiveM plugins are reviewed; trusted baselines are JSON files you provide from a known-clean install.
- **Rule packs:** import `darkac.ioc-pack.v1` JSON packs (SHA-256 hashes, file names, path fragments, YARA-subset rules) with author, provenance, version and pack SHA-256 stored. DARK AC ships **no built-in cheat hashes or cheat names**.
- **Live monitoring:** game-folder and `%TEMP%` file events, new-process evaluation, driver and security-posture deltas, pause / resume / stop, event timeline.
- **Investigation drawer:** full finding detail, timeline, related findings, copy path/hash, open location, inspect file, cross-scan references.
- **Storage:** SQLite history, scan comparison, delete selected scan, clear all data with explicit confirmation.
- **Exports:** JSON (`darkac.export.v1`), CSV (formula-safe), standalone offline HTML report, generated Java DTO source.

## Build from source

Requirements: Windows 10/11 x64, Rust stable (MSVC toolchain), Node.js 20+ (tested on Node 26), WebView2 runtime (preinstalled on current Windows 11).

```bash
cd dark-ac
npm install
npm run typecheck      # TypeScript check
npm test               # frontend unit tests (Vitest)
npm run build          # production frontend build -> dist/
npm run tauri dev      # run the desktop app in development
npm run tauri build    # release exe + NSIS installer
```

Rust checks:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

Build outputs:

- `target/release/darkac-app.exe` — portable executable.
- `target/release/bundle/nsis/DARK AC_1.0.0_x64-setup.exe` — NSIS installer.
- `portable/DARK AC.exe` — a copy of the portable executable ready to send to someone.

## Portable use (send just the exe)

`portable/DARK AC.exe` is a single, self-contained file — send it to anyone on **Windows 10/11 x64** and double-click it. No installer, no setup, no account, no .NET, no Visual C++ redistributable and no extra files or folders next to it are required:

- The frontend, the animated logo, the built-in rule catalogue and all icons are embedded inside the exe.
- The C runtime is linked statically (`.cargo/config.toml`: `+crt-static`); every DLL the exe imports is a base Windows component or the OS-provided Universal C Runtime API set.
- On first launch it creates its own per-user data automatically in `%APPDATA%\com.darkac.desktop` (SQLite history, logs, baselines) and WebView2 profile data in `%LOCALAPPDATA%\com.darkac.desktop`.
- It runs as a standard user (no administrator rights needed; some collectors simply report Collection Issues when elevated data is unavailable). No admin manifest is requested.
- The only OS component it relies on is the **Microsoft Edge WebView2 Runtime**, which is built into Windows 11 and ships with Microsoft Edge on Windows 10 (any normally updated Windows 10/11 machine already has it). It does not exist in a form that can be embedded inside one portable exe; on a stripped-down/unsupported Windows 10 image without Edge, install the free Evergreen WebView2 Runtime once.
- Because the exe is not code-signed, SmartScreen may show an "unknown publisher" prompt the first time — choose *More info → Run anyway*.

Icons are regenerated with `python scripts/make_icons.py`.

## First use

1. Start DARK AC. No login is shown or needed.
2. Run **Quick Scan** for processes, drivers, system integrity and running games, or **Deep Scan** for the full forensic pass.
3. Select a finding to open the Investigation drawer. Use **Allowlist** on a finding only when you have verified the file or process is legitimate.
4. To use trusted detection data, open **Detection Rules** and import an IOC pack you trust (see [`docs/IOC_PACKS.md`](docs/IOC_PACKS.md)).
5. Export a report from **Reports** or from a scan result. Files are written locally.

Some checks need administrator rights to read protected sources (Task Scheduler store, Amcache hive, Security event log, other users' PowerShell history). DARK AC never elevates itself. Start it as administrator yourself if you want those sources; otherwise the missing sources are recorded as Collection Issues in the scan result.

## Documentation

| Document | Content |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Workspace, app layers, commands, data model, frontend structure |
| [`docs/DETECT_AC_RESEARCH.md`](docs/DETECT_AC_RESEARCH.md) | Research notes on the detect.ac reference documentation |
| [`docs/DETECTION_COVERAGE.md`](docs/DETECTION_COVERAGE.md) | Coverage matrix per topic group, per Windows capability, per game |
| [`docs/DETECTION_CATALOGUE.md`](docs/DETECTION_CATALOGUE.md) | 20-family / 760-item detection capability catalogue: statuses, per-family coverage, mapped rules, research sources |
| [`docs/DETECTION_ENGINE_ARCHITECTURE.md`](docs/DETECTION_ENGINE_ARCHITECTURE.md) | Detection pipeline, severity rules, false-positive handling, packs, monitoring |
| [`DETECTION_COVERAGE.md`](DETECTION_COVERAGE.md) | Built-in rule catalog (111 rules) and limits |
| [`docs/SECURITY_HARDENING.md`](docs/SECURITY_HARDENING.md) | Anti-tamper / anti-crack self-protection layers, verification and honest limits |
| [`docs/DETECTION_EXPANSION_PLAN.md`](docs/DETECTION_EXPANSION_PLAN.md) | Plan and acceptance criteria for the 2026-12-29 detection expansion (Batches A–F) |
| [`docs/IOC_PACKS.md`](docs/IOC_PACKS.md) | IOC pack format and YARA subset |
| [`docs/REPORT_SCHEMAS.md`](docs/REPORT_SCHEMAS.md) | JSON export schema, CSV columns, Java DTO notes |
| [`DEVELOPMENT_GUIDELINES.md`](DEVELOPMENT_GUIDELINES.md) | Rules for contributing and adding rules/collectors/adapters |
| [`TEST_REPORT.md`](TEST_REPORT.md) | What was tested and what passed |
| [`SECURITY_REPORT.md`](SECURITY_REPORT.md) | Security audit of DARK AC itself |
| [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) | Known limitations and unresolved items |
| [`PROJECT_STATUS.md`](PROJECT_STATUS.md) | Current state of every area |
| [`CHANGELOG.md`](CHANGELOG.md) | Version history |

## Safety

DARK AC is read-only. It does not install drivers, inject into processes, read game memory, modify or delete files, disable security software, create persistence, or make network connections. Findings are indicators for a human investigator, not a verdict.
