# Security Report — DARK AC 1.0.0

Audit scope: the DARK AC code base in `dark-ac/` (Rust workspace, Tauri app, React frontend, configuration files). Audit type: source review plus the automated checks recorded in `TEST_REPORT.md`. No external penetration test or fuzzing campaign was performed.

## 1. Security requirements and status

| Requirement | Status | Evidence |
|---|---|---|
| Read-only forensic inspection | Met by design | Inspectors use `KEY_READ` registry opens, Toolhelp snapshots, `EvtQuery`, `WinVerifyTrust`, `GetFirmwareEnvironmentVariableW`, `FSCTL_ENUM_USN_DATA`, `GetExtendedTcpTable`, `GetSystemFirmwareTable`. No registry/file/process write APIs are used in collectors. |
| No automatic privilege escalation | Met | No `ShellExecute("runas")`, no service creation, no token manipulation. Admin-only sources are attempted and recorded as Collection Issues when denied. |
| No kernel driver deployment | Met | No driver loading code, no service creation code. Driver checks only read registry and files. |
| No process injection or memory reading | Met | Process enumeration uses `CreateToolhelp32Snapshot` and `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` for path queries; no `PROCESS_VM_READ`/`PROCESS_VM_WRITE`/`PROCESS_VM_OPERATION`, no `WriteProcessMemory`, no `CreateRemoteThread`. |
| No anti-cheat bypass or tampering | Met | DARK AC does not interact with anti-cheat processes or services beyond reading service state as context. |
| No disabling of Windows Defender or other security software | Met | Only reads policy/registry values and records findings. |
| No stealth persistence | Met | DARK AC creates no autorun, task or service. Its own state is limited to `%APPDATA%\com.darkac.desktop` (SQLite DB, logs, baselines). |
| No automatic deletion or remediation | Met | No delete/quarantine code for scanned files. "Reveal in Explorer" only opens Explorer. |
| No unauthorized network communication | Met | No HTTP/TCP client crate exists in the workspace; no `TcpStream` or URL use in Rust code; the frontend has no `fetch`/XHR to external hosts; CSP `connect-src` allows only `ipc:` and `http://ipc.localhost`. |
| No accounts, subscriptions, licence activation | Met | No login UI, no auth code, no licence code. |
| Reports exported locally only | Met | `export_report` writes to a user-chosen path with `std::fs::write`; nothing is uploaded. |

## 2. Attack surface review

### 2.1 Tauri commands

- All commands are registered in `src-tauri/src/lib.rs`; the capability file grants only core Tauri defaults (no shell, fs, http or process plugins). The only plugin is `tauri-plugin-dialog` for the native save dialog.
- `start_scan` rejects concurrent scans and validates the request mode. Worker thread panics are caught and reported as `scan://error`.
- `clear_all_data` requires the exact confirmation string `CLEAR ALL DARK AC DATA`; the UI asks for it separately.
- `delete_scan` / `clear_history` take scan IDs only; the store uses bound SQL parameters (`params!`) for all user values. The only dynamic SQL is `DELETE FROM {table}` over a fixed internal table-name array.
- `inspect_file(path)`, `reveal_in_explorer(path)`, `import_pack(path)` and `export_report(..., path)` accept filesystem paths from the frontend. `inspect_file` only reads the file (hash, PE header, signature, strings/YARA up to 8 MB) and never executes it; `import_pack` only reads and validates JSON; `export_report` writes the generated report content to the path chosen in the native save dialog.

### 2.2 Path and input handling

- Export file names suggested by the backend are generated from the scan ID (UUID) and a compact timestamp; the final path is selected by the user in the native dialog.
- Baseline files use `<game_id>.json` where `game_id` comes from the fixed adapter list, not from user input.
- IOC pack import: strict schema validation (required fields, 64-hex SHA-256, severity limited to warning/detection, known categories, at least one matcher, non-empty rule list, duplicate IDs rejected). YARA subset parsing rejects anything outside the documented grammar; there is no code execution or regex engine in the matcher (literal text and hex wildcard scan with bounded input size).
- YARA/matcher input is capped at 8 MB per file; hashing is capped by `Settings.maxHashSizeMb` (default 128 MB, validated range); monitor events are capped at 64 MB per file and 500 events in memory.
- File scan recursion has a depth limit, entry budget and exclusion list.

### 2.3 Frontend

- CSP: `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src ipc: http://ipc.localhost; script-src 'self'`. No remote scripts or styles. `'unsafe-inline'` is needed for the style attribute/Tailwind inline styles; it does not allow inline scripts.
- React escapes all rendered text by default; the app does not use `dangerouslySetInnerHTML`.
- The frontend never makes severity decisions; a compromised frontend cannot label a Warning as a Detection in stored scans.
- When opened outside the Tauri window, the app only shows an informational page and does not call commands.

### 2.4 Report output

- HTML export escapes all interpolated strings (`html_escape`) and contains no scripts or external references (tested).
- CSV export neutralises formula injection for cells starting with `=`, `+`, `-`, `@` (tested).
- JSON export is plain data (no script context).

### 2.5 Logging and privacy

- The log file contains app lifecycle events, scan lifecycle events and command errors as JSON lines. It stores file paths and rule IDs that are already part of findings; it does not store file contents, PowerShell command text, browser data or credentials.
- DARK AC does not read browser history, cookies, saved passwords, account identifiers, SRUM, DNS cache or documents.
- `Settings.telemetry` exists as a persisted preference (default `false`) and is not connected to any network code, because no network code exists.

## 3. Data at rest

- SQLite database `%APPDATA%\com.darkac.desktop\dark-ac.db` contains scan results, settings, allowlist entries and imported rule packs. It is protected by the user's profile permissions; it is not encrypted. Anyone with access to the user's Windows profile can read it. No secrets are stored.
- Baselines are plain JSON under `%APPDATA%\com.darkac.desktop\baselines\`.
- "Clear all data" deletes all rows and stops monitoring.

## 4. Supply chain and dependencies

- Rust crates: `serde`, `serde_json`, `chrono`, `uuid`, `sha2`, `thiserror`, `tokio`, `rusqlite` (bundled SQLite), `notify`, `windows` 0.58 (pinned feature set, only Win32 APIs used), Tauri 2 and `tauri-plugin-dialog` 2.
- Frontend: React 19, Vite 7, TypeScript 5.9, Tailwind CSS 3.4, Framer Motion 12, Recharts 3, Lucide React, Tauri API and dialog plugin.
- No package audit (`npm audit`, `cargo audit`) was run. `npm install` reported that npm 11 did not run the `esbuild` postinstall script; builds and tests still work with the platform binary. Review dependency advisories before distributing installers.

## 5. Residual risks and limitations

1. **Arbitrary write path from the frontend.** `export_report` writes to a path supplied by the frontend. The command is only reachable from the local WebView under the strict CSP, but a renderer compromise could overwrite files writable by the user. A future hardening step is to always use the native dialog inside Rust.
2. **No code signing of DARK AC binaries.** The produced exe and installer are not Authenticode-signed; Windows SmartScreen may warn on first run.
3. **Unencrypted local database.** See §3.
4. **Signature checks are embedded-only.** DARK AC does not fetch catalogs or revocation data (offline by design); catalog-signed binaries are reported `unsigned` with a note, and a revoked certificate is not detected.
5. **Collection with administrator rights sees more.** Running DARK AC as administrator exposes Security event log, Amcache and Task Scheduler store contents. Findings may contain other users' file paths or command lines; treat exported reports as sensitive.
6. **Third-party pack content is not vetted by DARK AC.** Importing a pack trusts its YARA subset and hashes; the matcher itself is bounded and cannot execute code, but a badly written pack can produce false Detections.
7. **No fuzzing of parsers.** Prefetch/Amcache/SMBIOS/YARA parsers validate bounds and are covered by negative tests, but have not been fuzzed.

## 6. Conclusion

The implementation meets the mandatory security principles of the brief: read-only inspection, least privilege without self-elevation, no drivers, no injection, no persistence, no network, no remediation, local-only reports. The main hardening items before public distribution are Authenticode signing of the binaries and moving export path selection fully into Rust.
