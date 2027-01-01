# Development Guidelines

These rules apply to every change in DARK AC.

## 1. Non-negotiables

1. **No fake functionality.** Every page, button, chart and rule must call real backend code. No placeholder findings, no simulated progress, no hardcoded results.
2. **Read-only inspection.** Never write to the registry, event logs, files or game directories during a scan, inspection or monitoring. No `RegSetValue`, no file deletion, no process suspension, no `OpenProcess(PROCESS_VM_READ/WRITE)`, no driver installation, no debug privilege escalation.
3. **Rust decides, React presents.** Severity, confidence, correlation, allowlisting, scoring and rule matching live in Rust crates. The UI may filter and sort what it receives but never re-classifies.
4. **No silent failures.** A source that cannot be read must produce an `Issue` (or a note in the returned type). Do not `unwrap()` on external data; do not discard errors with `let _ =` unless the error is genuinely irrelevant and commented.
5. **Missing evidence is not negative evidence.** Never emit "clean" or "secure" for a check that did not run.
6. **No built-in cheat database.** Detection-grade file findings come only from user-imported trusted packs or a user-created game baseline. Do not add cheat hashes, cheat names or copied signatures.
7. **No network, no accounts, no telemetry.** Do not add HTTP clients, update pings, analytics or login flows.
8. **Privacy.** Do not collect or log browser history, account identifiers, credentials, tokens or document contents.

## 2. Adding or changing a built-in rule

1. Add or edit the `rule!(id, name, category, severity, confidence, kind, description, recommendation, limitations)` entry in `crates/darkac-rules/src/ruleset.rs`.
2. Use the ID prefix that matches the default severity: `INFO-`, `W-`, `T-`.
3. Write the description so it says what was found; write the limitation so a reader knows what the rule cannot prove; write an actionable recommendation.
4. Emit the finding only through `builtin_finding("ID")` or `builtin_finding_with("ID", severity, confidence)` (use the `_with` form when the evidence justifies a different severity than the default and explain why in `whyFlagged`).
5. Add evidence as `Evidence::new(kind, label, value, source)` with the real source (registry path, file path, event channel, parser name).
6. Fill `path`, `pid`, `sha256`, `firstSeen`, `lastSeen` when they apply. For execution-trace findings add a `Evidence` of kind `time` so the Investigation timeline is populated.
7. Update `DETECTION_COVERAGE.md` (root) and, if the coverage status of a detect.ac group changes, `docs/DETECTION_COVERAGE.md`.
8. Add or extend a test using **synthetic fixtures only** (see §5).

Rules for severity:

- `Detection` requires verified evidence: a known Windows default violated, a hash/YARA match from a Detection pack, or a baseline mismatch. Never `Detection` from a name, path, unsigned state, open port or running tool.
- Correlation may raise `confidence` and add `relatedFindingIds`, never `severity`.
- Use `Confidence::Confirmed` only for hash matches against a Detection pack and baseline mismatches; other verified tampering is `High` at most.

## 3. Adding a Windows collector

- Put raw API access in `crates/darkac-windows` behind a safe function returning data or `Result`/`Option`, and return `Vec<CollectionIssue>` from composite collectors.
- Put pure parsing (file formats, XML, hives, tables) in `crates/darkac-forensics` so it can be tested without Windows APIs.
- Use only documented APIs and read-only access rights. If admin is required for a subset (for example Amcache hive or Task Scheduler store), attempt the read, record an issue when denied, and do not attempt elevation.
- Bound every loop: depth limits, entry budgets, file size limits (`maxHashSizeMb`, 8 MB YARA input, 64 MB monitor file limit).
- Handle Windows-version differences with explicit checks and notes rather than silent skips.

## 4. Adding a game adapter

Implement `GameAdapter` in `crates/darkac-games/src/adapters.rs` (or a new module):

- `spec()` with id, name, install locations, launchers, process names, anti-cheat names, detection notes and limitations.
- Optional `mod_directories`, `post_scan` (extra checks) and `capabilities` adjustments.
- Register the adapter in `adapters()`.
- Capabilities start from `base_capabilities`; mark process/module checks as Limited when a kernel anti-cheat is expected to block access.
- Known legitimate modifications (Minecraft mods, FiveM resources) must be described in the mod review, not flagged blindly.
- Extend `every_adapter_has_capabilities_and_limitations` expectations if you add new capability rows.

## 5. Testing

- `cargo test --workspace` must pass; frontend `npm test` must pass; `npx tsc --noEmit` must pass.
- Use **synthetic fixtures only**: build Prefetch/Amcache/SMBIOS bytes in test code (see existing tests), create temporary files in `std::env::temp_dir()` with unique names and remove them, use fake IOC packs with invented hashes.
- Never download or embed real cheat samples, real cheat hashes or private signatures.
- New collectors get at least a "does not panic and returns plausible data" test; new parsers get positive and negative fixture tests; new heuristic patterns get positive, negative and false-positive tests.
- Tests that depend on the machine (signed Windows binaries, task store access) must degrade gracefully with a documented reason, never by weakening a real check.
- Do not delete or skip tests to make a build pass.

## 6. Frontend conventions

- All backend calls go through `src/lib/api.ts`; update `src/lib/types.ts` in the same change as the Rust DTO.
- Use the existing design primitives (`Card`, `PageHeader`, `Seg`, `SeverityBadge`, `FindingList`, `InvestigationDrawer`) and CSS variables; do not introduce new hard-coded palettes or neon/glow styles.
- Long-running work is shown with real progress from events; never fake a timer.
- Respect `settings.animations === false`.
- Every navigation item must lead to a working feature; do not add empty pages.
- Keep `npm run build` clean: no TypeScript errors, no CSS minifier warnings. Note that Tailwind scans source text for class-like candidates, so avoid bracketed literals such as regex character classes `[-:T]` in `.tsx` files (they produce bogus CSS utilities).

## 7. False-positive review checklist for new Warnings

- Could OBS, Discord, Steam, Overwolf, MSI Afterburner/RTSS, an RGB utility, a VM, a debugger, a game launcher or a mod folder produce this?
- If yes: add the process/path to `darkac-rules::legitimate`, attach `legitimateUse`, and keep severity at most Warning.
- Does the heuristic use word boundaries where names could contain common substrings?
- Is the finding text specific about what was observed versus inferred?

## 8. Release checklist

1. `cargo fmt --check`, `cargo clippy --workspace --all-targets` (zero warnings), `cargo test --workspace`.
2. `npm run typecheck`, `npm test`, `npm run build`.
3. `npm run tauri build`; verify `target/release/darkac-app.exe` and the NSIS installer exist.
4. Start the built exe; confirm the process stays alive and writes its log without errors.
5. Update `CHANGELOG.md`, `PROJECT_STATUS.md`, `TEST_REPORT.md`, `KNOWN_ISSUES.md`.
6. Remove temporary logs (`*.log` at the repo root).
