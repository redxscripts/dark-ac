# DARK AC Security Hardening (anti-tamper / anti-crack)

Date: 2027-01-01. Scope: protect the DARK AC executable from casual patching, rule tampering, faking clean results and runtime code modification. This is **client-side** hardening of an offline, unsigned desktop app — see "Honest limits" below. No server attestation, no kernel driver, no anti-cheat-style interference with other processes.

## 1. Threat model

| Threat | Mitigation |
|---|---|
| Patch the exe to disable a rule or force clean results | Keyed SHA-256 digest over the whole exe stored in an embedded guard slot (`.dkguard`); mismatch → tamper banner, `T-SELF-INTEGRITY-FAILURE` Detection added to every saved scan, log `warn` |
| Patch rule table / catalogue data | Same on-disk digest + runtime rule/catalogue invariants (111 rules, 760 items, 20 families, 111 mapped) verified at startup, on demand and before each scan result is saved |
| Runtime patch / inline hook / software breakpoint after startup | In-memory `.text` section compared byte-for-byte with the `.text` bytes on disk on every verification |
| Analyze with a debugger | `IsDebuggerPresent` + `CheckRemoteDebuggerPresent` (own process) → `W-SELF-DEBUGGER-ATTACHED` warning + UI notice; any software breakpoint in `.text` also trips the in-memory check |
| Leak build paths / make reversing easy | PDB path scrubbed from the exe post-build; fat LTO + single codegen unit + symbol strip reduce function/string count (REA/Ghidra: 14,927 → 9,126 procedures, 6,696 → 5,439 strings) |
| Access / resell unmodified binary | Out of scope (no licence system, offline, no account) |

## 2. Layers

1. **Guard slot (`crates/darkac-windows/src/selfguard.rs`)** — `#[used] #[link_section = ".dkguard"] static GUARD_SLOT { magic: "DKAC-GUARD-v1\0\0\0", tag: [u8;32], reserved: [u8;16] }`.
   The runtime search pattern is split in two halves so the full magic exists only once in the binary (inside the slot).
2. **Signer (`scripts/sign_exe_integrity.mjs`)** — runs automatically via `beforeBundleCommand` in `src-tauri/tauri.conf.json` during `npm run tauri build` (also runnable manually: `node scripts/sign_exe_integrity.mjs [exe]`, verify with `--verify`).
   Steps: scrub `RSDS … *.pdb` path text → locate the guard magic → compute `SHA-256(guardKey || exe-with-tag-zeroed-and-.rsrc-zeroed)` → write the 32-byte tag into the slot.
   `.rsrc` is excluded from the digest because the installer bundler legitimately rewrites resources (bundle type, icons); the code/data sections and headers are covered.
3. **Runtime verification** — `darkac_windows::selfguard::verify()`:
   - on-disk digest (release builds only; debug builds skip the on-disk check and report it in details),
   - in-memory `.text` vs disk `.text`,
   - debugger indicators.
   `darkac-app` adds rule/catalogue invariants (111 built-in rules, 760 items, 20 families, 111 mapped rules) → `SelfIntegrity { ok, file_ok, memory_text_ok, rules_ok, debugger_attached, guarded, details }`.
4. **Where it is enforced**
   - Startup: `setup()` logs `self_integrity` (`info` when ok, `warn` when not) and the UI fetches `get_self_integrity`.
   - UI: a red **"Integrity check failed — treat every result from this build as untrusted"** banner on every page whenever `ok=false`; a warning notice when a debugger is attached.
   - Before each scan result is saved: `apply_self_protection()` appends `T-SELF-INTEGRITY-FAILURE` (Detection, Confirmed) when `ok=false` and `W-SELF-DEBUGGER-ATTACHED` (Warning) when a debugger is attached, then recomputes stats/integrity score/report data.
   - CLI: `DARK AC.exe --self-check [output.json]` writes the JSON report and exits `0` (ok) or `2` (tampered).
5. **Compile-time hardening** — `.cargo/config.toml` `+crt-static` (no VC++ redistributable, only base Windows DLLs + OS UCRT API sets); `Cargo.toml` release profile `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`.

## 3. New rules

| Rule ID | Severity | Meaning |
|---|---|---|
| `T-SELF-INTEGRITY-FAILURE` | Detection (Confirmed) | DARK AC's own executable failed integrity verification (digest mismatch, in-memory code differs from disk, or rule/catalogue invariants failed). Mapped to catalogue F08-07, F08-08, F08-21, F08-23 (partial). |
| `W-SELF-DEBUGGER-ATTACHED` | Warning (Medium) | A debugger is attached to the DARK AC process (expected during development). Mapped to F08-26 (partial). |

Counts after this increment: **111 built-in rules (20 Information, 77 Warning, 14 Detection)**; catalogue **69 active / 207 partial / 484 not implemented — 111 mapped rules**; 141 Rust tests + 15 frontend tests.

## 4. Verified behaviour (2027-01-01)

| Test | Result |
|---|---|
| `node scripts/sign_exe_integrity.mjs --verify` on the final exe | `ok: true`, SHA-256 `3fdd1d47…972b4b` |
| `DARK AC.exe --self-check out.json` (signed exe) | exit `0`; `ok/fileOk/memoryTextOk/rulesOk = true`, `debuggerAttached=false`, `guarded=true` |
| Tamper test A: 1 byte flipped in `.rdata` (hit the import thunk table) | Windows loader refused to start the exe ("Entry Point Not Found: LoadLibraryExW") — a broken binary is of course unusable; this byte location was a bad test choice, not an app defect |
| Tamper test B: 1 byte flipped inside the embedded logo GIF data | App starts; `--self-check` exits `2` with `fileOk=false, details=["executable digest mismatch"]`; GUI shows the red integrity banner; log `self_integrity level=warn ok=false`; a Quick Scan saved **2 detections** (normal 1 + `T-SELF-INTEGRITY-FAILURE`) |
| Signed portable exe, normal launch | log `self_integrity level=info ok=true file_ok=true memory_text_ok=true rules_ok=true debugger_attached=false guarded=true`; no banner |
| Rust unit tests (`darkac-windows::selfguard`) | guard slot magic embedded, tag locate/ambiguity, `verify()` does not panic and own `.text` equals disk |
| REA / Zword post-hardening analysis | `.dkguard` segment present (`0x140d88000`); `T-SELF-INTEGRITY-FAILURE` present in binary + catalogue; `darkac-app.pdb` string count = 0 (scrubbed); procedures 14,927 → 9,126, strings 6,696 → 5,439 (fat LTO). Evidence: `docs/DARK_AC_REA_EVIDENCE.json`; snapshot `%TEMP%\opencode\darkac-hardened.rea-snapshot` |

## 5. Honest limits (what "not crackable" cannot mean)

- **No client-side protection is uncrackable.** A determined reverse engineer with enough time can locate the verification functions, patch them out and rebuild/re-sign. This layer makes tampering non-trivial (four independent checks, keyed digest, in-memory compare, rule invariants, tamper findings that ride with every saved scan/export, debugger detection) and makes *casual* patching/rule-editing detectable with high confidence. It is not a cryptographic guarantee.
- The guard key is derived from a compiled-in formula (symmetric, extractable). Without a code-signing certificate or a server-issued signature there is no secret an attacker cannot eventually recover from the binary.
- There is no server attestation (offline, no accounts) and the binary is **not Authenticode-signed** (SmartScreen may warn; signing with a real certificate and then verifying the signature in `selfguard` is the recommended next step — it would let the app reject any binary not signed by the publisher's key, which is much stronger than a symmetric digest).
- Checks can be defeated by kernel-mode debuggers, hypervisor debuggers, hardware breakpoints, or by patching out the verification code itself before it runs. Protected-process/handle telemetry for third-party anti-cheat software is not collected.
- The `.rsrc` section (icons, version info, manifest) is excluded from the digest so the installer bundler can rewrite resources; resource-only modifications are not detected as tampering.
- Debug builds (`cargo build` without `tauri build`/signer) skip the on-disk digest (reported in details); release builds produced by `npm run tauri build` are signed automatically by `beforeBundleCommand`.
