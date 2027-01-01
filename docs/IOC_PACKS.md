# IOC Pack Format (`darkac.ioc-pack.v1`)

DARK AC ships no cheat hashes or cheat names. File-level Detection findings require an IOC pack that you import yourself, from a source you trust. Packs are validated strictly on import; an invalid pack is rejected with the exact error and nothing is stored.

## 1. File format

A pack is a UTF-8 JSON file:

```json
{
  "schema": "darkac.ioc-pack.v1",
  "name": "Example Community Pack",
  "version": "1.0.0",
  "author": "Example Author",
  "provenance": "Where the rules come from, how they were validated, date",
  "rules": [
    {
      "id": "EXAMPLE-HASH-001",
      "name": "Example loader build",
      "description": "What this rule matches and why it is Detection-grade.",
      "severity": "detection",
      "confidence": "confirmed",
      "category": "cheat_loader",
      "recommendation": "Verify the file and quarantine it manually if confirmed.",
      "limitations": "SHA-256 only matches this exact build.",
      "hashesSha256": ["<64 lowercase hex characters>"],
      "fileNames": ["example_loader.exe"],
      "pathContains": ["\\ExampleLoader\\"],
      "yara": "rule ExampleLoader { strings: $a = \"EXAMPLE_MARKER\" ascii wide condition: all of them }"
    }
  ]
}
```

## 2. Field rules

| Field | Required | Rules |
|---|---|---|
| `schema` | yes | Must be exactly `darkac.ioc-pack.v1` |
| `name`, `version`, `author`, `provenance` | yes | Non-empty strings. `version` and `provenance` are shown on every finding produced by the pack. |
| `rules` | yes | Non-empty array |
| `rules[].id`, `name`, `description` | yes | Non-empty |
| `rules[].severity` | yes | `detection` or `warning` only. `information` is rejected: an IOC rule must be at least a Warning. |
| `rules[].confidence` | yes | `low`, `medium`, `high` or `confirmed` |
| `rules[].category` | yes | One of the finding categories (`cheat_loader`, `suspicious_files`, `process_execution`, `persistence`, `game_artifacts`, …) |
| `hashesSha256` | optional | 64 hex characters each; lowercased on import |
| `fileNames` | optional | Plain file names (not paths) |
| `pathContains` | optional | Path fragments; `/` is normalised to `\` before matching |
| `yara` | optional | YARA-subset source (one or more rules) |

Each rule must have at least one matcher (`hashesSha256`, `fileNames`, `pathContains` or `yara`). Duplicate rule IDs are rejected.

## 3. What a match produces

| Matcher | Pack rule severity | Finding | Severity |
|---|---|---|---|
| SHA-256 | `warning` | `W-IOC-HASH` | Warning |
| SHA-256 | `detection` | `T-HASH-IOC-MATCH` | Detection, Confirmed |
| File name | any | `W-IOC-FILENAME` | Warning (a name alone is never Detection) |
| Path fragment | any | `W-IOC-PATH` | Warning (a path alone is never Detection) |
| YARA subset | `warning` | `W-YARA-MATCH` | Warning |
| YARA subset | `detection` | `T-YARA-IOC-MATCH` | Detection |

Every finding from a pack includes: rule ID, rule name, pack name, pack version, author, provenance, matcher description (for example `sha256:<hex>` or `yara:<rule name>`), recommendation and limitations.

## 4. YARA subset

Supported:

```
rule Name
{
    strings:
        $a = "text" [nocase] [wide] [ascii]
        $b = { 4D 5A ?? 00 [2-4] 90 }
    condition:
        any of them
}
```

- Text strings: `"..."`; modifiers `nocase`, `wide`, `ascii` in any order. Default is ASCII.
- Hex byte patterns: pairs of hex digits and `??` wildcards, with optional jump ranges `[n]`, `[n-m]` between byte groups.
- Conditions: `any of them`, `all of them`, `N of them`, or a single string identifier `$a` (`$a and $b` / boolean expressions are not supported).
- Multiple rules in one `yara` string are allowed.

Rejected at import time (with a message naming the rule): `filesize`, `at`, `in`, offsets, `uint16`/`uint32` reads, `entrypoint`, regex strings, wildcard rule sets (`$a*`, `them` outside the listed forms), `and`/`or`/`not` in conditions, modules (`pe.`, `import`), `include`, `private` rules without a condition.

## 5. Scanning behaviour and limits

- Candidate files are evaluated with: filename match, path match, SHA-256 match (files up to `Settings.maxHashSizeMb`, default 128 MB), then YARA subset (first 8 MB of the file). Files larger than the limits are skipped and noted where a check depends on them.
- The file scan stage caps emitted findings at 400 per scan to keep results usable. Live monitoring evaluates new executable/script files (≤ 64 MB) with the same rule set.
- Pack files are stored with their SHA-256 in the local SQLite database. Removing a pack removes its rules from later scans and monitoring; findings in old scan history stay as recorded, with the pack name/version they came from.

## 6. Provenance guidance for pack authors

- State how each hash or string was obtained and validated.
- Prefer `warning` severity unless you have verified the sample and can explain why a match is decisive.
- Avoid generic strings (single words, common library markers, "loader", "inject") in Detection-grade YARA rules; they will produce false positives.
- Include limitations in every rule, for example "matches one build only" or "may match cracked builds of unrelated software".

Validation is the pack author's responsibility. Import only packs you trust.
