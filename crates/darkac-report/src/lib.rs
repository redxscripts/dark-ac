//! Local report export: JSON, CSV, standalone HTML and Java DTOs.
//! Export is local only; nothing is uploaded.

use chrono::Utc;
use darkac_core::*;

pub struct ExportOptions {
    /// `all`, `detection`, `warning`, `detection_warning`, `information`.
    pub scope: String,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            scope: "all".into(),
        }
    }
}

pub struct GeneratedExport {
    pub filename: String,
    pub mime: String,
    pub content: String,
    pub findings_exported: usize,
}

pub fn filter_findings<'a>(
    findings: &'a [Finding],
    scope: &str,
) -> Result<Vec<&'a Finding>, String> {
    let all = || findings.iter().collect::<Vec<_>>();
    match scope {
        "all" => Ok(all()),
        "detection" => Ok(findings.iter().filter(|f| f.severity == Severity::Detection).collect()),
        "warning" => Ok(findings.iter().filter(|f| f.severity == Severity::Warning).collect()),
        "detection_warning" => Ok(findings.iter().filter(|f| f.severity != Severity::Information).collect()),
        "information" => Ok(findings.iter().filter(|f| f.severity == Severity::Information).collect()),
        other => Err(format!("Unknown export scope '{}'. Use all, detection, warning, detection_warning or information.", other)),
    }
}

pub fn export(
    result: &ScanResult,
    format: &str,
    options: &ExportOptions,
) -> Result<GeneratedExport, String> {
    let findings = filter_findings(&result.findings, &options.scope)?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let base = format!("DARK-AC-{}-{}", result.mode.as_str(), stamp);
    let exported_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let n = findings.len();
    match format {
        "json" => Ok(GeneratedExport {
            filename: format!("{}.json", base),
            mime: "application/json".into(),
            content: export_json(result, &findings, &options.scope, &exported_at),
            findings_exported: n,
        }),
        "csv" => Ok(GeneratedExport {
            filename: format!("{}.csv", base),
            mime: "text/csv".into(),
            content: export_csv(result, &findings),
            findings_exported: n,
        }),
        "html" => Ok(GeneratedExport {
            filename: format!("{}.html", base),
            mime: "text/html".into(),
            content: export_html(result, &findings, &options.scope, &exported_at),
            findings_exported: n,
        }),
        "javadto" | "java" => Ok(GeneratedExport {
            filename: "DarkAcDtos.java".into(),
            mime: "text/x-java-source".into(),
            content: java_dtos(),
            findings_exported: 0,
        }),
        other => Err(format!(
            "Unknown export format '{}'. Use html, json, csv or javadto.",
            other
        )),
    }
}

// ---------------------------------------------------------------- JSON

pub fn export_json(
    result: &ScanResult,
    findings: &[&Finding],
    scope: &str,
    exported_at: &str,
) -> String {
    let mut scan = result.clone();
    scan.findings = findings.iter().map(|f| (*f).clone()).collect();
    let doc = serde_json::json!({
        "schema": "darkac.export.v1",
        "exportedAt": exported_at,
        "scope": scope,
        "tool": { "name": "DARK AC", "version": result.tool_version, "product": "Advanced Game Integrity & Anti-Cheat Analysis Platform" },
        "scan": scan,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|e| format!("{{\"error\":\"{}\"}}", e))
}

// ---------------------------------------------------------------- CSV

pub fn csv_escape(s: &str) -> String {
    let needs = s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r');
    // Neutralise spreadsheet formula injection: a leading = + - @ gets a leading apostrophe.
    let trimmed = s.trim_start();
    let guarded = if trimmed.starts_with('=')
        || trimmed.starts_with('+')
        || trimmed.starts_with('-')
        || trimmed.starts_with('@')
    {
        format!("'{}", s)
    } else {
        s.to_string()
    };
    if needs || guarded != s {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

pub fn export_csv(result: &ScanResult, findings: &[&Finding]) -> String {
    let mut out = String::new();
    out.push_str("finding_id,detection_name,rule_id,severity,category,confidence,file_path,process,pid,sha256,first_seen,last_seen,game,timestamp,evidence_summary,why_flagged\r\n");
    for f in findings {
        let process = match (&f.process_name, f.process_id) {
            (Some(n), Some(p)) => format!("{} (PID {})", n, p),
            (Some(n), None) => n.clone(),
            (None, Some(p)) => format!("PID {}", p),
            (None, None) => String::new(),
        };
        let evidence: Vec<String> = f
            .evidence
            .iter()
            .take(6)
            .map(|e| format!("{}: {} = {}", e.kind, e.label, e.value))
            .collect();
        let row = [
            f.id.clone(),
            f.name.clone(),
            f.rule_id.clone().unwrap_or_default(),
            f.severity.as_str().to_string(),
            f.category.label().to_string(),
            f.confidence.as_str().to_string(),
            f.file_path.clone().unwrap_or_default(),
            process,
            f.process_id.map(|p| p.to_string()).unwrap_or_default(),
            f.sha256.clone().unwrap_or_default(),
            f.first_seen.clone().unwrap_or_default(),
            f.last_seen.clone().unwrap_or_default(),
            f.game.clone().unwrap_or_default(),
            result.finished_at.clone(),
            evidence.join(" | "),
            f.why_flagged.clone(),
        ];
        out.push_str(
            &row.iter()
                .map(|c| csv_escape(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

// ---------------------------------------------------------------- HTML

pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(ch),
        }
    }
    o
}

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Detection => "det",
        Severity::Warning => "warn",
        Severity::Information => "info",
    }
}

fn finding_html(f: &Finding, result: &ScanResult) -> String {
    let mut h = String::new();
    let cls = sev_class(f.severity);
    h.push_str(&format!(
        "<article class=\"finding {}\" id=\"f-{}\">",
        cls,
        html_escape(&f.id)
    ));
    h.push_str(&format!(
        "<header><span class=\"badge {}\">{}</span><h3>{}</h3><span class=\"conf\">Confidence: {}</span></header>",
        cls,
        html_escape(f.severity.as_str()),
        html_escape(&f.name),
        html_escape(f.confidence.as_str())
    ));
    h.push_str(&format!(
        "<p class=\"meta\">{} &middot; {} &middot; ID <code>{}</code>{} </p>",
        html_escape(f.category.label()),
        html_escape(f.rule_id.as_deref().unwrap_or("custom")),
        html_escape(&f.id),
        f.game
            .as_ref()
            .map(|g| format!(" &middot; Game: {}", html_escape(g)))
            .unwrap_or_default()
    ));
    if !f.description.is_empty() {
        h.push_str(&format!("<p>{}</p>", html_escape(&f.description)));
    }
    h.push_str(&format!(
        "<h4>Why it was flagged</h4><p>{}</p>",
        html_escape(&f.why_flagged)
    ));
    h.push_str(&format!(
        "<h4>Severity explanation</h4><p>{}</p>",
        html_escape(&f.explanation)
    ));
    h.push_str("<h4>Evidence</h4><table class=\"ev\"><thead><tr><th>Kind</th><th>Label</th><th>Value</th><th>Source</th></tr></thead><tbody>");
    for e in &f.evidence {
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            html_escape(&e.kind),
            html_escape(&e.label),
            html_escape(&e.value),
            html_escape(&e.source)
        ));
    }
    h.push_str("</tbody></table>");
    h.push_str("<table class=\"kv\"><tbody>");
    if let Some(p) = &f.file_path {
        h.push_str(&format!(
            "<tr><th>File path</th><td><code>{}</code></td></tr>",
            html_escape(p)
        ));
    }
    if let Some(p) = &f.process_name {
        h.push_str(&format!(
            "<tr><th>Process</th><td>{} (PID {})</td></tr>",
            html_escape(p),
            f.process_id.unwrap_or(0)
        ));
    }
    if let Some(s) = &f.sha256 {
        h.push_str(&format!(
            "<tr><th>SHA-256</th><td><code>{}</code></td></tr>",
            html_escape(s)
        ));
    }
    if let Some(t) = &f.first_seen {
        h.push_str(&format!(
            "<tr><th>First seen</th><td>{}</td></tr>",
            html_escape(t)
        ));
    }
    if let Some(t) = &f.last_seen {
        h.push_str(&format!(
            "<tr><th>Last seen</th><td>{}</td></tr>",
            html_escape(t)
        ));
    }
    if !f.evidence_source.is_empty() {
        h.push_str(&format!(
            "<tr><th>Evidence source</th><td>{}</td></tr>",
            html_escape(&f.evidence_source)
        ));
    }
    h.push_str("</tbody></table>");
    if !f.related_findings.is_empty() {
        let rel: Vec<String> = f
            .related_findings
            .iter()
            .map(|r| format!("<code>{}</code>", html_escape(r)))
            .collect();
        h.push_str(&format!(
            "<h4>Related findings</h4><p>{}</p>",
            rel.join(", ")
        ));
    }
    h.push_str(&format!(
        "<h4>Recommended next step</h4><p>{}</p>",
        html_escape(&f.recommendation)
    ));
    h.push_str(&format!(
        "<h4>Limitations</h4><p>{}</p>",
        html_escape(&f.limitations)
    ));
    // Timeline from evidence entries with time-like kinds.
    let times: Vec<&Evidence> = f
        .evidence
        .iter()
        .filter(|e| {
            matches!(
                e.kind.as_str(),
                "time" | "event_log" | "prefetch" | "bam" | "usn" | "signature"
            )
        })
        .collect();
    if !times.is_empty() {
        h.push_str("<h4>Evidence timeline</h4><ul class=\"timeline\">");
        for e in times {
            h.push_str(&format!(
                "<li><strong>{}</strong> {} &mdash; <code>{}</code></li>",
                html_escape(&e.label),
                html_escape(&e.source),
                html_escape(&e.value)
            ));
        }
        h.push_str("</ul>");
    }
    h.push_str("</article>");
    let _ = result;
    h
}

pub fn export_html(
    result: &ScanResult,
    findings: &[&Finding],
    scope: &str,
    exported_at: &str,
) -> String {
    let mut h = String::new();
    h.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>DARK AC Investigation Report</title><style>");
    h.push_str(CSS);
    h.push_str("</style></head><body><main>");
    h.push_str("<header class=\"hero\"><div class=\"logo\">DARK AC</div><div><h1>Investigation Report</h1><p class=\"sub\">Advanced Game Integrity &amp; Anti-Cheat Analysis Platform</p></div></header>");
    h.push_str(&format!("<p class=\"meta\">Scan <code>{}</code> &middot; mode <strong>{}</strong> &middot; started {} &middot; finished {} &middot; duration {} ms &middot; exported {} &middot; scope <strong>{}</strong></p>", html_escape(&result.id), html_escape(result.mode.as_str()), html_escape(&result.started_at), html_escape(&result.finished_at), result.duration_ms, html_escape(exported_at), html_escape(scope)));

    // Summary cards.
    h.push_str("<section class=\"cards\">");
    h.push_str(&format!("<div class=\"card score\"><div class=\"k\">Integrity score</div><div class=\"v\">{}<span>/100</span></div><div class=\"s\">{}</div></div>", result.integrity.score, html_escape(&result.integrity.grade)));
    let total = findings.len();
    let det = findings
        .iter()
        .filter(|f| f.severity == Severity::Detection)
        .count();
    let warn = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let info = findings
        .iter()
        .filter(|f| f.severity == Severity::Information)
        .count();
    h.push_str(&format!("<div class=\"card\"><div class=\"k\">Detections</div><div class=\"v det\">{}</div></div><div class=\"card\"><div class=\"k\">Warnings</div><div class=\"v warn\">{}</div></div><div class=\"card\"><div class=\"k\">Information</div><div class=\"v info\">{}</div></div><div class=\"card\"><div class=\"k\">Findings in report</div><div class=\"v\">{}</div></div>", det, warn, info, total));
    h.push_str("</section>");
    h.push_str(&format!(
        "<p class=\"note\">{}</p>",
        html_escape(&result.integrity.explanation)
    ));
    h.push_str("<p class=\"note\">The integrity score is a presentation aid for system cleanliness. It is <strong>not</strong> a probability that the user cheated. Missing evidence is not negative evidence.</p>");

    // System summary.
    let s = &result.system;
    h.push_str("<section><h2>System</h2><table class=\"kv wide\"><tbody>");
    for (k, v) in [
        ("Computer", s.computer_name.clone()),
        ("User", s.user_name.clone()),
        (
            "Operating system",
            format!("{} {} ({})", s.os_name, s.os_edition, s.os_version),
        ),
        ("Build", s.os_build.clone()),
        ("Architecture", s.os_arch.clone()),
        ("Uptime (seconds)", s.uptime_seconds.to_string()),
        (
            "Install date",
            s.install_date.clone().unwrap_or_else(|| "unknown".into()),
        ),
        (
            "Boot time",
            s.boot_time.clone().unwrap_or_else(|| "unknown".into()),
        ),
        (
            "Secure Boot",
            s.secure_boot_enabled
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unknown".into()),
        ),
        (
            "Firmware",
            s.firmware_type.clone().unwrap_or_else(|| "unknown".into()),
        ),
        (
            "Hypervisor present",
            s.hypervisor_present
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unknown".into()),
        ),
        ("Scan elevated", result.is_admin.to_string()),
        ("Scan cancelled", result.cancelled.to_string()),
        ("Modules", result.modules_run.join(", ")),
    ] {
        h.push_str(&format!(
            "<tr><th>{}</th><td>{}</td></tr>",
            html_escape(k),
            html_escape(&v)
        ));
    }
    h.push_str("</tbody></table></section>");

    // Integrity factors.
    if !result.integrity.factors.is_empty() {
        h.push_str("<section><h2>Integrity score factors</h2><table class=\"ev\"><thead><tr><th>Factor</th><th>Severity</th><th>Impact</th><th>Detail</th></tr></thead><tbody>");
        for f in &result.integrity.factors {
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>-{}</td><td>{}</td></tr>",
                html_escape(&f.label),
                html_escape(f.severity.as_str()),
                f.impact,
                html_escape(&f.detail)
            ));
        }
        h.push_str("</tbody></table></section>");
    }

    // Findings.
    h.push_str("<section><h2>Findings</h2>");
    if findings.is_empty() {
        h.push_str("<p class=\"note\">No findings in this report scope. This does not prove the system is clean; check the collection issues and limitations below.</p>");
    }
    for f in findings {
        h.push_str(&finding_html(f, result));
    }
    h.push_str("</section>");

    // Game coverage.
    if !result.games.is_empty() {
        h.push_str("<section><h2>Game scan coverage</h2><table class=\"ev\"><thead><tr><th>Game</th><th>Scanned</th><th>Findings</th><th>Notes</th></tr></thead><tbody>");
        for g in &result.games {
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&g.name),
                if g.ran { "yes" } else { "no" },
                g.findings,
                html_escape(&g.notes.join("; "))
            ));
        }
        h.push_str("</tbody></table></section>");
    }

    // Collection issues.
    if !result.collection_issues.is_empty() {
        h.push_str("<section><h2>Collection issues</h2><p class=\"note\">These sources could not be collected or were only partly collected. Missing evidence is not negative evidence.</p><table class=\"ev\"><thead><tr><th>Module</th><th>Source</th><th>Impact</th><th>Administrator</th><th>Reason</th></tr></thead><tbody>");
        for i in &result.collection_issues {
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&i.module),
                html_escape(&i.source),
                html_escape(&i.impact),
                if i.requires_admin {
                    "needed"
                } else {
                    "not required"
                },
                html_escape(&i.reason)
            ));
        }
        h.push_str("</tbody></table></section>");
    }

    // Limitations.
    if !result.limitations.is_empty() {
        h.push_str("<section><h2>Scan limitations</h2><ul>");
        for l in &result.limitations {
            h.push_str(&format!("<li>{}</li>", html_escape(l)));
        }
        h.push_str("</ul></section>");
    }

    h.push_str("<footer><p>Generated locally by DARK AC ");
    h.push_str(&html_escape(&result.tool_version));
    h.push_str(". This report is a read-only forensic snapshot. DARK AC does not modify, delete or quarantine files. Artifacts shown are historical records: their presence does not prove who performed an action.</p></footer>");
    h.push_str("</main></body></html>");
    h
}

const CSS: &str = r#"
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#07070a;color:#e8e8ee;font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:40px 28px 80px}
code{font-family:"SF Mono",ui-monospace,Consolas,Menlo,monospace;font-size:12px;background:#15151c;border:1px solid #262631;border-radius:5px;padding:1px 5px;word-break:break-all}
.hero{display:flex;align-items:center;gap:18px;margin-bottom:14px}
.logo{background:linear-gradient(145deg,#1d1d26,#0d0d12);border:1px solid #2d2d3a;border-radius:14px;padding:14px 16px;font-weight:700;letter-spacing:.14em;font-size:14px;color:#f5f5f7}
h1{font-size:28px;margin:0;letter-spacing:-.02em;font-weight:650}
.sub{margin:2px 0 0;color:#9a9aa8}
h2{font-size:18px;margin:38px 0 12px;letter-spacing:-.01em;border-bottom:1px solid #1c1c25;padding-bottom:8px}
h3{font-size:15px;margin:0;flex:1}
h4{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#8b8b99;margin:16px 0 4px}
p{margin:6px 0}
.meta{color:#9a9aa8;font-size:12px}
.note{color:#b9b9c6;background:#101017;border:1px solid #22222d;border-radius:10px;padding:10px 14px;font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:22px 0 12px}
.card{background:#101017;border:1px solid #20202b;border-radius:14px;padding:14px 16px}
.card .k{font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:#8b8b99}
.card .v{font-size:28px;font-weight:650;letter-spacing:-.02em;margin-top:4px}
.card .v span{font-size:13px;color:#8b8b99;font-weight:400}
.card .s{font-size:12px;color:#a3e635}
.card.score{border-color:#2c3a2c}
.v.det{color:#ff5d6c}.v.warn{color:#f5b544}.v.info{color:#67b7ff}
.badge{font-size:10px;text-transform:uppercase;letter-spacing:.08em;font-weight:700;padding:3px 8px;border-radius:999px}
.badge.det{background:#3a1218;color:#ff8590;border:1px solid #6b2029}
.badge.warn{background:#3a2a10;color:#f7c46c;border:1px solid #6a4a1c}
.badge.info{background:#12263c;color:#8cc6ff;border:1px solid #1f456c}
.finding{background:#0e0e15;border:1px solid #1f1f2a;border-left:3px solid #333;border-radius:14px;padding:18px 20px;margin:14px 0}
.finding.det{border-left-color:#ff5d6c}.finding.warn{border-left-color:#f5b544}.finding.info{border-left-color:#67b7ff}
.finding header{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.conf{font-size:11px;color:#9a9aa8;text-transform:capitalize}
table{border-collapse:collapse;width:100%;margin:6px 0}
th,td{text-align:left;vertical-align:top;padding:6px 9px;border-bottom:1px solid #1b1b24;font-size:12.5px}
th{color:#8b8b99;font-weight:500;white-space:nowrap}
table.kv th{width:170px}
table.kv.wide th{width:220px}
table.ev td{word-break:break-word}
.timeline{margin:4px 0 0;padding-left:18px;font-size:12.5px;color:#c3c3cf}
footer{margin-top:46px;color:#7a7a88;font-size:12px;border-top:1px solid #1c1c25;padding-top:16px}
@media print{body{background:#fff;color:#111}.card,.finding,.note{background:#fff;border-color:#ccc}}
"#;

// ---------------------------------------------------------------- Java DTOs

/// Java DTO classes that map the `darkac.export.v1` JSON document (one nested class per
/// JSON object). Works with Gson or Jackson; no annotations are required for public fields.
pub fn java_dtos() -> String {
    r#"// DARK AC - Java DTOs for the JSON export schema "darkac.export.v1".
// Usage (Gson):
//   DarkAcDtos.ScanExportDto doc = new Gson().fromJson(Files.readString(Path.of("report.json")), DarkAcDtos.ScanExportDto.class);
// Usage (Jackson):
//   DarkAcDtos.ScanExportDto doc = new ObjectMapper().readValue(new File("report.json"), DarkAcDtos.ScanExportDto.class);
// Field names follow the JSON export exactly (camelCase). Unknown fields should be ignored.
import java.util.List;

public final class DarkAcDtos {
    private DarkAcDtos() {}

    public static class ScanExportDto {
        public String schema;        // "darkac.export.v1"
        public String exportedAt;    // ISO-8601 UTC
        public String scope;         // all | detection | warning | detection_warning | information
        public ToolDto tool;
        public ScanResultDto scan;
    }

    public static class ToolDto {
        public String name;
        public String version;
        public String product;
    }

    public static class ScanResultDto {
        public String id;
        public String schemaVersion;
        public String toolVersion;
        public String mode;          // quick | deep | custom
        public String startedAt;
        public String finishedAt;
        public long durationMs;
        public boolean isAdmin;
        public ScanRequestDto config;
        public SystemInfoDto system;
        public ScanStatsDto stats;
        public IntegrityReportDto integrity;
        public List<FindingDto> findings;
        public List<GameScanSummaryDto> games;
        public List<CollectionIssueDto> collectionIssues;
        public List<String> limitations;
        public List<String> modulesRun;
        public int workUnits;
        public boolean cancelled;
    }

    public static class ScanRequestDto {
        public String mode;
        public List<String> drives;
        public List<String> directories;
        public List<String> files;
        public List<String> games;
        public List<String> categories;
        public Boolean hashCandidates;
    }

    public static class SystemInfoDto {
        public String osName;
        public String osEdition;
        public String osVersion;
        public String osBuild;
        public String osArch;
        public String computerName;
        public String userName;
        public boolean isAdmin;
        public String installDate;
        public String bootTime;
        public long uptimeSeconds;
        public String scanTime;
        public Boolean secureBootEnabled;
        public String firmwareType;
        public Boolean hypervisorPresent;
        public List<String> collectionNotes;
    }

    public static class ScanStatsDto {
        public int detection;
        public int warning;
        public int information;
        public int total;
    }

    public static class IntegrityReportDto {
        public int score;            // 0..100 system integrity, NOT a cheat probability
        public String grade;
        public String explanation;
        public List<IntegrityFactorDto> factors;
    }

    public static class IntegrityFactorDto {
        public String label;
        public String severity;      // information | warning | detection
        public int impact;
        public String detail;
    }

    public static class FindingDto {
        public String id;
        public String ruleId;
        public String name;
        public String severity;      // information | warning | detection
        public String category;
        public String description;
        public String whyFlagged;
        public String explanation;
        public List<EvidenceDto> evidence;
        public String evidenceSource;
        public String filePath;
        public Integer processId;
        public String processName;
        public String sha256;
        public String firstSeen;
        public String lastSeen;
        public String confidence;    // low | medium | high | confirmed
        public List<String> relatedFindings;
        public String recommendation;
        public String limitations;
        public String game;
        public List<String> tags;
    }

    public static class EvidenceDto {
        public String kind;
        public String label;
        public String value;
        public String source;
        public String timestamp;
    }

    public static class GameScanSummaryDto {
        public String gameId;
        public String name;
        public boolean ran;
        public int findings;
        public List<String> notes;
    }

    public static class CollectionIssueDto {
        public String module;
        public String source;
        public String reason;
        public String impact;        // unavailable | degraded
        public boolean requiresAdmin;
    }
}
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ScanResult {
        let mut f = Finding::new(
            "W-SUSPICIOUS-FILENAME",
            "Suspicious File Name: <aimbot>.exe",
            Severity::Warning,
            Category::SuspiciousFiles,
        );
        f.file_path = Some("C:\\Users\\<script>\\aimbot.exe".into());
        f.sha256 = Some("b".repeat(64));
        f.why_flagged = "Contains =cmd|' /C calc'!A0, \"quotes\" and <tags>".into();
        f.explanation = "Warning because ...".into();
        f.evidence.push(Evidence::new(
            "heuristic",
            "Name keywords",
            "aimbot",
            "name analysis",
        ));
        f.evidence.push(Evidence::new(
            "time",
            "Last run",
            "2026-01-01T09:00:00Z",
            "Prefetch FILETIME",
        ));
        f.recommendation = "Inspect the file.".into();
        f.limitations = "Names are weak evidence.".into();
        let mut d = Finding::new(
            "T-HASH-IOC-MATCH",
            "Known Cheat Hash",
            Severity::Detection,
            Category::CheatLoader,
        );
        d.sha256 = Some("c".repeat(64));
        d.why_flagged = "Hash matched imported pack".into();
        d.explanation = "Detection because import".into();
        let findings = vec![f, d];
        let stats = ScanStats::from_findings(&findings);
        ScanResult {
            id: "scan-xyz".into(),
            schema_version: SCHEMA_VERSION.into(),
            tool_version: TOOL_VERSION.into(),
            mode: ScanMode::Deep,
            started_at: "2026-01-01T10:00:00Z".into(),
            finished_at: "2026-01-01T10:01:00Z".into(),
            duration_ms: 60000,
            is_admin: false,
            config: ScanRequest::deep(),
            system: SystemInfo {
                os_name: "Windows 11".into(),
                os_edition: "Pro".into(),
                os_version: "24H2".into(),
                os_build: "26100.1".into(),
                os_arch: "x64".into(),
                computer_name: "TESTPC".into(),
                user_name: "tester".into(),
                is_admin: false,
                install_date: None,
                boot_time: Some("2026-01-01T09:00:00Z".into()),
                uptime_seconds: 3600,
                scan_time: "2026-01-01T10:00:00Z".into(),
                secure_boot_enabled: Some(true),
                firmware_type: Some("UEFI".into()),
                hypervisor_present: Some(false),
                collection_notes: vec![],
            },
            stats,
            integrity: IntegrityReport {
                score: 82,
                grade: "Good".into(),
                explanation: "Score explanation".into(),
                factors: vec![IntegrityFactor {
                    label: "Warnings".into(),
                    severity: Severity::Warning,
                    impact: 5,
                    detail: "1 warning".into(),
                }],
            },
            findings,
            games: vec![GameScanSummary {
                game_id: "cs2".into(),
                name: "Counter-Strike 2".into(),
                ran: true,
                findings: 0,
                notes: vec!["ok".into()],
            }],
            collection_issues: vec![CollectionIssue::degraded(
                "event_logs",
                "Security log",
                "access denied",
                true,
            )],
            limitations: vec!["Missing evidence is not negative evidence.".into()],
            modules_run: vec!["system".into(), "files".into()],
            work_units: 10,
            cancelled: false,
        }
    }

    #[test]
    fn json_export_is_valid_and_respects_scope() {
        let r = fixture();
        let out = export(
            &r,
            "json",
            &ExportOptions {
                scope: "detection".into(),
            },
        )
        .unwrap();
        assert!(out.filename.ends_with(".json"));
        let v: serde_json::Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(v["schema"], "darkac.export.v1");
        assert_eq!(v["scope"], "detection");
        assert_eq!(v["scan"]["findings"].as_array().unwrap().len(), 1);
        assert_eq!(v["scan"]["findings"][0]["severity"], "detection");
        assert_eq!(v["scan"]["system"]["computerName"], "TESTPC");
        assert_eq!(out.findings_exported, 1);
        let all = export(&r, "json", &ExportOptions::default()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&all.content).unwrap();
        assert_eq!(v["scan"]["findings"].as_array().unwrap().len(), 2);
        assert!(export(
            &r,
            "json",
            &ExportOptions {
                scope: "bogus".into()
            }
        )
        .is_err());
        assert!(export(&r, "pdf", &ExportOptions::default()).is_err());
        assert!(
            export(
                &r,
                "json",
                &ExportOptions {
                    scope: "detection_warning".into()
                }
            )
            .unwrap()
            .findings_exported
                == 2
        );
        assert!(
            export(
                &r,
                "json",
                &ExportOptions {
                    scope: "information".into()
                }
            )
            .unwrap()
            .findings_exported
                == 0
        );
    }

    #[test]
    fn csv_export_escapes_and_neutralises_formulas() {
        let r = fixture();
        let out = export(&r, "csv", &ExportOptions::default()).unwrap();
        assert!(out.content.starts_with("finding_id,detection_name,"));
        let lines: Vec<&str> = out.content.lines().collect();
        assert_eq!(lines.len(), 3, "header + 2 findings");
        assert!(
            out.content
                .contains("\"Contains =cmd|' /C calc'!A0, \"\"quotes\"\" and <tags>\"")
                || out.content.contains("'Contains =cmd"),
            "formula guard or quoting must apply"
        );
        assert!(
            !out.content.contains("\"C:\\Users\\<script>\\aimbot.exe\""),
            "path with backslashes is fine without quotes: {}",
            lines[1]
        );
        assert!(lines[1].contains("C:\\Users\\<script>\\aimbot.exe"));
        assert_eq!(csv_escape("=1+1"), "\"'=1+1\"");
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("he said \"hi\""), "\"he said \"\"hi\"\"\"");
    }

    #[test]
    fn html_export_is_standalone_and_escaped() {
        let r = fixture();
        let out = export(&r, "html", &ExportOptions::default()).unwrap();
        let h = &out.content;
        assert!(h.starts_with("<!DOCTYPE html>"));
        assert!(h.contains("<style>"));
        assert!(
            !h.contains("<link"),
            "must not depend on external stylesheets"
        );
        assert!(
            !h.contains("http://") && !h.contains("https://"),
            "report must work offline"
        );
        assert!(h.contains("DARK AC"));
        assert!(h.contains("&lt;script&gt;"), "file path must be escaped");
        assert!(!h.contains("C:\\Users\\<script>\\aimbot.exe"));
        assert!(h.contains("Integrity score"));
        assert!(h.contains("not</strong> a probability"));
        assert!(h.contains("Counter-Strike 2"));
        assert!(h.contains("Security log"));
        assert!(h.contains("Severity explanation"));
        assert!(h.contains("Recommended next step"));
        assert!(h.contains("Evidence timeline"));
        assert!(h.contains("scope <strong>all</strong>"));
    }

    #[test]
    fn java_dtos_contain_expected_classes() {
        let r = fixture();
        let out = export(&r, "javadto", &ExportOptions::default()).unwrap();
        assert_eq!(out.filename, "DarkAcDtos.java");
        for c in [
            "class ScanExportDto",
            "class ScanResultDto",
            "class FindingDto",
            "class EvidenceDto",
            "class SystemInfoDto",
            "class IntegrityReportDto",
        ] {
            assert!(out.content.contains(c), "missing {}", c);
        }
        assert!(out.content.contains("darkac.export.v1"));
        // Top-level public class name must match generated file name.
        assert!(out.content.contains("public final class DarkAcDtos"));
    }
}
