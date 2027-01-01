import { useCallback, useEffect, useMemo, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { CheckCircle2, Download, FileJson, FileSpreadsheet, FileText, Coffee } from "lucide-react";
import type { ExportResult, ScanResult, ScanSummary } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { formatBytes, formatDateTime, formatDuration, modeLabel } from "../lib/format";
import { useApp } from "../context";
import { Card, EmptyState, ErrorBanner, InfoNote, PageHeader, SectionTitle, Spinner, StatCard } from "../components/ui";
import { Field } from "../components/bits";

type Format = "html" | "json" | "csv" | "javadto";

const FORMATS: { value: Format; name: string; ext: string; label: string; description: string; icon: typeof FileText }[] = [
  { value: "html", name: "HTML report", ext: "html", label: "HTML", description: "Standalone, offline investigation report with DARK AC branding, summary cards, every finding with evidence tables, timeline, game coverage, collection issues and limitations.", icon: FileText },
  { value: "json", name: "JSON export", ext: "json", label: "JSON", description: "Complete structured export (schema darkac.export.v1): tool info, scan configuration, system information, integrity report, every finding with evidence, game coverage and issues. Machine-readable and documented for Java interop.", icon: FileJson },
  { value: "csv", name: "CSV export", ext: "csv", label: "CSV", description: "One row per finding: name, rule, severity, category, confidence, file path, process, PID, SHA-256, first/last seen, game, timestamp, evidence summary and why it was flagged. Spreadsheet cells are guarded against formula injection.", icon: FileSpreadsheet },
  { value: "javadto", name: "Java DTOs", ext: "java", label: "Java DTOs", description: "DarkAcDtos.java with nested DTO classes that map the JSON export exactly (works with Gson or Jackson, no annotations needed). The same file is generated every time.", icon: Coffee },
];

const SCOPES = [
  { value: "all", label: "All findings" },
  { value: "detection", label: "Detections only" },
  { value: "warning", label: "Warnings only" },
  { value: "detection_warning", label: "Detections + Warnings" },
  { value: "information", label: "Information only" },
];

export default function Reports() {
  const app = useApp();
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [scanId, setScanId] = useState<string>("");
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [format, setFormat] = useState<Format>("html");
  const [scope, setScope] = useState("all");
  const [exporting, setExporting] = useState(false);
  const [result, setResult] = useState<ExportResult | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const list = await api.listScans();
      setScans(list);
      setScanId((cur) => (cur && list.some((s) => s.id === cur) ? cur : (list[0]?.id ?? "")));
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (app.reportScanId) {
      setScanId(app.reportScanId);
      setResult(null);
    }
  }, [app.reportScanId]);

  useEffect(() => {
    if (!scanId) {
      setScan(null);
      return;
    }
    setResult(null);
    api
      .getScan(scanId)
      .then(setScan)
      .catch((e) => setError(errorMessage(e)));
  }, [scanId]);

  const fmt = useMemo(() => FORMATS.find((f) => f.value === format) ?? FORMATS[0], [format]);

  const doExport = async () => {
    if (!scanId) return;
    setError("");
    try {
      // Compact UTC timestamp, for example 20261227T1317. Built without a bracketed
      // character class so Tailwind does not treat it as a utility class candidate.
      const stamp = new Date().toISOString().replace(/-/g, "").replace(/:/g, "").replace("T", "").slice(0, 12);
      const defaultName = format === "javadto" ? "DarkAcDtos.java" : `DARK-AC-${scan?.mode ?? "scan"}-${stamp}.${fmt.ext}`;
      const path = await save({ defaultPath: defaultName, title: "Save DARK AC report", filters: [{ name: fmt.name, extensions: [fmt.ext] }] });
      if (!path) return;
      setExporting(true);
      const res = await api.exportReport(scanId, format, scope, path);
      setResult(res);
      app.toast(`Report saved to ${res.path}`, "ok");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setExporting(false);
    }
  };

  return (
    <div>
      <PageHeader title="Reports" subtitle="Export any stored scan locally as a standalone HTML report, structured JSON, CSV or Java DTO source. Exports are written exactly where you choose and are never uploaded." />

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!scans ? (
        <Spinner label="Loading stored scans…" />
      ) : scans.length === 0 ? (
        <Card>
          <EmptyState icon={<FileText size={18} />} title="No scans to export yet" action={<button type="button" className="btn btn-primary btn-sm" onClick={() => app.navigate("quick")}>Run a Quick Scan</button>}>
            Reports are generated from stored scan results. Run a scan first, then return here to export it.
          </EmptyState>
        </Card>
      ) : (
        <div className="grid grid-cols-12 gap-4">
          <Card className="col-span-12 p-5 lg:col-span-7">
            <SectionTitle>1 · Choose a scan</SectionTitle>
            <select className="field" value={scanId} onChange={(e) => setScanId(e.target.value)}>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {modeLabel(s.mode)} · {formatDateTime(s.startedAt)} · {s.detection}D / {s.warning}W / {s.information}I · score {s.integrityScore}{s.cancelled ? " · cancelled" : ""}
                </option>
              ))}
            </select>

            {scan ? (
              <>
                <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <StatCard label="Detections" value={scan.stats.detection} tone="#FF5D6C" />
                  <StatCard label="Warnings" value={scan.stats.warning} tone="#F5B544" />
                  <StatCard label="Information" value={scan.stats.information} tone="#67B7FF" />
                  <StatCard label="Integrity" value={`${scan.integrity.score}`} hint={scan.integrity.grade} />
                </div>
                <div className="mt-3 text-[11.5px] text-muted">
                  {scan.system.computerName} · {modeLabel(scan.mode)} · {formatDateTime(scan.startedAt)} · duration {formatDuration(scan.durationMs)} · {scan.games.filter((g) => g.ran).length} game(s) scanned · {scan.collectionIssues.length} collection issue(s) · {scan.limitations.length} limitation(s)
                </div>
              </>
            ) : null}

            <div className="divider my-4" />
            <SectionTitle>2 · Format</SectionTitle>
            <div className="grid gap-2 sm:grid-cols-2">
              {FORMATS.map((f) => {
                const Icon = f.icon;
                const active = format === f.value;
                return (
                  <button key={f.value} type="button" onClick={() => setFormat(f.value)} className={`flex items-start gap-2.5 rounded-xl border p-3 text-left transition-colors ${active ? "bg-[var(--accent-soft)]" : "border-[var(--line)] hover:bg-white/[0.035]"}`} style={active ? { borderColor: "var(--accent-line)" } : undefined}>
                    <Icon size={16} className={`mt-0.5 shrink-0 ${active ? "text-accent" : "text-muted"}`} />
                    <span>
                      <span className="block text-[12.5px] font-medium text-[var(--text)]">{f.name}</span>
                      <span className="mt-0.5 block text-[11px] leading-relaxed text-muted">{f.description}</span>
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="divider my-4" />
            <SectionTitle>3 · Findings to include</SectionTitle>
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-[220px] flex-1">
                <Field label="Scope" hint="The filter is applied by the Rust backend before the file is generated.">
                  <select className="field" value={scope} onChange={(e) => setScope(e.target.value)} disabled={format === "javadto"}>
                    {SCOPES.map((s) => (
                      <option key={s.value} value={s.value}>
                        {s.label}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <button type="button" className="btn btn-primary" onClick={doExport} disabled={exporting || !scanId}>
                <Download size={14} /> {exporting ? "Generating…" : `Export ${fmt.label}`}
              </button>
            </div>
            {format === "javadto" ? <p className="mt-2 text-[11px] text-muted">Java DTOs describe the JSON schema itself, so the scope selector does not change that file.</p> : null}
          </Card>

          <div className="col-span-12 flex flex-col gap-4 lg:col-span-5">
            {result ? (
              <Card className="p-5">
                <div className="mb-2 flex items-center gap-2 text-[13px] font-medium text-sev-ok">
                  <CheckCircle2 size={15} /> Export complete
                </div>
                <div className="space-y-1.5 text-[12px] text-soft">
                  <div className="break-all">
                    <span className="text-muted">File: </span>
                    <span className="font-mono text-[11.5px]">{result.path}</span>
                  </div>
                  <div>
                    <span className="text-muted">Format: </span>
                    {result.format}
                  </div>
                  <div>
                    <span className="text-muted">Size: </span>
                    {formatBytes(result.bytes)}
                  </div>
                  <div>
                    <span className="text-muted">Findings exported: </span>
                    {result.findingsExported}
                  </div>
                </div>
                <div className="mt-3 flex gap-2">
                  <button type="button" className="btn btn-sm" onClick={() => api.revealInExplorer(result.path).catch((e) => app.toast(errorMessage(e), "error"))}>
                    Open location
                  </button>
                </div>
              </Card>
            ) : null}

            <Card className="p-5">
              <SectionTitle>What every report contains</SectionTitle>
              <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-muted">
                <li>System summary and scan configuration (mode, targets, categories, duration, whether the scan ran elevated).</li>
                <li>Integrity score with its factors and the explicit note that it is not a cheat probability.</li>
                <li>Each finding: ID, rule, severity with explanation, confidence, why it was flagged, full evidence table, file path, process, SHA-256, first/last seen, related findings, recommendation and limitations.</li>
                <li>Game coverage, collection issues (missing evidence is not negative evidence) and the shared scan limitations.</li>
                <li>Older scans that are exported are identical to what is stored; nothing is recomputed at export time.</li>
              </ul>
            </Card>
            <InfoNote>Java interoperability: the JSON export uses the schema <code className="code">darkac.export.v1</code> with stable camelCase field names. The generated <code className="code">DarkAcDtos.java</code> maps that document one-to-one and works with Gson or Jackson.</InfoNote>
          </div>
        </div>
      )}
    </div>
  );
}
