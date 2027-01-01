import { AlertTriangle, FileText, ShieldCheck } from "lucide-react";
import type { ScanResult } from "../lib/types";
import { formatDateTime, formatDuration, modeLabel } from "../lib/format";
import { useApp } from "../context";
import { Card, KV, ScoreRing, SectionTitle, StatCard } from "./ui";
import { FindingList } from "./FindingList";

export function ScanResultPanel({ result }: { result: ScanResult }) {
  const app = useApp();
  const { stats, integrity } = result;
  return (
    <div className="flex flex-col gap-5">
      <Card className="p-5">
        <div className="flex flex-wrap items-start justify-between gap-5">
          <div className="flex items-center gap-5">
            <ScoreRing score={integrity.score} size={96} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-[17px] font-semibold tracking-[-0.015em]">{modeLabel(result.mode)} result</h2>
                <span className="badge badge-neutral">{integrity.grade}</span>
                {result.cancelled ? <span className="badge badge-warn">Cancelled — incomplete</span> : null}
                {result.isAdmin ? <span className="badge badge-ok">Elevated</span> : <span className="badge badge-neutral">Standard user</span>}
              </div>
              <p className="mt-1.5 max-w-2xl text-[12.5px] leading-relaxed text-muted">{integrity.explanation}</p>
              <p className="mt-1 text-[11.5px] text-faint">
                Started {formatDateTime(result.startedAt)} · duration {formatDuration(result.durationMs)} · {result.findings.length} findings · scan ID <span className="font-mono">{result.id.slice(0, 8)}</span>
              </p>
            </div>
          </div>
          <button type="button" className="btn" onClick={() => app.openReport(result.id)}>
            <FileText size={14} /> Export report
          </button>
        </div>
        {integrity.factors.length > 0 ? (
          <div className="mt-4 flex flex-wrap gap-2">
            {integrity.factors.map((f, i) => (
              <span key={i} className="chip" title={f.detail}>
                {f.label}: −{f.impact}
              </span>
            ))}
          </div>
        ) : null}
      </Card>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard label="Detections" value={stats.detection} tone="#FF5D6C" hint="Verified evidence from imported packs or confirmed tampering" />
        <StatCard label="Warnings" value={stats.warning} tone="#F5B544" hint="Indicators that need investigation; never proof alone" />
        <StatCard label="Information" value={stats.information} tone="#67B7FF" hint="Benign context about this system" />
        <StatCard label="Work units" value={result.workUnits} hint={`${result.modulesRun.length} modules ran`} />
      </div>

      <section>
        <SectionTitle>Findings</SectionTitle>
        <FindingList findings={result.findings} emptyText="No findings were produced by this scan." />
      </section>

      {result.games.length > 0 ? (
        <Card className="p-4">
          <SectionTitle>Game coverage in this scan</SectionTitle>
          <div className="overflow-hidden rounded-xl border border-[var(--line)]">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Game</th>
                  <th>Scanned</th>
                  <th>Findings</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>
                {result.games.map((g) => (
                  <tr key={g.gameId}>
                    <td className="text-[var(--text)]">{g.name}</td>
                    <td>{g.ran ? "yes" : "no"}</td>
                    <td>{g.findings}</td>
                    <td className="text-[11.5px] text-muted">{g.notes.join(" ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {result.collectionIssues.length > 0 ? (
        <Card className="p-4">
          <SectionTitle>
            <span className="inline-flex items-center gap-1.5">
              <AlertTriangle size={13} /> Collection issues ({result.collectionIssues.length})
            </span>
          </SectionTitle>
          <p className="mb-2 text-[12px] text-muted">Sources that could not be collected or were only partly collected. Missing evidence is not negative evidence.</p>
          <div className="overflow-hidden rounded-xl border border-[var(--line)]">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Module</th>
                  <th>Source</th>
                  <th>Impact</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {result.collectionIssues.map((c, i) => (
                  <tr key={i}>
                    <td>{c.module}</td>
                    <td className="font-mono text-[11px]">{c.source}</td>
                    <td>
                      <span className={`badge ${c.impact === "degraded" ? "badge-warn" : "badge-neutral"}`}>{c.impact}</span>
                      {c.requiresAdmin ? <span className="ml-1.5 text-[10.5px] text-muted">admin needed</span> : null}
                    </td>
                    <td className="text-[11.5px] text-muted">{c.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      <Card className="p-4">
        <SectionTitle>
          <span className="inline-flex items-center gap-1.5">
            <ShieldCheck size={13} /> Scan limitations and context
          </span>
        </SectionTitle>
        <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-muted">
          {result.limitations.map((l, i) => (
            <li key={i}>{l}</li>
          ))}
        </ul>
        <div className="divider my-3" />
        <KV
          rows={[
            ["Scan configuration", `${modeLabel(result.mode)}${result.config.games.length ? ` · games: ${result.config.games.join(", ")}` : ""}${result.config.categories.length ? ` · ${result.config.categories.length} categories` : ""}`],
            ["Modules run", result.modulesRun.join(", ") || "—"],
            ["Tool / schema", `${result.toolVersion} / ${result.schemaVersion}`],
          ]}
        />
      </Card>
    </div>
  );
}
