import { useCallback, useEffect, useState } from "react";
import { ArrowLeftRight, Eye, History, RefreshCw, Trash2 } from "lucide-react";
import type { ScanComparison, ScanResult, ScanSummary } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { formatDateTime, formatDuration, modeLabel } from "../lib/format";
import { useApp } from "../context";
import { Card, EmptyState, ErrorBanner, PageHeader, SectionTitle, SeverityBadge, Spinner, StatCard } from "../components/ui";
import { ScanResultPanel } from "../components/ScanResultPanel";

export default function ScanHistory() {
  const app = useApp();
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [view, setView] = useState<ScanResult | null>(null);
  const [viewLoading, setViewLoading] = useState(false);
  const [pick, setPick] = useState<string[]>([]);
  const [comparison, setComparison] = useState<ScanComparison | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setScans(await api.listScans());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const openScan = async (id: string) => {
    setViewLoading(true);
    setError("");
    try {
      setComparison(null);
      setView(await api.getScan(id));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setViewLoading(false);
    }
  };

  const togglePick = (id: string) => {
    setPick((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur.slice(-1), id]));
  };

  const compare = async () => {
    if (pick.length !== 2 || !scans) return;
    // Older scan is the base; newer scan is compared against it.
    const ordered = [...pick].sort((a, b) => (scans.find((s) => s.id === a)?.startedAt ?? "").localeCompare(scans.find((s) => s.id === b)?.startedAt ?? ""));
    setError("");
    try {
      setView(null);
      setComparison(await api.compareScans(ordered[0], ordered[1]));
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const remove = async (id: string) => {
    if (confirmDelete !== id) {
      setConfirmDelete(id);
      return;
    }
    try {
      await api.deleteScan(id);
      setConfirmDelete(null);
      setPick((p) => p.filter((x) => x !== id));
      if (view?.id === id) setView(null);
      if (comparison && (comparison.baseId === id || comparison.compareId === id)) setComparison(null);
      app.toast("Scan deleted from local history.", "ok");
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const clearAll = async () => {
    if (!confirmClear) {
      setConfirmClear(true);
      return;
    }
    try {
      const n = await api.clearHistory();
      setConfirmClear(false);
      setPick([]);
      setView(null);
      setComparison(null);
      app.toast(`Deleted ${n} stored scan(s). Settings, allowlist and rule packs were kept.`, "ok");
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <div>
      <PageHeader
        title="Scan History"
        subtitle="Local SQLite history of every scan: view previous results, compare two scans, export historical results or delete entries. Nothing leaves this computer."
        actions={
          <>
            <button type="button" className={`btn ${confirmClear ? "btn-danger" : ""}`} onClick={clearAll} onBlur={() => setConfirmClear(false)} disabled={!scans || scans.length === 0}>
              <Trash2 size={13} /> {confirmClear ? "Click again to delete all history" : "Clear history"}
            </button>
            <button type="button" className="btn" onClick={load} disabled={loading}>
              <RefreshCw size={13} className={loading ? "spin" : ""} /> Refresh
            </button>
          </>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!scans ? (
        <Spinner label="Reading local scan history…" />
      ) : scans.length === 0 ? (
        <Card>
          <EmptyState icon={<History size={18} />} title="No stored scans" action={<button type="button" className="btn btn-primary btn-sm" onClick={() => app.navigate("quick")}>Run a Quick Scan</button>}>
            Every finished scan is saved locally with its findings, evidence, system information and integrity score.
          </EmptyState>
        </Card>
      ) : (
        <>
          <Card className="overflow-hidden">
            <div className="scroll max-h-[360px] overflow-auto">
              <table className="tbl">
                <thead>
                  <tr>
                    <th className="w-[42px]">Compare</th>
                    <th>Mode</th>
                    <th>Started</th>
                    <th>Duration</th>
                    <th className="w-[88px]">Detections</th>
                    <th className="w-[78px]">Warnings</th>
                    <th className="w-[92px]">Information</th>
                    <th className="w-[110px]">Score</th>
                    <th className="w-[92px]">Games</th>
                    <th className="w-[190px]">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((s) => (
                    <tr key={s.id} className={view?.id === s.id ? "selected" : ""}>
                      <td>
                        <input type="checkbox" checked={pick.includes(s.id)} onChange={() => togglePick(s.id)} aria-label="Select scan for comparison" />
                      </td>
                      <td className="text-[var(--text)]">
                        {modeLabel(s.mode)} {s.cancelled ? <span className="badge badge-warn ml-1">cancelled</span> : null}
                      </td>
                      <td>{formatDateTime(s.startedAt)}</td>
                      <td>{formatDuration(s.durationMs)}</td>
                      <td className={s.detection > 0 ? "font-medium text-sev-det" : ""}>{s.detection}</td>
                      <td className={s.warning > 0 ? "font-medium text-sev-warn" : ""}>{s.warning}</td>
                      <td>{s.information}</td>
                      <td>
                        {s.integrityScore} <span className="text-muted">/ {s.integrityGrade}</span>
                      </td>
                      <td>{s.gamesInstalled}</td>
                      <td>
                        <div className="flex flex-wrap gap-1">
                          <button type="button" className="btn btn-sm" onClick={() => openScan(s.id)}>
                            <Eye size={12} /> View
                          </button>
                          <button type="button" className={`btn btn-sm ${confirmDelete === s.id ? "btn-danger" : "btn-quiet"}`} onClick={() => remove(s.id)} onBlur={() => setConfirmDelete((cur) => (cur === s.id ? null : cur))}>
                            <Trash2 size={12} /> {confirmDelete === s.id ? "Confirm" : ""}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11.5px] text-faint">Select two scans with the checkboxes to compare them. The older scan is the base; the newer scan is compared against it.</span>
            <button type="button" className="btn" onClick={compare} disabled={pick.length !== 2}>
              <ArrowLeftRight size={13} /> Compare selected ({pick.length}/2)
            </button>
          </div>

          {viewLoading ? <Spinner label="Loading stored scan…" /> : null}

          {comparison ? (
            <div className="mt-6">
              <SectionTitle right={<button type="button" className="btn btn-sm btn-quiet" onClick={() => setComparison(null)}>Close comparison</button>}>Scan comparison</SectionTitle>
              <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
                <StatCard label="Score change" value={<span style={{ color: comparison.scoreDelta < 0 ? "#FF5D6C" : comparison.scoreDelta > 0 ? "#5BD68A" : undefined }}>{comparison.scoreDelta > 0 ? "+" : ""}{comparison.scoreDelta}</span>} hint={`${comparison.baseScore} → ${comparison.compareScore}`} />
                <StatCard label="New findings" value={comparison.newFindings.length} tone={comparison.newFindings.length > 0 ? "#F5B544" : undefined} hint="Present only in the newer scan" />
                <StatCard label="Resolved findings" value={comparison.resolvedFindings.length} tone={comparison.resolvedFindings.length > 0 ? "#5BD68A" : undefined} hint="Present only in the older scan" />
                <StatCard label="Persisting findings" value={comparison.persistingFindings.length} hint="Present in both scans" />
              </div>
              <Card className="p-4">
                <div className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-muted">
                  <span>Base: {formatDateTime(comparison.baseStartedAt)} (detection {comparison.baseCounts.detection}, warning {comparison.baseCounts.warning}, information {comparison.baseCounts.information})</span>
                  <span>Newer: {formatDateTime(comparison.compareStartedAt)} (detection {comparison.compareCounts.detection}, warning {comparison.compareCounts.warning}, information {comparison.compareCounts.information})</span>
                </div>
                <div className="grid gap-4 lg:grid-cols-3">
                  <ChangeList title="New" items={comparison.newFindings} />
                  <ChangeList title="Resolved" items={comparison.resolvedFindings} />
                  <ChangeList title="Persisting" items={comparison.persistingFindings} />
                </div>
                <p className="mt-3 text-[11px] leading-relaxed text-faint">Findings are matched by rule and file path (or process / name). A finding that changed severity between scans appears as new and persisted, so no change is hidden.</p>
              </Card>
            </div>
          ) : null}

          {view && !viewLoading ? (
            <div className="mt-6">
              <SectionTitle right={<button type="button" className="btn btn-sm btn-quiet" onClick={() => setView(null)}>Close scan</button>}>Stored scan from {formatDateTime(view.startedAt)}</SectionTitle>
              <ScanResultPanel result={view} />
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}

function ChangeList({ title, items }: { title: string; items: ScanComparison["newFindings"] }) {
  return (
    <div className="rounded-xl border border-[var(--line)] p-3">
      <div className="mb-2 text-[11px] font-semibold uppercase tracking-[0.08em] text-muted">
        {title} · {items.length}
      </div>
      {items.length === 0 ? (
        <div className="text-[12px] text-faint">None</div>
      ) : (
        <div className="flex max-h-[220px] flex-col gap-1.5 overflow-y-auto pr-1 scroll">
          {items.map((c, i) => (
            <div key={i} className="flex items-start gap-2 text-[12px]">
              <SeverityBadge severity={c.severity} />
              <div className="min-w-0">
                <div className="truncate text-soft">{c.name}</div>
                {c.filePath ? <div className="truncate font-mono text-[10.5px] text-faint">{c.filePath}</div> : null}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
