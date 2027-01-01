import { useCallback, useEffect, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Cpu, Gauge, History, RefreshCw, ShieldAlert, ShieldCheck, Zap } from "lucide-react";
import type { DashboardData } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { formatDateTime, formatDuration, formatUptime, integrityTone, modeLabel } from "../lib/format";
import { useApp } from "../context";
import { Card, EmptyState, ErrorBanner, PageHeader, ScoreRing, SectionTitle, SeverityBadge, Spinner, StatCard, ToneDot } from "../components/ui";

export default function Dashboard() {
  const app = useApp();
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setData(await api.getDashboard());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, app.refreshTick]);

  if (!data) {
    return (
      <div>
        <PageHeader title="Dashboard" subtitle="Overall integrity, live system signals and recent investigation history." />
        <ErrorBanner message={error} />
        {loading ? <Spinner label="Collecting live system state…" /> : null}
      </div>
    );
  }

  const hasActivity = data.activity.some((a) => a.scans > 0);
  const tone = data.latestIntegrity ? integrityTone(data.latestIntegrity.score) : null;

  return (
    <div>
      <PageHeader
        title="Dashboard"
        subtitle={`Live system state collected ${formatDateTime(data.generatedAt)}. Scanning is read-only and fully local.`}
        actions={
          <>
            <button type="button" className="btn" onClick={load} disabled={loading}>
              <RefreshCw size={13} className={loading ? "spin" : ""} /> Refresh
            </button>
            <button type="button" className="btn btn-primary" onClick={() => app.navigate("quick")}>
              <Zap size={14} /> Quick Scan
            </button>
          </>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 p-5 xl:col-span-7">
          <div className="flex flex-wrap items-center gap-5">
            {data.latestIntegrity ? <ScoreRing score={data.latestIntegrity.score} size={108} stroke={8} /> : <div className="flex h-[108px] w-[108px] items-center justify-center rounded-full border border-dashed border-[var(--line-strong)] text-[11px] text-faint">No scan yet</div>}
            <div className="min-w-0 flex-1">
              <div className="text-[10.5px] font-semibold uppercase tracking-[0.09em] text-muted">System integrity</div>
              {data.latestIntegrity && data.lastScan ? (
                <>
                  <div className="mt-1 flex flex-wrap items-center gap-2">
                    <span className="text-[22px] font-semibold tracking-[-0.025em]" style={{ color: tone?.color }}>
                      {data.latestIntegrity.grade}
                    </span>
                    <span className="chip">{modeLabel(data.lastScan.mode)}</span>
                    <span className="chip">{formatDateTime(data.lastScan.startedAt)}</span>
                    {data.lastScan.cancelled ? <span className="badge badge-warn">Cancelled</span> : null}
                  </div>
                  <p className="mt-1.5 text-[12px] leading-relaxed text-muted">{data.latestIntegrity.explanation}</p>
                </>
              ) : (
                <>
                  <div className="mt-1 text-[18px] font-semibold tracking-[-0.02em]">No scan has been run yet</div>
                  <p className="mt-1.5 max-w-xl text-[12.5px] leading-relaxed text-muted">
                    Run a Quick Scan to check processes, drivers, persistence, logging artifacts, Prefetch/BAM and common suspicious locations. The score is a cleanliness aid, not a probability that anyone cheated.
                  </p>
                  <div className="mt-3 flex gap-2">
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => app.navigate("quick")}>
                      <Zap size={12} /> Start Quick Scan
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => app.navigate("deep")}>
                      Deep Scan options
                    </button>
                  </div>
                </>
              )}
            </div>
          </div>
          <div className="divider my-4" />
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <MiniStat label="Detections" value={data.latestCounts.detection} color="#FF5D6C" />
            <MiniStat label="Warnings" value={data.latestCounts.warning} color="#F5B544" />
            <MiniStat label="Information" value={data.latestCounts.information} color="#67B7FF" />
            <MiniStat label="Stored scans" value={data.totalScans} />
          </div>
        </Card>

        <div className="col-span-12 grid grid-cols-2 gap-4 xl:col-span-5">
          <StatCard label="Suspicious processes" value={data.activeSuspiciousProcesses} tone={data.activeSuspiciousProcesses > 0 ? "#F5B544" : undefined} hint="Running now · name heuristics only" icon={<Cpu size={15} />} onClick={() => app.navigate("processes")} />
          <StatCard label="Suspicious drivers" value={data.suspiciousDrivers} tone={data.suspiciousDrivers > 0 ? "#F5B544" : undefined} hint="Known-vulnerable, invalid signature or user-writable" icon={<ShieldAlert size={15} />} onClick={() => app.navigate("drivers")} />
          <StatCard label="Game coverage" value={`${data.gamesInstalled}/${data.gamesTotal}`} hint="Games detected as installed on this PC" icon={<Gauge size={15} />} onClick={() => app.navigate("games")} />
          <StatCard label="Live monitoring" value={data.monitoringActive ? "Active" : "Off"} tone={data.monitoringActive ? "#5BD68A" : undefined} hint={data.monitoringActive ? "Watching processes and folders" : "Start it on the Live Monitoring page"} icon={<ShieldCheck size={15} />} onClick={() => app.navigate("monitor")} />
        </div>

        <Card className="col-span-12 p-5 xl:col-span-7">
          <SectionTitle right={<span className="text-[11px] text-faint">detections + warnings per day</span>}>Scan activity · last 14 days</SectionTitle>
          <div className="h-[210px]">
            {hasActivity ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.activity} margin={{ top: 8, right: 6, left: 0, bottom: 0 }}>
                  <defs>
                    <linearGradient id="gWarn" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#F5B544" stopOpacity={0.38} />
                      <stop offset="100%" stopColor="#F5B544" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="gDet" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#FF5D6C" stopOpacity={0.4} />
                      <stop offset="100%" stopColor="#FF5D6C" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="rgba(255,255,255,0.055)" vertical={false} />
                  <XAxis dataKey="label" tick={{ fill: "#8b8b9b", fontSize: 10.5 }} axisLine={false} tickLine={false} interval="preserveStartEnd" minTickGap={18} />
                  <YAxis allowDecimals={false} tick={{ fill: "#8b8b9b", fontSize: 10.5 }} axisLine={false} tickLine={false} width={46} />
                  <Tooltip
                    cursor={{ stroke: "rgba(255,255,255,0.14)" }}
                    contentStyle={{ background: "#12121a", border: "1px solid rgba(255,255,255,0.12)", borderRadius: 12, fontSize: 12, color: "#ededf3" }}
                    labelStyle={{ color: "#8b8b9b", marginBottom: 2 }}
                    formatter={(value, name) => [value, name === "warnings" ? "Warnings" : "Detections"]}
                  />
                  <Area type="monotone" dataKey="warnings" stackId="1" stroke="#F5B544" strokeWidth={1.6} fill="url(#gWarn)" />
                  <Area type="monotone" dataKey="detections" stackId="1" stroke="#FF5D6C" strokeWidth={1.6} fill="url(#gDet)" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <EmptyState icon={<Gauge size={18} />} title="No scan activity yet">
                Daily counts of detections and warnings appear here after your first stored scan.
              </EmptyState>
            )}
          </div>
        </Card>

        <Card className="col-span-12 p-5 xl:col-span-5">
          <SectionTitle right={<button className="btn btn-sm btn-quiet" onClick={() => app.navigate("hardware")}>Details</button>}>System security status</SectionTitle>
          <div className="flex max-h-[240px] flex-col gap-1 overflow-y-auto pr-1 scroll">
            {data.securityStatus.map((s) => (
              <div key={s.label} className="flex items-start gap-2.5 rounded-lg px-1.5 py-1.5 hover:bg-white/[0.03]" title={s.detail}>
                <span className="mt-1.5">
                  <ToneDot tone={s.tone} />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[12.5px] text-soft">{s.label}</span>
                    <span className={`text-[11px] font-medium ${s.tone === "ok" ? "text-sev-ok" : s.tone === "warn" || s.tone === "bad" ? "text-sev-warn" : "text-muted"}`}>{s.state}</span>
                  </div>
                  <div className="truncate text-[11px] text-faint">{s.detail}</div>
                </div>
              </div>
            ))}
          </div>
          <div className="mt-2 text-[11px] text-faint">
            {data.system.computerName} · {data.system.osName} {data.system.osVersion} (build {data.system.osBuild}) · uptime {formatUptime(data.system.uptimeSeconds)}
          </div>
        </Card>

        <Card className="col-span-12 p-5 xl:col-span-7">
          <SectionTitle right={<button className="btn btn-sm btn-quiet" onClick={() => app.navigate("history")}>Scan history</button>}>Recent scans</SectionTitle>
          {data.recentScans.length === 0 ? (
            <EmptyState icon={<History size={18} />} title="No stored scans" />
          ) : (
            <div className="overflow-hidden rounded-xl border border-[var(--line)]">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>Mode</th>
                    <th>Started</th>
                    <th>Duration</th>
                    <th>Detections</th>
                    <th>Warnings</th>
                    <th>Information</th>
                    <th>Score</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recentScans.map((s) => (
                    <tr key={s.id} className="clickable" onClick={() => app.navigate("history")}>
                      <td className="text-[var(--text)]">{modeLabel(s.mode)}</td>
                      <td>{formatDateTime(s.startedAt)}</td>
                      <td>{formatDuration(s.durationMs)}</td>
                      <td className={s.detection > 0 ? "font-medium text-sev-det" : ""}>{s.detection}</td>
                      <td className={s.warning > 0 ? "font-medium text-sev-warn" : ""}>{s.warning}</td>
                      <td>{s.information}</td>
                      <td>
                        {s.integrityScore} <span className="text-muted">/ {s.integrityGrade}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {data.recentDetections.length > 0 ? (
            <>
              <div className="divider my-4" />
              <SectionTitle>Recent detections</SectionTitle>
              <div className="flex flex-col gap-1.5">
                {data.recentDetections.map((d, i) => (
                  <div key={i} className="flex items-center gap-2 text-[12px]">
                    <SeverityBadge severity={d.severity} />
                    <span className="truncate text-soft">{d.name}</span>
                    {d.filePath ? <span className="ml-auto max-w-[240px] truncate font-mono text-[11px] text-faint">{d.filePath}</span> : null}
                  </div>
                ))}
              </div>
            </>
          ) : null}
        </Card>

        <Card className="col-span-12 p-5 xl:col-span-5">
          <SectionTitle right={<button className="btn btn-sm btn-quiet" onClick={() => app.navigate("games")}>Game Detection</button>}>Game detection coverage</SectionTitle>
          <div className="mb-3 text-[12.5px] text-soft">
            {data.gamesInstalled} of {data.gamesTotal} supported games were found on this PC. Each game has its own adapter and capability matrix.
          </div>
          <div className="flex flex-wrap gap-1.5">
            {data.gameOverviews.map((g) => (
              <span key={g.id} className={`chip ${g.installed ? "" : "opacity-50"}`} title={g.installed ? (g.installPaths[0] ?? "") : "Not found in known install locations"}>
                <ToneDot tone={g.running ? "ok" : g.installed ? "neutral" : "unknown"} pulse={g.running} />
                {g.name}
              </span>
            ))}
          </div>
          <div className="divider my-4" />
          <SectionTitle>Scope notes</SectionTitle>
          <ul className="list-disc space-y-1.5 pl-5 text-[11.5px] leading-relaxed text-muted">
            {data.collectionNotes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}

function MiniStat({ label, value, color }: { label: string; value: number; color?: string }) {
  return (
    <div className="rounded-xl border border-[var(--line)] bg-white/[0.02] px-3 py-2.5">
      <div className="text-[10px] font-semibold uppercase tracking-[0.08em] text-muted">{label}</div>
      <div className="mt-1 text-[20px] font-semibold leading-none tracking-[-0.03em]" style={color && value > 0 ? { color } : undefined}>
        {value}
      </div>
    </div>
  );
}
