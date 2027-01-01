import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronRight, Gamepad2, Play, RefreshCw } from "lucide-react";
import type { GameAdapterInfo, GameCheckResult } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { supportLabel } from "../lib/format";
import { Card, EmptyState, ErrorBanner, InfoNote, PageHeader, SectionTitle, Spinner, ToneDot } from "../components/ui";
import { FindingList } from "../components/FindingList";

function supportBadge(level: string): string {
  return level === "supported" ? "badge-ok" : level === "partial" ? "badge-info" : "badge-neutral";
}

export default function GameDetection() {
  const [games, setGames] = useState<GameAdapterInfo[] | null>(null);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [check, setCheck] = useState<GameCheckResult | null>(null);
  const [checking, setChecking] = useState(false);
  const [paths, setPaths] = useState<{ baselineDir: string } | null>(null);

  const load = useCallback(async () => {
    setError("");
    try {
      const [g, p] = await Promise.all([api.getGames(), api.getAppPaths()]);
      setGames(g);
      setPaths({ baselineDir: p.baselineDir });
      setSelectedId((cur) => cur ?? g.find((x) => x.installed)?.id ?? g[0]?.id ?? null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const selected = games?.find((g) => g.id === selectedId) ?? null;
  const info: GameAdapterInfo | null = check && check.info.id === selectedId ? check.info : selected;

  const runCheck = async () => {
    if (!selectedId) return;
    setChecking(true);
    setError("");
    try {
      setCheck(await api.checkGame(selectedId));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setChecking(false);
    }
  };

  const installedCount = games?.filter((g) => g.installed).length ?? 0;
  const runningCount = games?.filter((g) => g.running).length ?? 0;

  return (
    <div>
      <PageHeader
        title="Game Detection"
        subtitle="Thirteen independent game adapters. Each declares its own install locations, launchers, processes and a capability matrix: anti-cheat architecture is not identical across games."
        actions={
          <button type="button" className="btn" onClick={load}>
            <RefreshCw size={13} /> Refresh
          </button>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!games ? (
        <Spinner label="Detecting games and launchers…" />
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-2 text-[12px] text-muted">
            <span className="chip">{games.length} adapters</span>
            <span className="chip">{installedCount} installed</span>
            <span className="chip">{runningCount} running now</span>
            <span>Install locations come from Steam library files, Epic manifests and known launcher folders. Game folders are only walked during Deep, Custom or manual game checks.</span>
          </div>

          <div className="grid grid-cols-12 gap-4">
            <Card className="col-span-12 overflow-hidden lg:col-span-4">
              <div className="max-h-[640px] overflow-y-auto scroll">
                {games.map((g) => (
                  <button
                    key={g.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(g.id);
                      setCheck(null);
                    }}
                    className={`flex w-full items-start gap-2.5 border-b border-[var(--line)] px-4 py-3 text-left transition-colors last:border-b-0 hover:bg-white/[0.04] ${selectedId === g.id ? "bg-[var(--accent-soft)]" : ""}`}
                  >
                    <span className="mt-1.5">
                      <ToneDot tone={g.running ? "ok" : g.installed ? "neutral" : "unknown"} pulse={g.running} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-2">
                        <span className="truncate text-[13px] font-medium text-[var(--text)]">{g.name}</span>
                        <span className={`badge ${supportBadge(g.supportLevel)} !px-1.5 !py-0 !text-[9px]`}>{supportLabel(g.supportLevel)}</span>
                      </span>
                      <span className="mt-0.5 block truncate text-[11.5px] text-muted">
                        {g.publisher} · {g.antiCheat.join(", ") || "anti-cheat not listed"}
                      </span>
                      <span className="mt-1 flex flex-wrap gap-1">
                        {g.installed ? <span className="chip !py-0 text-[10px]">installed</span> : <span className="chip !py-0 text-[10px] opacity-60">not found</span>}
                        {g.running ? <span className="chip !py-0 text-[10px]">running (PID {g.runningPids.join(", ")})</span> : null}
                      </span>
                    </span>
                    <ChevronRight size={14} className="mt-1 shrink-0 text-faint" />
                  </button>
                ))}
              </div>
            </Card>

            <div className="col-span-12 flex flex-col gap-4 lg:col-span-8">
              {!info ? (
                <Card>
                  <EmptyState icon={<Gamepad2 size={18} />} title="Select a game" />
                </Card>
              ) : (
                <>
                  <Card className="p-5">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h2 className="text-[19px] font-semibold tracking-[-0.02em]">{info.name}</h2>
                          <span className={`badge ${supportBadge(info.supportLevel)}`}>{supportLabel(info.supportLevel)}</span>
                          {info.installed ? <span className="badge badge-ok">Installed</span> : <span className="badge badge-neutral">Not found</span>}
                          {info.running ? <span className="badge badge-info">Running · PID {info.runningPids.join(", ")}</span> : null}
                        </div>
                        <div className="mt-1 text-[12px] text-muted">
                          {info.publisher} · Anti-cheat: {info.antiCheat.join(", ") || "not listed"} · Launchers: {info.launchers.join(", ")}
                        </div>
                      </div>
                      <button type="button" className="btn btn-primary" onClick={runCheck} disabled={checking}>
                        <Play size={13} /> {checking ? "Checking…" : "Run game check"}
                      </button>
                    </div>

                    <div className="mt-4 grid gap-4 md:grid-cols-2">
                      <div>
                        <SectionTitle>Install locations</SectionTitle>
                        {info.installPaths.length === 0 ? (
                          <p className="text-[12px] text-muted">No installation found in known locations. Game-process checks still run when the game is running.</p>
                        ) : (
                          <div className="flex flex-col gap-1">
                            {info.installPaths.map((p) => (
                              <code key={p} className="code">
                                {p}
                              </code>
                            ))}
                          </div>
                        )}
                        <p className="mt-1.5 text-[11px] text-faint">Searched: {info.installDirs.join(" · ")}</p>
                      </div>
                      <div>
                        <SectionTitle>Processes and detection notes</SectionTitle>
                        <div className="flex flex-wrap gap-1.5">
                          {info.processNames.map((p) => (
                            <code key={p} className="code">
                              {p}
                            </code>
                          ))}
                        </div>
                        <p className="mt-2 text-[12px] leading-relaxed text-soft">{info.detectionNotes}</p>
                      </div>
                    </div>
                  </Card>

                  <Card className="p-5">
                    <SectionTitle right={<span className="text-[11px] text-faint">what DARK AC can and cannot examine for this game</span>}>Capability matrix</SectionTitle>
                    <div className="overflow-hidden rounded-xl border border-[var(--line)]">
                      <table className="tbl">
                        <thead>
                          <tr>
                            <th>Capability</th>
                            <th className="w-[92px]">Level</th>
                            <th>Notes</th>
                          </tr>
                        </thead>
                        <tbody>
                          {info.capabilities.map((c) => (
                            <tr key={c.key}>
                              <td className="whitespace-nowrap text-[var(--text)]">{c.label}</td>
                              <td>
                                <span className={`badge ${supportBadge(c.level)}`}>{supportLabel(c.level)}</span>
                              </td>
                              <td className="text-[11.5px] text-muted">{c.note}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <div className="mt-4">
                      <SectionTitle>Known limitations</SectionTitle>
                      <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-muted">
                        {info.limitations.map((l, i) => (
                          <li key={i}>{l}</li>
                        ))}
                      </ul>
                    </div>
                  </Card>

                  {checking ? <Spinner label={`Running ${info.name} adapter checks (read-only)…`} /> : null}

                  {check && check.info.id === info.id && !checking ? (
                    <Card className="p-5">
                      <SectionTitle right={<span className="text-[11px] text-faint">{check.findings.length} findings</span>}>Game check result · {check.info.name}</SectionTitle>
                      {check.notes.length > 0 ? (
                        <ul className="mb-3 space-y-1">
                          {check.notes.map((n, i) => (
                            <li key={i} className="flex items-start gap-2 text-[12px] text-muted">
                              <AlertTriangle size={13} className="mt-0.5 shrink-0 text-faint" />
                              {n}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                      <FindingList findings={check.findings} emptyText="The game adapter ran and produced no findings. This does not prove the game folder is clean; check the notes and limitations." />
                      {check.findings.length === 0 ? (
                        <div className="mt-3 flex items-center gap-2 text-[12px] text-sev-ok">
                          <CheckCircle2 size={14} /> Adapter check completed with no findings.
                        </div>
                      ) : null}
                    </Card>
                  ) : null}
                </>
              )}

              <InfoNote>
                Trusted baseline: to enable file-integrity comparison for a game, create <code className="code">baselines/{selected?.id ?? "<game_id>"}.json</code> in the baseline folder
                {paths ? (
                  <>
                    {" "}
                    (<code className="code">{paths.baselineDir}</code>)
                  </>
                ) : null}{" "}
                with the structure <code className="code">{`{ "files": { "relative/path": "sha256" } }`}</code> taken from a known-clean installation. DARK AC never creates, edits or deletes files inside game folders.
              </InfoNote>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
