import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import type { RegistryOverview } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { formatDateTime } from "../lib/format";
import { Card, EmptyState, ErrorBanner, InfoNote, PageHeader, SectionTitle, Seg, Spinner, StatCard } from "../components/ui";
import { FindingList } from "../components/FindingList";

type Tab = "findings" | "autoruns" | "tasks" | "com" | "assoc" | "powershell" | "eventlog";

export default function RegistryAnalysis() {
  const [data, setData] = useState<RegistryOverview | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState<Tab>("findings");
  const [search, setSearch] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setData(await api.getRegistryOverview());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const q = search.trim().toLowerCase();
  const match = (...fields: (string | null | undefined)[]) => !q || fields.some((f) => (f ?? "").toLowerCase().includes(q));

  return (
    <div>
      <PageHeader
        title="Registry Analysis"
        subtitle="Read-only view of autoruns (Run keys, Winlogon, AppInit, startup folders, Image File Execution Options), scheduled tasks, COM hijacking candidates, file associations, PowerShell history and profiles, and event log configuration."
        actions={
          <button type="button" className="btn" onClick={load} disabled={loading}>
            <RefreshCw size={13} className={loading ? "spin" : ""} /> Refresh
          </button>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!data ? (
        <Spinner label="Reading registry artifacts, scheduled tasks and PowerShell history…" />
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
            <StatCard label="Autoruns" value={data.autoruns.length} hint="Run, RunOnce, Winlogon, AppInit, Startup, IFEO" />
            <StatCard label="Scheduled tasks" value={data.scheduledTasks.length} hint={`${data.scheduledTasks.filter((t) => t.hidden).length} hidden`} />
            <StatCard label="COM entries" value={data.comEntries.length} hint={`${data.comEntries.filter((c) => c.shadowsMachineKey).length} user hives shadowing machine keys`} />
            <StatCard label="Associations" value={data.associations.length} hint="Executable and script handlers" />
            <StatCard label="Findings" value={data.findings.length} tone={data.findings.some((f) => f.severity !== "information") ? "#F5B544" : undefined} hint="Heuristic warnings from these artifacts" />
          </div>

          <div className="mb-3 flex flex-wrap items-center gap-2">
            <Seg
              value={tab}
              onChange={setTab}
              options={[
                { value: "findings", label: `Findings ${data.findings.length}` },
                { value: "autoruns", label: `Autoruns ${data.autoruns.length}` },
                { value: "tasks", label: `Tasks ${data.scheduledTasks.length}` },
                { value: "com", label: `COM ${data.comEntries.length}` },
                { value: "assoc", label: `Associations ${data.associations.length}` },
                { value: "powershell", label: "PowerShell" },
                { value: "eventlog", label: "Event logs" },
              ]}
            />
            <input className="field !w-auto min-w-[200px] flex-1 !py-1.5" placeholder="Filter rows in this tab…" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>

          {data.issues.length > 0 ? (
            <div className="mb-3">
              <InfoNote>
                {data.issues.length} source(s) were unavailable or partly collected: {data.issues.map((i) => `${i.source} (${i.reason})`).slice(0, 3).join("; ")}
                {data.issues.length > 3 ? "; …" : ""}
              </InfoNote>
            </div>
          ) : null}

          {tab === "findings" ? (
            <Card className="p-4">
              <FindingList findings={data.findings} emptyText="No heuristic findings from registry artifacts." />
            </Card>
          ) : null}

          {tab === "autoruns" ? (
            <Card className="overflow-hidden">
              <div className="scroll max-h-[520px] overflow-auto">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th className="w-[120px]">Kind</th>
                      <th>Name</th>
                      <th>Command</th>
                      <th>Location</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.autoruns.filter((a) => match(a.name, a.command, a.location, a.kind, a.flags.join(" "))).map((a, i) => (
                      <tr key={i}>
                        <td>
                          <span className="chip">{a.kind}</span>
                          {a.flags.map((f) => (
                            <span key={f} className="badge badge-warn ml-1">{f}</span>
                          ))}
                        </td>
                        <td className="text-[var(--text)]">{a.name}</td>
                        <td className="max-w-[360px] break-all font-mono text-[11px]">{a.command}</td>
                        <td className="max-w-[260px] break-all font-mono text-[10.5px] text-muted">{a.location}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {data.autoruns.length === 0 ? <EmptyState title="No autorun entries were collected" /> : null}
            </Card>
          ) : null}

          {tab === "tasks" ? (
            <Card className="overflow-hidden">
              <div className="scroll max-h-[520px] overflow-auto">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>Task</th>
                      <th>Action</th>
                      <th>Author</th>
                      <th className="w-[140px]">Flags</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.scheduledTasks.filter((t) => match(t.name, t.command, t.arguments, t.author, t.path, t.flags.join(" "))).map((t, i) => (
                      <tr key={i}>
                        <td>
                          <div className="text-[var(--text)]">{t.name}</div>
                          <div className="font-mono text-[10.5px] text-faint">{t.path}</div>
                        </td>
                        <td className="max-w-[340px] break-all font-mono text-[11px]">
                          {t.command} {t.arguments}
                        </td>
                        <td className="text-[11.5px]">{t.author || "—"}</td>
                        <td>
                          <div className="flex flex-wrap gap-1">
                            {t.hidden ? <span className="badge badge-warn">hidden</span> : null}
                            {t.flags.map((f) => (
                              <span key={f} className="badge badge-neutral">{f}</span>
                            ))}
                            {!t.hidden && t.flags.length === 0 ? <span className="text-[11px] text-faint">—</span> : null}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {data.scheduledTasks.length === 0 ? <EmptyState title="No scheduled task definitions could be read" /> : null}
            </Card>
          ) : null}

          {tab === "com" ? (
            <Card className="overflow-hidden">
              <div className="scroll max-h-[520px] overflow-auto">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>CLSID</th>
                      <th>Name</th>
                      <th>InprocServer32</th>
                      <th className="w-[170px]">Flags</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.comEntries.filter((c) => match(c.clsid, c.name, c.inprocServer)).map((c, i) => (
                      <tr key={i}>
                        <td className="font-mono text-[11px]">{c.clsid}</td>
                        <td className="text-[var(--text)]">{c.name || "—"}</td>
                        <td className="max-w-[380px] break-all font-mono text-[11px]">{c.inprocServer || "—"}</td>
                        <td>
                          <div className="flex flex-wrap gap-1">
                            {c.shadowsMachineKey ? <span className="badge badge-warn">shadows machine key</span> : null}
                            {c.inUserWritableLocation ? <span className="badge badge-warn">user-writable</span> : null}
                            {!c.shadowsMachineKey && !c.inUserWritableLocation ? <span className="text-[11px] text-faint">—</span> : null}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="border-t border-[var(--line)] px-4 py-2.5 text-[11px] text-muted">Lists HKCU\\Software\\Classes\\CLSID entries and the image that handles each CLSID. HKCU entries shadow HKLM entries for the current user; that is legitimate for some software, which is why it is a warning at most.</div>
            </Card>
          ) : null}

          {tab === "assoc" ? (
            <Card className="overflow-hidden">
              <div className="scroll max-h-[520px] overflow-auto">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th className="w-[100px]">Extension</th>
                      <th>Handler</th>
                      <th>Command</th>
                      <th className="w-[90px]">Default</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.associations.filter((a) => match(a.extension, a.handler, a.command)).map((a, i) => (
                      <tr key={i}>
                        <td className="font-mono text-[11.5px] text-[var(--text)]">.{a.extension}</td>
                        <td>{a.handler}</td>
                        <td className="max-w-[400px] break-all font-mono text-[11px]">{a.command}</td>
                        <td>{a.isDefault ? <span className="badge badge-neutral">user choice</span> : <span className="text-[11px] text-faint">no</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {data.associations.length === 0 ? <EmptyState title="No associations for executable or script handlers were found" /> : null}
            </Card>
          ) : null}

          {tab === "powershell" ? (
            <Card className="p-5">
              <SectionTitle>PowerShell history and logging</SectionTitle>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="rounded-xl border border-[var(--line)] p-3.5">
                  <div className="text-[11px] uppercase tracking-[0.07em] text-faint">History file</div>
                  <div className="mt-1 break-all font-mono text-[11.5px] text-soft">{data.powershell.historyPath}</div>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-[12px]">
                    <span className={`badge ${data.powershell.historyExists ? "badge-neutral" : "badge-neutral"}`}>{data.powershell.historyExists ? "exists" : "not found"}</span>
                    <span className="text-muted">{data.powershell.historyEntries} entries</span>
                    <span className="text-muted">modified {formatDateTime(data.powershell.historyModified)}</span>
                  </div>
                  {data.powershell.historySuspicious.length > 0 ? (
                    <>
                      <div className="mt-3 text-[11px] uppercase tracking-[0.07em] text-[#e9c27a]">Suspicious history entries ({data.powershell.historySuspicious.length})</div>
                      <div className="mt-1.5 flex max-h-[180px] flex-col gap-1 overflow-y-auto scroll">
                        {data.powershell.historySuspicious.map((h, i) => (
                          <code key={i} className="code !text-[11px]">
                            {h}
                          </code>
                        ))}
                      </div>
                    </>
                  ) : (
                    <p className="mt-2 text-[12px] text-muted">No obfuscation, download or protection-disable patterns were found in the history entries.</p>
                  )}
                </div>
                <div className="rounded-xl border border-[var(--line)] p-3.5">
                  <div className="text-[11px] uppercase tracking-[0.07em] text-faint">Logging and profiles</div>
                  <ul className="mt-2 space-y-1.5 text-[12px] text-soft">
                    <li>Script block logging: <span className="text-muted">{data.powershell.scriptBlockLogging === null ? "unknown" : data.powershell.scriptBlockLogging ? "enabled" : "not enabled (registry value absent)"}</span></li>
                    <li>Module logging: <span className="text-muted">{data.powershell.moduleLogging === null ? "unknown" : data.powershell.moduleLogging ? "enabled" : "not enabled"}</span></li>
                    <li>Transcription: <span className="text-muted">{data.powershell.transcription === null ? "unknown" : data.powershell.transcription ? "enabled" : "not enabled"}</span></li>
                    <li>PowerShell operational log max size: <span className="text-muted">{data.powershell.powershellLogMaxSize ? `${Math.round(data.powershell.powershellLogMaxSize / 1024)} KB` : "unknown"}</span></li>
                    <li>Profiles found: <span className="text-muted">{data.powershell.profilesFound.length}</span> ({data.powershell.suspiciousProfiles.length} with suspicious content)</li>
                  </ul>
                  {data.powershell.profilesFound.length > 0 ? (
                    <div className="mt-2 flex flex-col gap-1">
                      {data.powershell.profilesFound.map((p) => (
                        <code key={p} className="code !text-[10.5px]">
                          {p}
                        </code>
                      ))}
                    </div>
                  ) : null}
                  <p className="mt-2 text-[11px] leading-relaxed text-faint">{data.powershell.note}</p>
                </div>
              </div>
              {data.runMru.length > 0 ? (
                <>
                  <div className="divider my-4" />
                  <SectionTitle>Run dialog history (RunMRU)</SectionTitle>
                  <div className="flex flex-wrap gap-1.5">
                    {data.runMru.slice(0, 40).map((r, i) => (
                      <code key={i} className="code !text-[10.5px]">
                        {r}
                      </code>
                    ))}
                  </div>
                </>
              ) : null}
            </Card>
          ) : null}

          {tab === "eventlog" ? (
            <Card className="overflow-hidden">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>Log</th>
                    <th>Max size</th>
                    <th>Retention</th>
                    <th>Auto backup</th>
                  </tr>
                </thead>
                <tbody>
                  {data.eventlogConfig.map((e, i) => (
                    <tr key={i}>
                      <td className="text-[var(--text)]">{e.log}</td>
                      <td>{e.maxSizeBytes ? `${Math.round(e.maxSizeBytes / 1024)} KB` : "—"}</td>
                      <td>{e.retentionDays !== null ? `${e.retentionDays} day(s)${e.retentionDays === 0 ? " (overwrite as needed)" : ""}` : "—"}</td>
                      <td>{e.autoBackup === null ? "—" : e.autoBackup ? "yes" : "no"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div className="border-t border-[var(--line)] px-4 py-2.5 text-[11px] text-muted">Very small log sizes or zero retention reduce what can be investigated later. They are recorded as context and, when clearly tampered, as warnings with an explanation.</div>
            </Card>
          ) : null}

          <div className="mt-4 text-center text-[11px] text-faint">Collected {formatDateTime(data.collectedAt)} · read-only access · nothing was modified</div>
        </>
      )}
    </div>
  );
}
