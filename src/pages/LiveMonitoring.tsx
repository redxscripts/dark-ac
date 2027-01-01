import { useCallback, useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Activity, Eraser, FolderPlus, Pause, Play, Radar, Square, X } from "lucide-react";
import type { MonitorEvent, MonitorState } from "../lib/types";
import { api, errorMessage, onMonitorEvent } from "../lib/api";
import { formatClock } from "../lib/format";
import { useApp } from "../context";
import { Card, EmptyState, ErrorBanner, InfoNote, PageHeader, SectionTitle, SeverityBadge } from "../components/ui";

const KIND_LABEL: Record<string, string> = {
  process_started: "Process started",
  process_ended: "Process ended",
  file_created: "File created",
  file_changed: "File changed",
  file_removed: "File removed",
  driver_changed: "Driver change",
  security_changed: "Security setting",
  finding: "Finding",
  info: "Info",
};

export default function LiveMonitoring() {
  const app = useApp();
  const [state, setState] = useState<MonitorState | null>(null);
  const [events, setEvents] = useState<MonitorEvent[]>([]);
  const [customDirs, setCustomDirs] = useState<string[]>([]);
  const [intervalSec, setIntervalSec] = useState(3);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const eventsRef = useRef<MonitorEvent[]>([]);
  eventsRef.current = events;

  const applyState = useCallback(
    (s: MonitorState) => {
      setState(s);
      app.setMonitoringActive(s.running);
    },
    [app],
  );

  const refresh = useCallback(async () => {
    try {
      const [s, ev] = await Promise.all([api.monitoringState(), api.monitoringEvents()]);
      applyState(s);
      setEvents((prev) => (ev.length >= prev.length ? ev : prev));
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [applyState]);

  useEffect(() => {
    refresh();
    const poll = window.setInterval(() => {
      api
        .monitoringState()
        .then((s) => applyState(s))
        .catch(() => undefined);
    }, 2000);
    let alive = true;
    let un: (() => void) | null = null;
    onMonitorEvent((ev) => {
      if (!alive) return;
      setEvents((prev) => (prev.some((p) => p.id === ev.id) ? prev : [...prev, ev].slice(-500)));
    }).then((fn) => {
      if (alive) un = fn;
      else fn();
    });
    return () => {
      alive = false;
      window.clearInterval(poll);
      if (un) un();
    };
  }, [refresh, applyState]);

  const start = async () => {
    setBusy(true);
    setError("");
    try {
      const s = await api.monitoringStart({ watchedDirs: customDirs, intervalMs: intervalSec * 1000 });
      applyState(s);
      setEvents(await api.monitoringEvents());
      app.toast("Live monitoring started.", "ok");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const stop = async () => {
    setBusy(true);
    try {
      applyState(await api.monitoringStop());
      app.toast("Live monitoring stopped.", "info");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const pause = async (paused: boolean) => {
    try {
      applyState(await api.monitoringPause(paused));
    } catch (e) {
      setError(errorMessage(e));
    }
  };
  const clear = async () => {
    try {
      applyState(await api.monitoringClearEvents());
      setEvents([]);
    } catch (e) {
      setError(errorMessage(e));
    }
  };
  const addFolder = async () => {
    try {
      const picked = await open({ directory: true, multiple: true, title: "Select folders to watch" });
      if (!picked) return;
      const list = Array.isArray(picked) ? picked : [picked];
      setCustomDirs((d) => Array.from(new Set([...d, ...list])));
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const running = state?.running ?? false;
  const paused = state?.paused ?? false;
  const ordered = [...events].reverse();

  return (
    <div>
      <PageHeader
        title="Live Monitoring"
        subtitle="Event-driven monitoring of new processes, executable file changes, driver services and security settings. It stays visible and can be paused or stopped at any time."
        actions={
          running ? (
            <>
              <button type="button" className="btn" onClick={() => pause(!paused)} disabled={busy}>
                {paused ? <Play size={13} /> : <Pause size={13} />} {paused ? "Resume" : "Pause"}
              </button>
              <button type="button" className="btn btn-danger" onClick={stop} disabled={busy}>
                <Square size={12} /> Stop
              </button>
            </>
          ) : (
            <button type="button" className="btn btn-primary" onClick={start} disabled={busy}>
              <Radar size={14} /> Start monitoring
            </button>
          )
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="mb-4 grid grid-cols-12 gap-4">
        <Card className="col-span-12 p-4 lg:col-span-7">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <div className="flex items-center gap-2">
              <span className={`inline-block h-2 w-2 rounded-full ${running ? (paused ? "bg-sev-warn" : "live-dot bg-sev-ok") : "bg-[var(--faint)]"}`} />
              <span className="text-[13px] font-medium">{running ? (paused ? "Paused" : "Monitoring") : "Stopped"}</span>
            </div>
            <div className="text-[12px] text-muted">Interval: {(state?.intervalMs ?? 3000) / 1000}s</div>
            <div className="text-[12px] text-muted">Snapshots: {state?.processSnapshots ?? 0}</div>
            <div className="text-[12px] text-muted">Events: {state?.eventsTotal ?? 0}</div>
            <div className="text-[12px] text-muted">Findings: {state?.findingsTotal ?? 0}</div>
          </div>
          {state?.lastError ? <div className="mt-2 text-[11.5px] text-[#e9c27a]">{state.lastError}</div> : null}
          <div className="divider my-3" />
          <SectionTitle>Watched folders</SectionTitle>
          {running && state && state.watchedDirs.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {state.watchedDirs.map((d) => (
                <span key={d} className="code !text-[10.5px]">
                  {d}
                </span>
              ))}
            </div>
          ) : (
            <p className="text-[12px] leading-relaxed text-muted">When no folder is chosen, monitoring watches installed game folders (recursive) and your Temp folder (top level). New executables and scripts in watched folders are examined read-only.</p>
          )}
        </Card>

        <Card className="col-span-12 p-4 lg:col-span-5">
          <SectionTitle>Settings for the next start</SectionTitle>
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-[12px] text-muted">Snapshot interval</label>
            <select className="field !w-auto !py-1.5" value={intervalSec} onChange={(e) => setIntervalSec(Number(e.target.value))} disabled={running}>
              {[1, 2, 3, 5, 10, 30].map((s) => (
                <option key={s} value={s}>
                  {s} s
                </option>
              ))}
            </select>
            <button type="button" className="btn btn-sm" onClick={addFolder} disabled={running}>
              <FolderPlus size={12} /> Add folder
            </button>
          </div>
          {customDirs.length > 0 ? (
            <div className="mt-2.5 flex flex-col gap-1">
              {customDirs.map((d) => (
                <div key={d} className="flex items-center gap-2 rounded-lg border border-[var(--line)] px-2.5 py-1.5">
                  <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-soft">{d}</span>
                  <button type="button" className="btn btn-sm btn-quiet" onClick={() => setCustomDirs(customDirs.filter((x) => x !== d))} disabled={running} aria-label="Remove folder">
                    <X size={12} />
                  </button>
                </div>
              ))}
            </div>
          ) : null}
          <p className="mt-2 text-[11px] leading-relaxed text-faint">Changes to folder choices and interval apply the next time monitoring starts.</p>
        </Card>
      </div>

      <InfoNote>
        What is monitored: new and ended processes (name, path, signature, user-writable location, IOC hash check), executable and script file activity in watched folders, registered / started / stopped driver services, and changes to security settings such as test signing, HVCI, VBS and the vulnerable driver blocklist. While paused, events are not evaluated; the snapshot baseline is not advanced, so changes that happened during the pause are reported when you resume. Events are kept in memory only (last 500) and are cleared when the app closes.
      </InfoNote>

      <Card className="mt-4 overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3">
          <div className="flex items-center gap-2 text-[13px] font-medium">
            <Activity size={14} className="text-muted" /> Event timeline <span className="text-muted">({events.length})</span>
          </div>
          <button type="button" className="btn btn-sm btn-quiet" onClick={clear} disabled={events.length === 0}>
            <Eraser size={12} /> Clear timeline
          </button>
        </div>
        <div className="divider" />
        {ordered.length === 0 ? (
          <EmptyState icon={<Radar size={18} />} title={running ? "Listening for events…" : "Monitoring is not running"}>
            {running ? "Start a game, copy an executable into a watched folder or change a security setting to see events here." : "Start monitoring to see a live timeline of processes, file changes, driver services and security settings."}
          </EmptyState>
        ) : (
          <div className="scroll max-h-[460px] overflow-y-auto">
            <table className="tbl">
              <thead>
                <tr>
                  <th className="w-[86px]">Time</th>
                  <th className="w-[130px]">Type</th>
                  <th>Event</th>
                </tr>
              </thead>
              <tbody>
                {ordered.map((ev) => (
                  <tr key={ev.id} className={ev.finding ? "clickable" : ""} onClick={() => ev.finding && app.openFinding(ev.finding)}>
                    <td className="font-mono text-[11.5px] text-muted">{formatClock(ev.timestamp)}</td>
                    <td>
                      <div className="flex flex-col items-start gap-1">
                        <SeverityBadge severity={ev.severity} />
                        <span className="text-[10.5px] text-faint">{KIND_LABEL[ev.kind] ?? ev.kind}</span>
                      </div>
                    </td>
                    <td>
                      <div className="text-[12.5px] text-[var(--text)]">{ev.summary}</div>
                      <div className="mt-0.5 break-all font-mono text-[11px] text-muted">{ev.detail}</div>
                      {ev.finding ? <div className="mt-1 text-[10.5px] text-faint">Click to open in Investigation Center</div> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
