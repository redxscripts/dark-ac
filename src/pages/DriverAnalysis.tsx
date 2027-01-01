import { useCallback, useEffect, useMemo, useState } from "react";
import { HardDrive, RefreshCw, Search, X } from "lucide-react";
import type { DriverInfo } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { useApp } from "../context";
import { Card, EmptyState, ErrorBanner, InfoNote, KV, PageHeader, SectionTitle, Seg, Spinner, StatCard } from "../components/ui";
import { CopyButton, SigChip } from "../components/bits";

type DriverFilter = "all" | "running" | "vulnerable" | "invalid" | "user_writable";

export default function DriverAnalysis() {
  const app = useApp();
  const [drivers, setDrivers] = useState<DriverInfo[] | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState<DriverFilter>("all");
  const [text, setText] = useState("");
  const [selected, setSelected] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setDrivers(await api.listDrivers());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const counts = useMemo(() => {
    const list = drivers ?? [];
    return {
      all: list.length,
      running: list.filter((d) => d.running).length,
      vulnerable: list.filter((d) => d.vulnerableKnown).length,
      invalid: list.filter((d) => d.signature?.status === "invalid").length,
      userWritable: list.filter((d) => d.inUserWritableLocation).length,
    };
  }, [drivers]);

  const visible = useMemo(() => {
    const q = text.trim().toLowerCase();
    return (drivers ?? []).filter((d) => {
      if (filter === "running" && !d.running) return false;
      if (filter === "vulnerable" && !d.vulnerableKnown) return false;
      if (filter === "invalid" && d.signature?.status !== "invalid") return false;
      if (filter === "user_writable" && !d.inUserWritableLocation) return false;
      if (!q) return true;
      return d.serviceName.toLowerCase().includes(q) || d.displayName.toLowerCase().includes(q) || d.imagePath.toLowerCase().includes(q) || (d.resolvedPath ?? "").toLowerCase().includes(q);
    });
  }, [drivers, filter, text]);

  const current = drivers?.find((d) => d.serviceName === selected) ?? null;

  return (
    <div>
      <PageHeader
        title="Driver Analysis"
        subtitle="Kernel and file system drivers registered under HKLM\\SYSTEM\\CurrentControlSet\\Services, with image resolution, running state, offline signature verification, user-writable locations and the known-vulnerable driver list."
        actions={
          <button type="button" className="btn" onClick={load} disabled={loading}>
            <RefreshCw size={13} className={loading ? "spin" : ""} /> Refresh
          </button>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!drivers ? (
        <Spinner label="Enumerating drivers and verifying signatures…" />
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
            <StatCard label="Driver services" value={counts.all} hint="Kernel and file system drivers" />
            <StatCard label="Running" value={counts.running} />
            <StatCard label="Known vulnerable" value={counts.vulnerable} tone={counts.vulnerable > 0 ? "#F5B544" : undefined} hint="Matches the built-in vulnerable driver list by file name" />
            <StatCard label="Invalid signature" value={counts.invalid} tone={counts.invalid > 0 ? "#FF5D6C" : undefined} hint="Embedded signature present but did not verify" />
            <StatCard label="User-writable image" value={counts.userWritable} tone={counts.userWritable > 0 ? "#F5B544" : undefined} hint="Image file sits in a folder a standard user can write to" />
          </div>

          <div className="mb-3 flex flex-wrap items-center gap-2">
            <Seg
              value={filter}
              onChange={setFilter}
              options={[
                { value: "all", label: `All ${counts.all}` },
                { value: "running", label: `Running ${counts.running}` },
                { value: "vulnerable", label: `Vulnerable ${counts.vulnerable}` },
                { value: "invalid", label: `Invalid ${counts.invalid}` },
                { value: "user_writable", label: `User-writable ${counts.userWritable}` },
              ]}
            />
            <div className="relative min-w-[200px] flex-1">
              <Search size={13} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
              <input className="field !py-1.5 pl-8" placeholder="Filter by service, display name or image path…" value={text} onChange={(e) => setText(e.target.value)} />
            </div>
          </div>

          <Card className="overflow-hidden">
            {visible.length === 0 ? (
              <EmptyState icon={<HardDrive size={18} />} title="No drivers match the filter" />
            ) : (
              <div className="scroll max-h-[430px] overflow-auto">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>Service</th>
                      <th>Type</th>
                      <th>Start</th>
                      <th className="w-[74px]">State</th>
                      <th>Image</th>
                      <th className="w-[104px]">Signature</th>
                      <th className="w-[86px]">Flags</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((d) => (
                      <tr key={d.serviceName} className={`clickable ${selected === d.serviceName ? "selected" : ""}`} onClick={() => setSelected(selected === d.serviceName ? null : d.serviceName)}>
                        <td>
                          <div className="text-[var(--text)]">{d.serviceName}</div>
                          <div className="text-[11px] text-faint">{d.displayName}</div>
                        </td>
                        <td className="whitespace-nowrap text-[11.5px]">{d.driverType}</td>
                        <td className="whitespace-nowrap text-[11.5px]">{d.startType}</td>
                        <td>{d.running ? <span className="badge badge-ok">running</span> : <span className="badge badge-neutral">stopped</span>}</td>
                        <td className="max-w-[300px] truncate font-mono text-[11px] text-muted" title={d.resolvedPath ?? d.imagePath}>
                          {d.resolvedPath ?? d.imagePath}
                        </td>
                        <td>
                          <SigChip sig={d.signature} />
                        </td>
                        <td>
                          <div className="flex flex-col items-start gap-1">
                            {d.vulnerableKnown ? <span className="badge badge-warn">vulnerable</span> : null}
                            {!d.fileExists ? <span className="badge badge-neutral">no file</span> : null}
                            {d.inUserWritableLocation ? <span className="badge badge-warn">user-writable</span> : null}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          {current ? (
            <Card className="mt-4 p-5">
              <div className="mb-3 flex items-start justify-between gap-3">
                <div>
                  <SectionTitle>Driver detail</SectionTitle>
                  <h3 className="text-[16px] font-semibold tracking-[-0.01em]">{current.displayName}</h3>
                  <div className="mt-0.5 font-mono text-[11.5px] text-muted">{current.serviceName}</div>
                </div>
                <button type="button" className="btn btn-sm btn-quiet" onClick={() => setSelected(null)} aria-label="Close detail">
                  <X size={14} />
                </button>
              </div>
              {current.vulnerabilityNote ? <InfoNote tone="warn">Known vulnerable driver match — {current.vulnerabilityNote}. A known vulnerable driver is not proof of cheating by itself: it is a signed driver with a known weakness that cheats sometimes abuse. Check whether the driver belongs to installed hardware or software.</InfoNote> : null}
              <div className="mt-3">
                <KV
                  rows={[
                    ["Service name", current.serviceName],
                    ["Display name", current.displayName],
                    ["Driver type", current.driverType],
                    ["Start type", current.startType],
                    ["Running", current.running ? "yes" : "no"],
                    ["Image path (registry)", <code className="code">{current.imagePath}</code>],
                    [
                      "Resolved file",
                      current.resolvedPath ? (
                        <span className="flex flex-wrap items-center gap-1.5">
                          <code className="code">{current.resolvedPath}</code>
                          <CopyButton text={current.resolvedPath} compact />
                          {current.fileExists ? (
                            <button type="button" className="btn btn-sm btn-quiet" onClick={() => app.inspectFileAt(current.resolvedPath as string)}>
                              Inspect file
                            </button>
                          ) : null}
                        </span>
                      ) : (
                        "could not be resolved"
                      ),
                    ],
                    ["File exists on disk", current.fileExists ? "yes" : "no (service definition remains without a file)"],
                    ["Embedded signature", <SigChip sig={current.signature} />],
                    ["Signature note", current.signature?.note ?? "not checked (file missing)"],
                    ["Known vulnerable driver", current.vulnerableKnown ? current.vulnerabilityNote ?? "yes" : "no match in the built-in list"],
                    ["User-writable image location", current.inUserWritableLocation ? "yes" : "no"],
                    ["SHA-256", current.sha256 ?? "not computed for this listing"],
                  ]}
                />
              </div>
            </Card>
          ) : null}

          <div className="mt-4">
            <InfoNote>
              The known-vulnerable list is a built-in heuristic list of driver file names (for example vulnerable hardware utility drivers). It produces Warnings only, never Detections. A warning-grade or detection-grade result for a driver requires an imported rule pack with recorded provenance. Driver files are never loaded, unloaded, stopped or modified.
            </InfoNote>
          </div>
        </>
      )}
    </div>
  );
}
