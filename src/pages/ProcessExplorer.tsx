import { useCallback, useEffect, useMemo, useState } from "react";
import { Cpu, RefreshCw, Search, X } from "lucide-react";
import type { ModuleInfo, ProcessInfo } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { formatBytes, formatDateTime, shortenHash } from "../lib/format";
import { filterProcesses, type ProcessFilter } from "../lib/filters";
import { useApp } from "../context";
import { Card, EmptyState, ErrorBanner, KV, PageHeader, SectionTitle, Seg, Spinner } from "../components/ui";
import { CopyButton, SigChip } from "../components/bits";

export default function ProcessExplorer() {
  const app = useApp();
  const [procs, setProcs] = useState<ProcessInfo[] | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState<ProcessFilter>("all");
  const [text, setText] = useState("");
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  // Loaded modules are fetched on demand per selected process (the process
  // snapshot itself does not enumerate modules for every running process).
  const [modulesByPid, setModulesByPid] = useState<Record<number, { loading: boolean; modules: ModuleInfo[]; error: string }>>({});

  useEffect(() => {
    if (selectedPid === null) return;
    let cancelled = false;
    const pid = selectedPid;
    setModulesByPid((prev) => ({ ...prev, [pid]: { loading: true, modules: prev[pid]?.modules ?? [], error: "" } }));
    api
      .listProcessModules(pid)
      .then((modules) => {
        if (!cancelled) setModulesByPid((prev) => ({ ...prev, [pid]: { loading: false, modules, error: "" } }));
      })
      .catch((e) => {
        if (!cancelled) setModulesByPid((prev) => ({ ...prev, [pid]: { loading: false, modules: [], error: errorMessage(e) } }));
      });
    return () => {
      cancelled = true;
    };
  }, [selectedPid]);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setProcs(await api.listProcesses());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const visible = useMemo(() => filterProcesses(procs ?? [], filter, text), [procs, filter, text]);
  const selected = procs?.find((p) => p.pid === selectedPid) ?? null;
  const selectedModules = selected ? modulesByPid[selected.pid] : undefined;
  const moduleList = selectedModules?.modules ?? [];
  const moduleError = selectedModules?.error ?? "";
  const modulesLoading = selectedModules?.loading ?? false;
  const counts = useMemo(() => {
    const list = procs ?? [];
    return {
      all: list.length,
      user: list.filter((p) => p.inUserWritableLocation).length,
      unsigned: list.filter((p) => p.signature?.status === "unsigned" || p.signature === null).length,
      invalid: list.filter((p) => p.signature?.status === "invalid").length,
    };
  }, [procs]);

  return (
    <div>
      <PageHeader
        title="Process Explorer"
        subtitle="Every running process with image path, parent PID, embedded signature status, SHA-256 and loaded modules. Expand a process to review its modules. Nothing is terminated, suspended or modified."
        actions={
          <button type="button" className="btn" onClick={load} disabled={loading}>
            <RefreshCw size={13} className={loading ? "spin" : ""} /> Refresh
          </button>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!procs ? (
        <Spinner label="Enumerating processes and verifying signatures…" />
      ) : (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <Seg
              value={filter}
              onChange={setFilter}
              options={[
                { value: "all", label: `All ${counts.all}` },
                { value: "user_writable", label: `User-writable ${counts.user}` },
                { value: "unsigned", label: `Unsigned ${counts.unsigned}` },
                { value: "invalid_sig", label: `Invalid signature ${counts.invalid}` },
              ]}
            />
            <div className="relative min-w-[200px] flex-1">
              <Search size={13} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
              <input className="field !py-1.5 pl-8" placeholder="Filter by name, PID or path…" value={text} onChange={(e) => setText(e.target.value)} />
            </div>
          </div>

          <Card className="overflow-hidden">
            {visible.length === 0 ? (
              <EmptyState icon={<Cpu size={18} />} title="No processes match the filter" />
            ) : (
              <div className="scroll max-h-[430px] overflow-auto">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th className="w-[70px]">PID</th>
                      <th>Name</th>
                      <th>Image path</th>
                      <th className="w-[110px]">Signature</th>
                      <th className="w-[92px]">Modules</th>
                      <th className="w-[140px]">Started</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.slice(0, 400).map((p) => (
                      <tr key={p.pid} className={`clickable ${selectedPid === p.pid ? "selected" : ""}`} onClick={() => setSelectedPid(p.pid === selectedPid ? null : p.pid)}>
                        <td className="font-mono text-[11.5px]">{p.pid}</td>
                        <td>
                          <span className="text-[var(--text)]">{p.name}</span>
                          {p.inUserWritableLocation ? <span className="badge badge-warn ml-2 !px-1.5 !py-0 !text-[9px]">user-writable</span> : null}
                        </td>
                        <td className="max-w-[360px] truncate font-mono text-[11px] text-muted" title={p.path ?? ""}>
                          {p.path ?? "path unavailable"}
                        </td>
                        <td>
                          <SigChip sig={p.signature} />
                        </td>
                        <td>
                          {(() => {
                            const m = modulesByPid[p.pid];
                            if (!m) return <span className="text-[11px] text-faint">—</span>;
                            if (m.loading) return <span className="text-[11px] text-faint">…</span>;
                            if (m.error) return <span className="text-[11px] text-faint">unavailable</span>;
                            return `${m.modules.length}`;
                          })()}
                        </td>
                        <td className="text-[11.5px]">{formatDateTime(p.startTime)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {visible.length > 400 ? <div className="border-t border-[var(--line)] px-4 py-2 text-[11px] text-faint">Showing the first 400 processes of {visible.length}. Use the filter to narrow the list.</div> : null}
          </Card>

          {selected ? (
            <Card className="mt-4 p-5">
              <div className="mb-3 flex items-start justify-between gap-3">
                <div>
                  <SectionTitle>Process detail · PID {selected.pid}</SectionTitle>
                  <h3 className="text-[16px] font-semibold tracking-[-0.01em]">{selected.name}</h3>
                </div>
                <button type="button" className="btn btn-sm btn-quiet" onClick={() => setSelectedPid(null)} aria-label="Close detail">
                  <X size={14} />
                </button>
              </div>
              <KV
                rows={[
                  [
                    "Image path",
                    selected.path ? (
                      <span className="flex flex-wrap items-center gap-1.5">
                        <code className="code">{selected.path}</code>
                        <CopyButton text={selected.path} compact />
                        <button type="button" className="btn btn-sm btn-quiet" onClick={() => app.inspectFileAt(selected.path as string)}>
                          Inspect file
                        </button>
                      </span>
                    ) : (
                      "unavailable (protected or access denied)"
                    ),
                  ],
                  ["Parent PID", String(selected.parentPid)],
                  ["Started", formatDateTime(selected.startTime)],
                  ["Embedded signature", <SigChip sig={selected.signature} />],
                  ["Signature note", selected.signature?.note ?? "not checked (no image path or not an executable)"],
                  ["User-writable location", selected.inUserWritableLocation ? "yes — image lives in a folder a standard user can write to" : "no"],
                  ["SHA-256", selected.sha256 ? <code className="code">{selected.sha256}</code> : "not computed"],
                  ["Command line", selected.commandLine ? <code className="code">{selected.commandLine}</code> : "not available (requires debug privilege or detailed process information access)"],
                  ["Remote endpoints", selected.remoteEndpoints.length > 0 ? selected.remoteEndpoints.join(", ") : "none mapped to this PID"],
                ]}
              />

              <div className="divider my-4" />
              <SectionTitle right={<span className="text-[11px] text-faint">{modulesLoading ? "loading modules…" : moduleError ? "module list unavailable" : `${moduleList.length} loaded modules`}</span>}>Loaded modules</SectionTitle>
              {modulesLoading && moduleList.length === 0 ? (
                <p className="text-[12px] text-muted">Enumerating loaded modules…</p>
              ) : moduleError ? (
                <p className="text-[12px] text-muted">Module enumeration failed: {moduleError}. This is common for protected processes and anti-cheat protected games; it is missing evidence, not a negative result.</p>
              ) : moduleList.length === 0 ? (
                <p className="text-[12px] text-muted">No modules were returned.</p>
              ) : (
                <div className="scroll max-h-[280px] overflow-auto rounded-xl border border-[var(--line)]">
                  <table className="tbl">
                    <thead>
                      <tr>
                        <th>Module</th>
                        <th>Path</th>
                        <th className="w-[88px]">Size</th>
                        <th className="w-[104px]">Signature</th>
                        <th className="w-[92px]">Location</th>
                      </tr>
                    </thead>
                    <tbody>
                      {moduleList.slice(0, 300).map((m, i) => (
                        <tr key={`${m.path}-${i}`}>
                          <td className="whitespace-nowrap text-[var(--text)]">{m.name}</td>
                          <td className="max-w-[360px] truncate font-mono text-[11px] text-muted" title={m.path}>
                            {m.path}
                          </td>
                          <td className="whitespace-nowrap text-[11.5px]">{formatBytes(m.size)}</td>
                          <td>
                            <SigChip sig={m.signature} />
                          </td>
                          <td>{m.inUserWritableLocation ? <span className="badge badge-warn">user-writable</span> : <span className="text-[11px] text-faint">system</span>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {moduleList.length > 300 ? <div className="mt-1.5 text-[11px] text-faint">Showing the first 300 of {moduleList.length} modules. Third-party modules with a valid signature or in a user-writable folder are listed first.</div> : null}
              <p className="mt-3 text-[11px] leading-relaxed text-faint">
                Signature checks verify the embedded Authenticode signature offline; catalog signatures and certificate revocation are not checked. Unsigned or unknown modules are common for game mods, overlays and development tools. Short hash {shortenHash(selected.sha256)}.
              </p>
            </Card>
          ) : null}
        </>
      )}
    </div>
  );
}
