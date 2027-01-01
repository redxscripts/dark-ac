import { useEffect, useState, type ReactNode } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Check, Copy, FolderOpen, PlusCircle, X } from "lucide-react";
import type { Finding } from "../lib/types";
import { categoryLabel, confidenceLabel, copyToClipboard, formatDateTime, severityLabel } from "../lib/format";
import { api, errorMessage } from "../lib/api";
import { useApp } from "../context";
import { CopyButton, SeverityBadge } from "./ui";

const TIME_KINDS = new Set(["time", "event_log", "prefetch", "bam", "usn", "signature", "file"]);

export function InvestigationDrawer({ finding, onClose }: { finding: Finding | null; onClose: () => void }) {
  const app = useApp();
  const [allowBusy, setAllowBusy] = useState<string | null>(null);
  const [allowed, setAllowed] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setAllowed({});
    setAllowBusy(null);
  }, [finding?.id]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const addAllow = async (kind: string, value: string) => {
    setAllowBusy(kind);
    try {
      await api.addAllowlist(kind, value, "Added from the Investigation Center for a confirmed false positive");
      setAllowed((a) => ({ ...a, [kind]: true }));
      app.toast(`Allowlist entry saved (${kind}). Future scans will downgrade matching findings transparently.`, "ok");
    } catch (e) {
      app.toast(errorMessage(e), "error");
    } finally {
      setAllowBusy(null);
    }
  };

  const f = finding;
  const timeline = f
    ? [
        ...(f.firstSeen ? [{ label: "First seen", value: f.firstSeen, source: "artifact timestamp" }] : []),
        ...f.evidence.filter((e) => TIME_KINDS.has(e.kind)),
        ...(f.lastSeen ? [{ label: "Last seen", value: f.lastSeen, source: "artifact timestamp" }] : []),
      ]
    : [];

  return (
    <AnimatePresence>
      {f ? (
        <>
          <motion.div className="fixed inset-0 z-40 bg-black/50 backdrop-blur-[2px]" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: app.animations ? 0.18 : 0 }} onClick={onClose} />
          <motion.aside
            className="glass fixed right-0 top-0 z-50 flex h-full w-[560px] max-w-[94vw] flex-col rounded-l-3xl border-l shadow-2xl"
            initial={{ x: 40, opacity: 0 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: 40, opacity: 0 }}
            transition={{ duration: app.animations ? 0.24 : 0, ease: [0.22, 1, 0.36, 1] }}
            role="dialog"
            aria-label="Investigation Center"
          >
            <div className="flex items-start justify-between gap-3 border-b border-[var(--line)] px-5 py-4">
              <div className="min-w-0">
                <div className="text-[10px] font-semibold uppercase tracking-[0.12em] text-faint">Investigation Center</div>
                <div className="mt-1.5 flex items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <span className="chip">{f.confidence} confidence</span>
                </div>
                <h2 className="mt-2 break-words text-[17px] font-semibold leading-snug tracking-[-0.01em]">{f.name}</h2>
                <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] text-muted">
                  <span>{categoryLabel(f.category)}</span>
                  {f.ruleId ? <span className="code !text-[10.5px]">{f.ruleId}</span> : null}
                  {f.game ? <span>· game {f.game}</span> : null}
                </div>
              </div>
              <button className="btn btn-sm btn-quiet" onClick={onClose} aria-label="Close investigation panel">
                <X size={16} />
              </button>
            </div>

            <div className="scroll flex-1 overflow-y-auto px-5 py-4">
              {f.description ? <p className="mb-3 text-[12.5px] leading-relaxed text-soft">{f.description}</p> : null}

              <Section title="Why it was flagged">
                <p className="text-[12.5px] leading-relaxed text-soft">{f.whyFlagged || "—"}</p>
              </Section>
              <Section title={`Severity explanation (${severityLabel(f.severity)})`}>
                <p className="text-[12.5px] leading-relaxed text-soft">{f.explanation || "—"}</p>
              </Section>

              <Section title="Identity">
                <dl className="grid grid-cols-[128px_1fr] gap-x-3 gap-y-1.5 text-[12px]">
                  <Row k="Finding ID" v={<span className="font-mono text-[11px] break-all">{f.id}</span>} />
                  <Row k="Rule ID" v={<span className="font-mono text-[11px]">{f.ruleId ?? "—"}</span>} />
                  <Row k="Confidence" v={confidenceLabel(f.confidence)} />
                  <Row k="Evidence source" v={f.evidenceSource || "see evidence table"} />
                  {f.filePath ? (
                    <Row
                      k="File path"
                      v={
                        <span className="flex items-start gap-1.5">
                          <code className="code flex-1">{f.filePath}</code>
                          <CopyButton text={f.filePath} compact />
                        </span>
                      }
                    />
                  ) : null}
                  {f.processName ? (
                    <Row k="Process" v={`${f.processName}${f.processId ? ` (PID ${f.processId})` : ""}`} />
                  ) : f.processId ? (
                    <Row k="Process" v={`PID ${f.processId}`} />
                  ) : null}
                  {f.sha256 ? (
                    <Row
                      k="SHA-256"
                      v={
                        <span className="flex items-start gap-1.5">
                          <code className="code flex-1">{f.sha256}</code>
                          <CopyButton text={f.sha256} compact />
                        </span>
                      }
                    />
                  ) : null}
                  <Row k="First seen" v={formatDateTime(f.firstSeen)} />
                  <Row k="Last seen" v={formatDateTime(f.lastSeen)} />
                </dl>
              </Section>

              <Section title={`Evidence (${f.evidence.length})`}>
                {f.evidence.length === 0 ? (
                  <p className="text-[12px] text-muted">No structured evidence was attached to this finding.</p>
                ) : (
                  <div className="overflow-hidden rounded-xl border border-[var(--line)]">
                    <table className="tbl">
                      <thead>
                        <tr>
                          <th>Label</th>
                          <th>Value</th>
                          <th>Source</th>
                        </tr>
                      </thead>
                      <tbody>
                        {f.evidence.map((e, i) => (
                          <tr key={i}>
                            <td className="whitespace-nowrap">
                              <span className="chip mr-1.5 !py-0 text-[10px]">{e.kind}</span>
                              {e.label}
                            </td>
                            <td className="break-all font-mono text-[11.5px] text-soft">{e.value}</td>
                            <td className="break-all text-[11px] text-muted">{e.source}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Section>

              {timeline.length > 0 ? (
                <Section title="Timeline">
                  <ol className="relative ml-1.5 border-l border-[var(--line-strong)] pl-4">
                    {timeline.map((t, i) => (
                      <li key={i} className="relative mb-2.5 last:mb-0">
                        <span className="absolute -left-[21px] top-[5px] h-2 w-2 rounded-full border border-[var(--bg)] bg-[var(--accent)]" />
                        <div className="text-[11px] uppercase tracking-[0.06em] text-faint">{t.label}</div>
                        <div className="break-all font-mono text-[11.5px] text-soft">{t.value}</div>
                        <div className="text-[11px] text-muted">{t.source}</div>
                      </li>
                    ))}
                  </ol>
                </Section>
              ) : null}

              {f.relatedFindings.length > 0 ? (
                <Section title="Related findings">
                  <div className="flex flex-wrap gap-1.5">
                    {f.relatedFindings.map((r) => (
                      <span key={r} className="code !text-[10.5px]">
                        {r}
                      </span>
                    ))}
                  </div>
                </Section>
              ) : null}

              <Section title="Recommended next step">
                <p className="text-[12.5px] leading-relaxed text-soft">{f.recommendation || "—"}</p>
              </Section>
              <Section title="Limitations">
                <p className="text-[12.5px] leading-relaxed text-muted">{f.limitations || "—"}</p>
              </Section>

              {f.tags.length > 0 ? (
                <div className="mb-4 flex flex-wrap gap-1.5">
                  {f.tags.map((t) => (
                    <span key={t} className="chip">
                      {t}
                    </span>
                  ))}
                </div>
              ) : null}

              <Section title="False-positive actions">
                <p className="mb-2 text-[12px] leading-relaxed text-muted">
                  If this is a confirmed false positive (for example OBS, a debugger or a legitimate mod), add a narrow allowlist entry. Matching findings are downgraded to Information with an "allowlisted" tag in future scans; the downgrade is always shown.
                </p>
                <div className="flex flex-wrap gap-2">
                  {f.sha256 ? (
                    <button type="button" className="btn btn-sm" disabled={allowBusy !== null || allowed.sha256} onClick={() => addAllow("sha256", f.sha256 as string)}>
                      {allowed.sha256 ? <Check size={12} /> : <PlusCircle size={12} />} Allowlist this hash
                    </button>
                  ) : null}
                  {f.filePath ? (
                    <button type="button" className="btn btn-sm" disabled={allowBusy !== null || allowed.path} onClick={() => addAllow("path", f.filePath as string)}>
                      {allowed.path ? <Check size={12} /> : <PlusCircle size={12} />} Allowlist this path
                    </button>
                  ) : null}
                  {f.processName ? (
                    <button type="button" className="btn btn-sm" disabled={allowBusy !== null || allowed.name} onClick={() => addAllow("name", f.processName as string)}>
                      {allowed.name ? <Check size={12} /> : <PlusCircle size={12} />} Allowlist this process name
                    </button>
                  ) : null}
                </div>
              </Section>
            </div>

            <div className="flex flex-wrap items-center gap-2 border-t border-[var(--line)] px-5 py-3">
              {f.filePath ? (
                <button type="button" className="btn btn-sm" onClick={() => api.revealInExplorer(f.filePath as string).catch((e) => app.toast(errorMessage(e), "error"))}>
                  <FolderOpen size={12} /> Open location
                </button>
              ) : null}
              {f.filePath ? (
                <button type="button" className="btn btn-sm" onClick={() => app.inspectFileAt(f.filePath as string)}>
                  Inspect file
                </button>
              ) : null}
              <CopyButton text={f.filePath ?? ""} label="Copy path" compact={false} />
              <button type="button" className="btn btn-sm" onClick={() => copyToClipboard(JSON.stringify(f, null, 2)).then((ok) => app.toast(ok ? "Finding JSON copied." : "Copy failed.", ok ? "ok" : "error"))}>
                <Copy size={12} /> Copy JSON
              </button>
            </div>
          </motion.aside>
        </>
      ) : null}
    </AnimatePresence>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mb-4">
      <h3 className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-[0.09em] text-muted">{title}</h3>
      {children}
    </section>
  );
}

function Row({ k, v }: { k: string; v: ReactNode }) {
  return (
    <>
      <dt className="text-muted">{k}</dt>
      <dd className="min-w-0 text-soft">{v}</dd>
    </>
  );
}
