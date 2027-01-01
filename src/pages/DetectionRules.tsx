import { useCallback, useEffect, useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { BookLock, ChevronDown, ChevronRight, ExternalLink, FilePlus2, Layers, RefreshCw, Search, Trash2 } from "lucide-react";
import type { CatalogueFamily, CatalogueItem, CoverageCounts, CoverageStatus, DetectionCatalogue, RuleInfo, RulePackInfo } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { categoryLabel, confidenceLabel, formatDateTime } from "../lib/format";
import { useApp } from "../context";
import { Card, EmptyState, ErrorBanner, InfoNote, PageHeader, SectionTitle, Seg, SeverityBadge, Spinner, StatCard, ToneDot } from "../components/ui";

const KIND_LABEL: Record<string, string> = {
  heuristic: "Heuristic",
  tampering: "Tampering",
  yara_subset: "YARA subset",
  ioc_hash: "IOC hash",
  ioc_filename: "IOC name",
  precondition: "Precondition",
  info: "Information",
};

const STATUS_LABEL: Record<CoverageStatus, string> = {
  active: "Active",
  partial: "Partial",
  not_implemented: "Not implemented",
};

const STATUS_BADGE: Record<CoverageStatus, string> = {
  active: "badge-ok",
  partial: "badge-info",
  not_implemented: "badge-neutral",
};

export default function DetectionRules() {
  const app = useApp();
  const [rules, setRules] = useState<RuleInfo[] | null>(null);
  const [packs, setPacks] = useState<RulePackInfo[] | null>(null);
  const [catalogue, setCatalogue] = useState<DetectionCatalogue | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState<"rules" | "packs" | "catalogue">("rules");
  const [text, setText] = useState("");
  const [sev, setSev] = useState("all");
  const [kind, setKind] = useState("all");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [pendingRemove, setPendingRemove] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [r, p, c] = await Promise.all([api.listRules(), api.listPacks(), api.listDetectionCatalogue()]);
      setRules(r);
      setPacks(p);
      setCatalogue(c);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const kinds = useMemo(() => Array.from(new Set((rules ?? []).map((r) => r.kind))).sort(), [rules]);
  const visible = useMemo(() => {
    const q = text.trim().toLowerCase();
    return (rules ?? []).filter((r) => {
      if (sev !== "all" && r.severity !== sev) return false;
      if (kind !== "all" && r.kind !== kind) return false;
      if (!q) return true;
      return r.id.toLowerCase().includes(q) || r.name.toLowerCase().includes(q) || r.description.toLowerCase().includes(q) || r.pack.toLowerCase().includes(q) || r.category.includes(q);
    });
  }, [rules, text, sev, kind]);

  const counts = useMemo(() => {
    const list = rules ?? [];
    return { total: list.length, builtin: list.filter((r) => r.provenance === "built-in").length, detection: list.filter((r) => r.severity === "detection").length, warning: list.filter((r) => r.severity === "warning").length, info: list.filter((r) => r.severity === "information").length, pack: list.filter((r) => r.provenance !== "built-in").length };
  }, [rules]);

  const importPack = async () => {
    try {
      const picked = await open({ directory: false, multiple: false, title: "Import an IOC rule pack (JSON)", filters: [{ name: "DARK AC IOC pack", extensions: ["json"] }] });
      if (typeof picked !== "string") return;
      const info = await api.importPack(picked);
      app.toast(`Imported "${info.name}" v${info.version} — ${info.ruleCount} rules, SHA-256 ${info.sha256.slice(0, 12)}…`, "ok");
      await load();
    } catch (e) {
      app.toast(errorMessage(e), "error");
    }
  };

  const removePack = async (id: string) => {
    if (pendingRemove !== id) {
      setPendingRemove(id);
      return;
    }
    try {
      await api.removePack(id);
      setPendingRemove(null);
      app.toast("Rule pack removed. Its rules no longer run.", "ok");
      await load();
    } catch (e) {
      app.toast(errorMessage(e), "error");
    }
  };

  const jumpToRule = useCallback((ruleId: string) => {
    setText(ruleId);
    setSev("all");
    setKind("all");
    setExpanded(ruleId);
    setTab("rules");
  }, []);

  return (
    <div>
      <PageHeader
        title="Detection Rules"
        subtitle="Every rule the engine can use, with its severity, confidence, category, pack and provenance, plus the 20-family detection capability catalogue that states what is implemented and what is not. Built-in rules never contain cheat file hashes."
        actions={
          <>
            <button type="button" className="btn" onClick={load} disabled={loading}>
              <RefreshCw size={13} className={loading ? "spin" : ""} /> Refresh
            </button>
            <button type="button" className="btn btn-primary" onClick={importPack}>
              <FilePlus2 size={14} /> Import rule pack…
            </button>
          </>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!rules || !packs || !catalogue ? (
        <Spinner label="Loading rule catalog, capability catalogue and packs…" />
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
            <StatCard label="Active rules" value={counts.total} hint={`${counts.builtin} built-in · ${counts.pack} from imported packs`} />
            <StatCard label="Detection-grade" value={counts.detection} tone="#FF5D6C" hint="From imported detection-grade packs or confirmed tampering" />
            <StatCard label="Warning-grade" value={counts.warning} tone="#F5B544" hint="Indicators that need investigation" />
            <StatCard label="Information" value={counts.info} tone="#67B7FF" hint="Context recorded for reports" />
            <StatCard label="Rule packs" value={packs.length} hint={`${packs.filter((p) => !p.builtIn).length} imported by you`} />
          </div>

          <div className="mb-3">
            <Seg
              value={tab}
              onChange={setTab}
              options={[
                { value: "rules", label: `Rules ${rules.length}` },
                { value: "packs", label: `Rule packs ${packs.length}` },
                { value: "catalogue", label: `Catalogue ${catalogue.totals.items}` },
              ]}
            />
          </div>

          {tab === "rules" ? (
            <>
              <div className="mb-3 flex flex-wrap items-center gap-2">
                <div className="relative min-w-[220px] flex-1">
                  <Search size={13} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
                  <input className="field !py-1.5 pl-8" placeholder="Search rule ID, name, description, pack, category…" value={text} onChange={(e) => setText(e.target.value)} />
                </div>
                <select className="field !w-auto !py-1.5" value={sev} onChange={(e) => setSev(e.target.value)}>
                  <option value="all">All severities</option>
                  <option value="detection">Detection</option>
                  <option value="warning">Warning</option>
                  <option value="information">Information</option>
                </select>
                <select className="field !w-auto !py-1.5" value={kind} onChange={(e) => setKind(e.target.value)}>
                  <option value="all">All kinds</option>
                  {kinds.map((k) => (
                    <option key={k} value={k}>
                      {KIND_LABEL[k] ?? k}
                    </option>
                  ))}
                </select>
              </div>

              <Card className="overflow-hidden">
                {visible.length === 0 ? (
                  <EmptyState icon={<BookLock size={18} />} title="No rules match the filter" />
                ) : (
                  <div className="scroll max-h-[560px] overflow-auto">
                    <table className="tbl">
                      <thead>
                        <tr>
                          <th className="w-[210px]">Rule ID</th>
                          <th>Name</th>
                          <th>Category</th>
                          <th className="w-[96px]">Severity</th>
                          <th className="w-[88px]">Confidence</th>
                          <th className="w-[100px]">Kind</th>
                          <th>Pack</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visible.map((r) => {
                          const isOpen = expanded === r.id;
                          return (
                            <FragmentRow
                              key={r.id}
                              rule={r}
                              open={isOpen}
                              onToggle={() => setExpanded(isOpen ? null : r.id)}
                            />
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
              <p className="mt-2 text-[11px] text-faint">Showing {visible.length} of {rules.length} rules. Click a rule to read its description, recommendation and limitations.</p>
            </>
          ) : tab === "packs" ? (
            <div className="flex flex-col gap-3">
              {packs.map((p) => (
                <Card key={p.id} className="p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-[15px] font-semibold tracking-[-0.01em]">{p.name}</h3>
                        <span className="chip">v{p.version}</span>
                        <span className={`badge ${p.builtIn ? "badge-info" : "badge-ok"}`}>{p.builtIn ? "Built-in" : "Imported"}</span>
                        <span className="chip">{p.ruleCount} rules</span>
                      </div>
                      <div className="mt-1.5 grid gap-x-3 gap-y-1 text-[12px] text-muted md:grid-cols-[120px_1fr]">
                        <span>Author</span>
                        <span className="text-soft">{p.author || "—"}</span>
                        <span>Provenance</span>
                        <span className="break-all text-soft">{p.provenance || "—"}</span>
                        <span>Fingerprint</span>
                        <span className="break-all font-mono text-[11px] text-soft">{p.sha256 || "not applicable (compiled into the application)"}</span>
                        {p.path ? (
                          <>
                            <span>Source file</span>
                            <span className="break-all font-mono text-[11px] text-soft">{p.path}</span>
                          </>
                        ) : null}
                        {p.loadedAt ? (
                          <>
                            <span>Imported</span>
                            <span className="text-soft">{formatDateTime(p.loadedAt)}</span>
                          </>
                        ) : null}
                      </div>
                      {p.notes ? <p className="mt-2 text-[12px] leading-relaxed text-muted">{p.notes}</p> : null}
                    </div>
                    {!p.builtIn ? (
                      <button type="button" className={`btn btn-sm ${pendingRemove === p.id ? "btn-danger" : ""}`} onClick={() => removePack(p.id)} onBlur={() => setPendingRemove((cur) => (cur === p.id ? null : cur))}>
                        <Trash2 size={12} /> {pendingRemove === p.id ? "Click again to remove" : "Remove pack"}
                      </button>
                    ) : null}
                  </div>
                </Card>
              ))}

              <Card className="p-5">
                <SectionTitle>IOC pack format (schema darkac.ioc-pack.v1)</SectionTitle>
                <pre className="scroll overflow-x-auto rounded-xl border border-[var(--line)] bg-black/30 p-4 font-mono text-[11.5px] leading-relaxed text-soft">{`{
  "schema": "darkac.ioc-pack.v1",
  "name": "Example community pack",
  "version": "1.0.0",
  "author": "Your name or team",
  "provenance": "Where this pack comes from (URL, repository, vendor advisory, or user-authored)",
  "description": "What the pack covers and how it was validated",
  "rules": [
    {
      "id": "PACK-001",
      "name": "Rule name",
      "description": "What this rule means",
      "severity": "warning",              // "warning" or "detection" (information is not allowed)
      "confidence": "medium",             // low | medium | high | confirmed
      "category": "cheat_loader",
      "hashesSha256": ["<64 lowercase hex characters>"],
      "fileNames": ["exact_file_name.exe"],
      "pathContains": ["\\\\FiveM\\\\plugins\\\\"],
      "yara": "rule example { strings: $a = \\"text\\" nocase wide $b = { 4D 5A ?? ?? } condition: any of them }",
      "recommendation": "What the investigator should do next",
      "limitations": "Known false positives or limits of this rule"
    }
  ]
}`}</pre>
                <ul className="mt-3 list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-muted">
                  <li>Packs are validated on import: schema string, unique rule IDs, at least one matcher per rule, valid hex hashes, valid category and severity/confidence values, and a non-empty provenance string.</li>
                  <li>The SHA-256 fingerprint of the pack file is recorded and shown here. Packs are stored in the local SQLite database and stay on this PC.</li>
                  <li><strong className="font-medium text-soft">Warning-grade</strong> rules produce Warnings (W-IOC-*, W-YARA-MATCH). <strong className="font-medium text-soft">Detection-grade</strong> rules produce Detections (T-HASH-IOC-MATCH, T-YARA-IOC-MATCH) only because you imported and trusted that pack.</li>
                  <li>YARA support is a documented subset: text and hex strings with wildcards, <code className="code">nocase</code>, <code className="code">wide</code>, and <code className="code">any of them</code> / <code className="code">all of them</code> / <code className="code">N of them</code>. It is not a full YARA engine; nested blocks and modules are rejected with an explicit error.</li>
                  <li>DARK AC ships with <strong className="font-medium text-soft">no cheat hashes</strong>. Community packs are optional and only as reliable as their provenance.</li>
                </ul>
              </Card>
            </div>
          ) : (
            <CataloguePanel catalogue={catalogue} onJumpToRule={jumpToRule} />
          )}
        </>
      )}

      <div className="mt-4">
        <InfoNote>Rule confidence can be raised by correlation only when findings share the same subject (file path, hash, process or game) and the evidence is genuinely independent. Correlation never turns Warnings into Detections. The Catalogue tab maps every capability to built-in rules where one exists; items shown as Not implemented are documented gaps and are never treated as clean.</InfoNote>
      </div>
    </div>
  );
}

function CoverageBar({ counts }: { counts: CoverageCounts }) {
  const total = Math.max(1, counts.total);
  const segments: { key: string; value: number; color: string; label: string }[] = [
    { key: "active", value: counts.active, color: "#5BD68A", label: "Active" },
    { key: "partial", value: counts.partial, color: "#67B7FF", label: "Partial" },
    { key: "not_implemented", value: counts.notImplemented, color: "rgba(255,255,255,0.16)", label: "Not implemented" },
  ];
  return (
    <div className="flex h-2 overflow-hidden rounded-full bg-white/[0.06]">
      {segments.map((s) =>
        s.value > 0 ? (
          <div
            key={s.key}
            style={{ width: `${(s.value / total) * 100}%`, background: s.color }}
            title={`${s.label}: ${s.value} of ${counts.total}`}
          />
        ) : null,
      )}
    </div>
  );
}

function CataloguePanel({ catalogue, onJumpToRule }: { catalogue: DetectionCatalogue; onJumpToRule: (ruleId: string) => void }) {
  const [text, setText] = useState("");
  const [family, setFamily] = useState("all");
  const [status, setStatus] = useState<"all" | CoverageStatus>("all");
  const [open, setOpen] = useState<Record<string, boolean>>({});

  const query = text.trim().toLowerCase();
  const filtering = query.length > 0 || family !== "all" || status !== "all";

  const { groups, shown } = useMemo(() => {
    let total = 0;
    const result: { family: CatalogueFamily; items: CatalogueItem[] }[] = [];
    for (const f of catalogue.families) {
      if (family !== "all" && f.id !== family) continue;
      const familyMatch = query.length > 0 && (f.id.toLowerCase().includes(query) || f.title.toLowerCase().includes(query) || f.description.toLowerCase().includes(query));
      const items = f.items.filter((it) => {
        if (status !== "all" && it.status !== status) return false;
        if (!query || familyMatch) return true;
        const hay = [it.id, it.title, it.note, ...it.ruleIds, ...it.dataSources].join(" ").toLowerCase();
        return hay.includes(query);
      });
      if (items.length === 0) continue;
      total += items.length;
      result.push({ family: f, items });
    }
    return { groups: result, shown: total };
  }, [catalogue, family, status, query]);

  const counts = catalogue.coverage;
  const covered = counts.active + counts.partial;

  const setAllOpen = (value: boolean) => {
    const next: Record<string, boolean> = {};
    if (value) for (const f of catalogue.families) next[f.id] = true;
    setOpen(next);
  };

  return (
    <>
      <Card className="p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <SectionTitle>{catalogue.title}</SectionTitle>
            <p className="max-w-3xl text-[12.5px] leading-relaxed text-muted">{catalogue.description}</p>
          </div>
          <div className="shrink-0 text-right text-[11px] leading-relaxed text-faint">
            <div>Version {catalogue.version}</div>
            <div>Updated {catalogue.generated}</div>
            <div>
              {catalogue.totals.families} families · {catalogue.totals.mappedRules} mapped built-in rules
            </div>
          </div>
        </div>
        <div className="mt-4 grid grid-cols-2 gap-3 md:grid-cols-4">
          <div className="rounded-xl border border-[var(--line)] bg-white/[0.025] px-3.5 py-3">
            <div className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-muted">Covered</div>
            <div className="mt-1 text-[22px] font-semibold leading-none text-[var(--text)]">{covered}</div>
            <div className="mt-1.5 text-[11px] text-muted">{counts.active} active · {counts.partial} partial of {counts.total}</div>
          </div>
          <div className="rounded-xl border border-[var(--line)] bg-white/[0.025] px-3.5 py-3">
            <div className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-muted">Not implemented</div>
            <div className="mt-1 text-[22px] font-semibold leading-none text-[var(--text)]">{counts.notImplemented}</div>
            <div className="mt-1.5 text-[11px] text-muted">Documented gaps, never reported as clean</div>
          </div>
          <div className="rounded-xl border border-[var(--line)] bg-white/[0.025] px-3.5 py-3">
            <div className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-muted">Built-in rules mapped</div>
            <div className="mt-1 text-[22px] font-semibold leading-none text-[var(--text)]">{catalogue.totals.mappedRules}</div>
            <div className="mt-1.5 text-[11px] text-muted">Every built-in rule maps to at least one item</div>
          </div>
          <div className="rounded-xl border border-[var(--line)] bg-white/[0.025] px-3.5 py-3">
            <div className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-muted">Families</div>
            <div className="mt-1 text-[22px] font-semibold leading-none text-[var(--text)]">{catalogue.totals.families}</div>
            <div className="mt-1.5 text-[11px] text-muted">Same taxonomy in the JSON, docs and UI</div>
          </div>
        </div>
        <div className="mt-4">
          <CoverageBar counts={counts} />
          <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1.5 text-[11px] text-muted">
            {catalogue.statusDefinitions.map((d) => (
              <span key={d.status} className="inline-flex items-start gap-1.5" title={d.description}>
                <span className="mt-[3px]">
                  <ToneDot tone={d.status === "active" ? "ok" : d.status === "partial" ? "unknown" : "bad"} />
                </span>
                <span>
                  <strong className="font-medium text-soft">{d.label}</strong> — {d.description}
                </span>
              </span>
            ))}
          </div>
        </div>
      </Card>

      <div className="mb-3 mt-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1">
          <Search size={13} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
          <input className="field !py-1.5 pl-8" placeholder="Search catalogue ID, title, rule ID, data source or note…" value={text} onChange={(e) => setText(e.target.value)} />
        </div>
        <select className="field !w-auto !max-w-[300px] !py-1.5" value={family} onChange={(e) => setFamily(e.target.value)} aria-label="Filter by family">
          <option value="all">All families</option>
          {catalogue.families.map((f) => (
            <option key={f.id} value={f.id}>
              {f.id} — {f.title}
            </option>
          ))}
        </select>
        <select className="field !w-auto !py-1.5" value={status} onChange={(e) => setStatus(e.target.value as "all" | CoverageStatus)} aria-label="Filter by coverage status">
          <option value="all">All statuses</option>
          <option value="active">Active</option>
          <option value="partial">Partial</option>
          <option value="not_implemented">Not implemented</option>
        </select>
        <button type="button" className="btn btn-sm" onClick={() => setAllOpen(true)}>
          Expand all
        </button>
        <button type="button" className="btn btn-sm" onClick={() => setAllOpen(false)}>
          Collapse all
        </button>
      </div>

      {groups.length === 0 ? (
        <Card>
          <EmptyState icon={<Layers size={18} />} title="No catalogue items match the filter">
            Try another status, family or search term. Clearing the filters shows all {catalogue.totals.items} items across {catalogue.totals.families} families.
          </EmptyState>
        </Card>
      ) : (
        <div className="flex flex-col gap-2.5">
          {groups.map(({ family: f, items }) => {
            const isOpen = filtering || !!open[f.id];
            const badgeFor = (s: CoverageStatus) => STATUS_BADGE[s];
            return (
              <Card key={f.id} className="overflow-hidden">
                <button
                  type="button"
                  className="flex w-full items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-white/[0.02]"
                  onClick={() => setOpen((cur) => ({ ...cur, [f.id]: !isOpen }))}
                  aria-expanded={isOpen}
                >
                  <span className="mt-0.5 shrink-0 text-faint">{isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</span>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-faint">{f.id}</span>
                      <h3 className="text-[13.5px] font-semibold tracking-[-0.01em] text-[var(--text)]">{f.title}</h3>
                      <span className="chip !py-0 text-[10px]">{f.items.length} items</span>
                      {items.length !== f.items.length ? <span className="chip !py-0 text-[10px]">{items.length} shown</span> : null}
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[10.5px]">
                      <span className={`badge !py-0 ${badgeFor("active")}`}>{f.coverage.active} active</span>
                      <span className={`badge !py-0 ${badgeFor("partial")}`}>{f.coverage.partial} partial</span>
                      <span className={`badge !py-0 ${badgeFor("not_implemented")}`}>{f.coverage.notImplemented} not implemented</span>
                    </div>
                    <div className="mt-2 max-w-xl">
                      <CoverageBar counts={f.coverage} />
                    </div>
                  </div>
                </button>
                {isOpen ? (
                  <div>
                    <div className="border-t border-[var(--line)] bg-white/[0.015] px-4 py-3">
                      <p className="text-[12px] leading-relaxed text-soft">{f.description}</p>
                      <div className="mt-2 flex flex-wrap items-center gap-1.5">
                        <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-faint">Research</span>
                        {f.sources.map((s) => (
                          <a
                            key={s.url}
                            href={s.url}
                            target="_blank"
                            rel="noreferrer"
                            className="chip inline-flex items-center gap-1 !py-0 text-[10px] transition-colors hover:text-[var(--text)]"
                            title={s.url}
                          >
                            {s.title} <ExternalLink size={9} />
                          </a>
                        ))}
                      </div>
                    </div>
                    {items.map((it) => (
                      <CatalogueItemRow key={it.id} item={it} onJumpToRule={onJumpToRule} />
                    ))}
                  </div>
                ) : null}
              </Card>
            );
          })}
        </div>
      )}

      <p className="mt-2 text-[11px] text-faint">
        Showing {shown} of {catalogue.totals.items} catalogue items across {groups.length} of {catalogue.families.length} families. Click a family to expand it; active and partial items list the built-in rules that evaluate them, and clicking a rule ID opens it in the Rules tab. Not-implemented items have no rule and stay explicit gaps.
      </p>
    </>
  );
}

function CatalogueItemRow({ item, onJumpToRule }: { item: CatalogueItem; onJumpToRule: (ruleId: string) => void }) {
  return (
    <div className="border-t border-[var(--line)] px-4 py-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 items-start gap-2.5">
          <span className="mt-[2px] shrink-0 font-mono text-[11px] text-faint">{item.id}</span>
          <span className="text-[12.5px] font-medium leading-snug text-[var(--text)]">{item.title}</span>
        </div>
        <span className={`badge shrink-0 ${STATUS_BADGE[item.status]}`}>{STATUS_LABEL[item.status]}</span>
      </div>
      <p className="mt-1.5 text-[11.5px] leading-relaxed text-muted md:pl-[52px]">{item.note}</p>
      <div className="mt-2 flex flex-wrap items-center gap-1.5 md:pl-[52px]">
        <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-faint">Data</span>
        {item.dataSources.map((d) => (
          <span key={d} className="chip !py-0 text-[10px]">
            {d}
          </span>
        ))}
      </div>
      {item.ruleIds.length > 0 ? (
        <div className="mt-2 flex flex-wrap items-center gap-1.5 md:pl-[52px]">
          <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-faint">Rules</span>
          {item.ruleIds.map((rid) => (
            <button
              key={rid}
              type="button"
              className="chip !py-0 font-mono text-[10px] transition-colors hover:text-[var(--text)]"
              title="Open this rule in the Rules tab"
              onClick={() => onJumpToRule(rid)}
            >
              {rid}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function FragmentRow({ rule: r, open, onToggle }: { rule: RuleInfo; open: boolean; onToggle: () => void }) {
  return (
    <>
      <tr className="clickable" onClick={onToggle}>
        <td className="whitespace-nowrap font-mono text-[11px] text-soft">
          <span className="mr-1 inline-flex align-middle text-faint">{open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}</span>
          {r.id}
        </td>
        <td className="text-[var(--text)]">{r.name}</td>
        <td className="whitespace-nowrap text-[11.5px]">{categoryLabel(r.category)}</td>
        <td>
          <SeverityBadge severity={r.severity} />
        </td>
        <td className="text-[11.5px]">{confidenceLabel(r.confidence)}</td>
        <td>
          <span className="chip !py-0 text-[10px]">{KIND_LABEL[r.kind] ?? r.kind}</span>
        </td>
        <td className="text-[11.5px]">{r.pack} {r.packVersion ? `v${r.packVersion}` : ""}</td>
      </tr>
      {open ? (
        <tr>
          <td colSpan={7} className="!bg-white/[0.025]">
            <div className="grid gap-3 pl-5 md:grid-cols-[96px_1fr]">
              <span className="text-[11.5px] text-muted">Description</span>
              <span className="text-[12.5px] leading-relaxed text-soft">{r.description}</span>
              <span className="text-[11.5px] text-muted">Recommendation</span>
              <span className="text-[12.5px] leading-relaxed text-soft">{r.recommendation}</span>
              <span className="text-[11.5px] text-muted">Limitations</span>
              <span className="text-[12.5px] leading-relaxed text-muted">{r.limitations}</span>
              <span className="text-[11.5px] text-muted">Provenance</span>
              <span className="break-all text-[12px] text-muted">{r.provenance}</span>
            </div>
          </td>
        </tr>
      ) : null}
    </>
  );
}
