import { useMemo, useState } from "react";
import { ChevronRight, Search, ShieldAlert } from "lucide-react";
import type { Finding } from "../lib/types";
import { categoryLabel, confidenceLabel, formatDateTime, shortenHash } from "../lib/format";
import { countBySeverity, DEFAULT_QUERY, filterFindings, type FindingQuery } from "../lib/filters";
import { useApp } from "../context";
import { EmptyState, Seg } from "./ui";

export function FindingList({ findings, emptyText = "No findings." }: { findings: Finding[]; emptyText?: string }) {
  const { openFinding } = useApp();
  const [query, setQuery] = useState<FindingQuery>(DEFAULT_QUERY);
  const counts = useMemo(() => countBySeverity(findings), [findings]);
  const categories = useMemo(() => Array.from(new Set(findings.map((f) => f.category))).sort(), [findings]);
  const visible = useMemo(() => filterFindings(findings, query), [findings, query]);

  if (findings.length === 0) {
    return <EmptyState icon={<ShieldAlert size={19} />} title={emptyText} />;
  }

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Seg
          value={query.severity}
          onChange={(v) => setQuery({ ...query, severity: v })}
          options={[
            { value: "all", label: `All ${counts.total}` },
            { value: "detection", label: `Detection ${counts.detection}` },
            { value: "warning", label: `Warning ${counts.warning}` },
            { value: "information", label: `Information ${counts.information}` },
          ]}
        />
        <div className="relative min-w-[180px] flex-1">
          <Search size={13} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
          <input className="field !py-1.5 pl-8" placeholder="Search name, path, rule, hash…" value={query.text} onChange={(e) => setQuery({ ...query, text: e.target.value })} />
        </div>
        <select className="field !w-auto !py-1.5" value={query.category} onChange={(e) => setQuery({ ...query, category: e.target.value })}>
          <option value="all">All categories</option>
          {categories.map((c) => (
            <option key={c} value={c}>
              {categoryLabel(c)}
            </option>
          ))}
        </select>
        <select className="field !w-auto !py-1.5" value={query.sort} onChange={(e) => setQuery({ ...query, sort: e.target.value as FindingQuery["sort"] })}>
          <option value="severity">Sort: severity</option>
          <option value="confidence">Sort: confidence</option>
          <option value="name">Sort: name</option>
          <option value="category">Sort: category</option>
        </select>
      </div>

      {visible.length === 0 ? (
        <EmptyState title="No findings match the current filter" />
      ) : (
        <div className="flex flex-col gap-2">
          {visible.map((f) => {
            const bar = f.severity === "detection" ? "#FF5D6C" : f.severity === "warning" ? "#F5B544" : "#67B7FF";
            const badge = f.severity === "detection" ? "badge-det" : f.severity === "warning" ? "badge-warn" : "badge-info";
            return (
              <button
                key={f.id}
                type="button"
                onClick={() => openFinding(f)}
                className="surface group flex w-full items-start gap-3 px-4 py-3 text-left transition-colors hover:!bg-[var(--panel-hover)]"
                style={{ boxShadow: `inset 2.5px 0 0 ${bar}` }}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`badge ${badge}`}>{f.severity}</span>
                    <span className="truncate text-[13px] font-medium text-[var(--text)]">{f.name}</span>
                    {f.confidence === "low" ? <span className="chip !py-0 text-[10px]">low confidence</span> : null}
                    {f.tags.includes("allowlisted") ? <span className="chip !py-0 text-[10px]">allowlisted</span> : null}
                    {f.tags.includes("correlated") ? <span className="chip !py-0 text-[10px]">correlated</span> : null}
                  </div>
                  <div className="mt-1 line-clamp-1 text-[12px] text-muted">{f.whyFlagged}</div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-faint">
                    <span>{categoryLabel(f.category)}</span>
                    <span>{confidenceLabel(f.confidence)} confidence</span>
                    {f.ruleId ? <span className="code !text-[10.5px]">{f.ruleId}</span> : null}
                    {f.game ? <span>game: {f.game}</span> : null}
                    {f.filePath ? <span className="max-w-[380px] truncate font-mono">{f.filePath}</span> : null}
                    {f.sha256 ? <span className="font-mono">SHA-256 {shortenHash(f.sha256)}</span> : null}
                    {f.lastSeen ? <span>{formatDateTime(f.lastSeen)}</span> : null}
                  </div>
                </div>
                <ChevronRight size={15} className="mt-1 shrink-0 text-faint transition-transform group-hover:translate-x-0.5 group-hover:text-muted" />
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
