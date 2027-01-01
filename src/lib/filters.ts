// Pure filtering and sorting used by findings tables. Kept separate for unit tests.
import type { Finding, Severity } from "./types";
import { CONFIDENCE_ORDER, severityRank } from "./format";

export type SeverityFilter = "all" | Severity;

export interface FindingQuery {
  severity: SeverityFilter;
  text: string;
  category: string | "all";
  sort: "severity" | "confidence" | "name" | "category";
}

export const DEFAULT_QUERY: FindingQuery = { severity: "all", text: "", category: "all", sort: "severity" };

/** Case-insensitive search across name, rule id, path, tags, hash and category. */
export function matchesText(f: Finding, text: string): boolean {
  const q = text.trim().toLowerCase();
  if (!q) return true;
  const terms = q.split(/\s+/);
  const haystack = [f.name, f.ruleId ?? "", f.filePath ?? "", f.processName ?? "", f.sha256 ?? "", f.category, f.game ?? "", f.tags.join(" "), f.whyFlagged].join(" ").toLowerCase();
  return terms.every((t) => haystack.includes(t));
}

export function filterFindings(findings: Finding[], q: FindingQuery): Finding[] {
  const out = findings.filter((f) => (q.severity === "all" || f.severity === q.severity) && (q.category === "all" || f.category === q.category) && matchesText(f, q.text));
  return sortFindings(out, q.sort);
}

export function sortFindings(findings: Finding[], sort: FindingQuery["sort"]): Finding[] {
  const copy = [...findings];
  copy.sort((a, b) => {
    switch (sort) {
      case "confidence": {
        const d = CONFIDENCE_ORDER[b.confidence] - CONFIDENCE_ORDER[a.confidence];
        return d !== 0 ? d : severityRank(b.severity) - severityRank(a.severity) || a.name.localeCompare(b.name);
      }
      case "name":
        return a.name.localeCompare(b.name);
      case "category":
        return a.category.localeCompare(b.category) || severityRank(b.severity) - severityRank(a.severity);
      default: {
        const d = severityRank(b.severity) - severityRank(a.severity);
        return d !== 0 ? d : CONFIDENCE_ORDER[b.confidence] - CONFIDENCE_ORDER[a.confidence] || a.name.localeCompare(b.name);
      }
    }
  });
  return copy;
}

export function countBySeverity(findings: Finding[]): Record<Severity | "total", number> {
  const out: Record<Severity | "total", number> = { detection: 0, warning: 0, information: 0, total: 0 };
  for (const f of findings) {
    out[f.severity] += 1;
    out.total += 1;
  }
  return out;
}

/** Source for matching allowlist entries against a finding (preview of what an entry would cover). */
export function allowlistCandidates(f: Finding): { kind: string; value: string; label: string }[] {
  const out: { kind: string; value: string; label: string }[] = [];
  if (f.sha256) out.push({ kind: "sha256", value: f.sha256, label: "SHA-256 hash" });
  if (f.filePath) out.push({ kind: "path", value: f.filePath, label: "File or folder path" });
  if (f.processName) out.push({ kind: "name", value: f.processName, label: "Process name" });
  return out;
}

/** Process table filter used by Process Explorer. */
export interface ProcessLike {
  name: string;
  path: string | null;
  signature: { status: string } | null;
  inUserWritableLocation: boolean;
}

export type ProcessFilter = "all" | "user_writable" | "unsigned" | "invalid_sig";

export function filterProcesses<T extends ProcessLike>(list: T[], filter: ProcessFilter, text: string): T[] {
  const q = text.trim().toLowerCase();
  return list.filter((p) => {
    if (filter === "user_writable" && !p.inUserWritableLocation) return false;
    if (filter === "unsigned" && !(p.signature?.status === "unsigned" || p.signature === null)) return false;
    if (filter === "invalid_sig" && p.signature?.status !== "invalid") return false;
    if (!q) return true;
    return p.name.toLowerCase().includes(q) || (p.path ?? "").toLowerCase().includes(q) || String((p as unknown as { pid?: number }).pid ?? "").includes(q);
  });
}
