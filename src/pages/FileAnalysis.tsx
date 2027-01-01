import { useCallback, useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { FileSearch, FolderOpen, Search } from "lucide-react";
import type { FileInspection } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { formatBytes, formatDateTime } from "../lib/format";
import { useApp } from "../context";
import { Card, EmptyState, ErrorBanner, InfoNote, KV, PageHeader, SectionTitle, SeverityBadge, Spinner } from "../components/ui";
import { CopyButton, SigChip } from "../components/bits";
import { FindingList } from "../components/FindingList";

export default function FileAnalysis() {
  const app = useApp();
  const [path, setPath] = useState("");
  const [result, setResult] = useState<FileInspection | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const inspect = useCallback(async (p: string) => {
    const target = p.trim();
    if (!target) {
      setError("Enter a file path or choose a file.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      setResult(await api.inspectFile(target));
    } catch (e) {
      setError(errorMessage(e));
      setResult(null);
    } finally {
      setBusy(false);
    }
  }, []);

  // Prefill when another page sends a path to inspect.
  useEffect(() => {
    if (app.inspectPath) {
      setPath(app.inspectPath);
      void inspect(app.inspectPath);
    }
  }, [app.inspectPath, inspect]);

  const browse = async () => {
    try {
      const picked = await open({ directory: false, multiple: false, title: "Select a file to inspect (read-only)" });
      if (typeof picked === "string") {
        setPath(picked);
        void inspect(picked);
      }
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <div>
      <PageHeader title="File Analysis" subtitle="Read-only inspection of one file: metadata, SHA-256, embedded Authenticode signature, name and content heuristics, IOC and YARA-subset rules, and historical execution evidence from BAM and Prefetch. The file is never opened, executed or modified." />

      <Card className="mb-4 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[260px] flex-1">
            <Search size={13} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
            <input className="field !py-2 pl-8 font-mono !text-[12px]" placeholder="C:\Users\you\Downloads\example.exe" value={path} onChange={(e) => setPath(e.target.value)} onKeyDown={(e) => e.key === "Enter" && inspect(path)} spellCheck={false} />
          </div>
          <button type="button" className="btn" onClick={browse}>
            <FolderOpen size={13} /> Choose file…
          </button>
          <button type="button" className="btn btn-primary" onClick={() => inspect(path)} disabled={busy}>
            <FileSearch size={13} /> {busy ? "Inspecting…" : "Inspect"}
          </button>
        </div>
      </Card>

      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {busy && !result ? <Spinner label="Hashing, verifying the signature and applying rules…" /> : null}

      {result ? (
        <div className="flex flex-col gap-4">
          {!result.exists ? (
            <Card className="p-5">
              <EmptyState icon={<FileSearch size={18} />} title="Path is not accessible">
                {result.note} — the file may have been deleted or the path may be wrong. Historical execution records for deleted files can still exist; check Prefetch and BAM evidence from a scan.
              </EmptyState>
            </Card>
          ) : (
            <>
              <Card className="p-5">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <SectionTitle>File metadata</SectionTitle>
                    <div className="break-all font-mono text-[12px] text-soft">{result.path}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button type="button" className="btn btn-sm" onClick={() => api.revealInExplorer(result.path).catch((e) => app.toast(errorMessage(e), "error"))}>
                      <FolderOpen size={12} /> Open location
                    </button>
                  </div>
                </div>
                <KV
                  rows={[
                    ["Type", result.isFile ? `File${result.extension ? ` (.${result.extension})` : ""}` : "Directory (not a file)"],
                    ["Size", result.isFile ? formatBytes(result.size) : "—"],
                    ["Created", formatDateTime(result.created)],
                    ["Modified", formatDateTime(result.modified)],
                    ["Attributes", result.attributes.length > 0 ? result.attributes.join(", ") : "none"],
                    ["SHA-256", result.sha256 ? (
                      <span className="flex flex-wrap items-center gap-1.5">
                        <code className="code">{result.sha256}</code>
                        <CopyButton text={result.sha256} compact />
                      </span>
                    ) : "not available"],
                    ["Embedded signature", result.isFile ? (
                      <span className="flex flex-col gap-1">
                        <span><SigChip sig={result.signature} /></span>
                        <span className="text-[11.5px] text-muted">{result.signature?.subject ? `Signer: ${result.signature.subject}. ` : ""}{result.signature?.note}</span>
                      </span>
                    ) : "not applicable"],
                  ]}
                />
                <p className="mt-3 text-[11.5px] leading-relaxed text-faint">{result.note}</p>
              </Card>

              {result.isFile ? (
                <>
                  <section>
                    <SectionTitle>Heuristic and rule findings ({result.heuristicFindings.length})</SectionTitle>
                    <FindingList findings={result.heuristicFindings} emptyText="No heuristic, IOC or YARA-subset rule matched this file." />
                  </section>

                  <Card className="p-4">
                    <SectionTitle>Historical execution evidence</SectionTitle>
                    {result.executionEvidence.length === 0 ? (
                      <p className="text-[12px] leading-relaxed text-muted">No BAM or Prefetch record matches this file name. That is not proof it never ran: Prefetch and BAM can be disabled, cleaned, or trimmed on SSDs, and Prefetch only records a limited number of entries.</p>
                    ) : (
                      <ul className="space-y-1.5">
                        {result.executionEvidence.map((e, i) => (
                          <li key={i} className="flex items-start gap-2 text-[12px] text-soft">
                            <SeverityBadge severity="information" />
                            <span className="font-mono text-[11.5px]">{e}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </Card>
                </>
              ) : null}
            </>
          )}
        </div>
      ) : !busy ? (
        <Card>
          <EmptyState icon={<FileSearch size={18} />} title="No file inspected yet">
            Choose a file or paste a path above. Typical files to inspect are unsigned executables, files named by a Warning finding, or files you plan to allowlist. Inspection is read-only and never executes the file.
          </EmptyState>
        </Card>
      ) : null}

      <div className="mt-4">
        <InfoNote>Signature verification checks the embedded Authenticode signature offline (catalog signatures and certificate revocation are not checked). Content rules (YARA subset) run on files up to 8 MB. Files up to the hashing limit in Settings are hashed.</InfoNote>
      </div>
    </div>
  );
}
