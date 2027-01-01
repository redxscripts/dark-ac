import { Loader2, Square } from "lucide-react";
import type { ScanProgress } from "../lib/types";
import { clampPercent } from "../lib/format";

const PHASE_LABELS: Record<string, string> = {
  planning: "Preparing scan plan",
  system: "System & security posture",
  processes: "Running processes & modules",
  drivers: "Kernel drivers",
  persistence: "Persistence & configuration",
  logs: "Event logs & history",
  prefetch: "Prefetch execution history",
  bam: "BAM execution history",
  files: "File system heuristics",
  games: "Game adapters",
  amcache: "Amcache inventory",
  usn: "USN journal state",
  complete: "Complete",
};

export function ScanProgressView({ progress, onCancel }: { progress: ScanProgress | null; onCancel: () => void }) {
  const pct = progress ? clampPercent(progress.percent) : 0;
  return (
    <div className="surface p-5">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-[13px] font-medium">
            <Loader2 size={15} className="spin text-accent" />
            <span>{progress ? PHASE_LABELS[progress.phase] ?? progress.phase : "Starting scan…"}</span>
          </div>
          <div className="mt-1.5 text-[12px] text-muted">{progress?.detail ?? "The Rust scanner is preparing its plan."}</div>
        </div>
        <button type="button" className="btn btn-sm btn-danger" onClick={onCancel}>
          <Square size={11} /> Cancel scan
        </button>
      </div>

      <div className="mt-4">
        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-muted">
          <span>
            {progress ? (
              <>
                <strong className="font-medium text-soft">{pct.toFixed(0)}%</strong> · {progress.completed} of {progress.total} work units completed
              </>
            ) : (
              "Waiting for the first progress event"
            )}
          </span>
          <span>{progress ? `${progress.findingsSoFar} findings so far` : ""}</span>
        </div>
        {progress?.currentItem ? (
          <div className="mt-2 truncate font-mono text-[11px] text-faint" title={progress.currentItem}>
            {progress.currentItem}
          </div>
        ) : null}
      </div>
      <p className="mt-3 text-[11px] leading-relaxed text-faint">
        Progress is measured from real completed work units reported by the scanner. Work units are added when a stage starts enumerating, so a stage can hold the bar while it lists files.
      </p>
    </div>
  );
}
