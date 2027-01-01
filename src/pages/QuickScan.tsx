import { Check, Minus, Play, RotateCw, Zap } from "lucide-react";
import { useScan } from "../hooks/useScan";
import { useApp } from "../context";
import { Card, ErrorBanner, InfoNote, PageHeader, SectionTitle } from "../components/ui";
import { ScanProgressView } from "../components/ScanProgress";
import { ScanResultPanel } from "../components/ScanResultPanel";

const QUICK_CHECKS = [
  "Running processes with image path, embedded signature check, SHA-256 and loaded modules",
  "Kernel and file system drivers: file presence, signature, known-vulnerable list, user-writable locations",
  "Autoruns (Run keys, Winlogon, AppInit, startup folders, IFEO), COM hijacking, file associations, PowerShell history and logging, event log configuration",
  "Security log cleared (1102), System log cleared (104) and Windows Defender detection history",
  "Prefetch execution records and Background Activity Moderator (BAM) records for suspicious program names",
  "Common suspicious locations: Temp, Startup folders and Downloads (top level)",
  "Running game processes for all 13 supported game adapters (process level only)",
];

const QUICK_SKIPS = ["Deep walk of AppData, ProgramData, Desktop, Documents and game folders", "Amcache inventory", "USN journal state (requires administrator rights)"];

const QUICK_REQUEST = { mode: "quick" as const, drives: [], directories: [], files: [], games: [], categories: [] };

export default function QuickScan() {
  const app = useApp();
  const scan = useScan(() => app.refreshDashboard());

  const begin = () => {
    void scan.start(QUICK_REQUEST);
  };

  return (
    <div>
      <PageHeader
        title="Quick Scan"
        subtitle="A fast, read-only check of live activity, persistence, execution history and common suspicious locations. No files are changed, quarantined or deleted."
        actions={
          scan.phase === "running" ? null : scan.phase === "done" ? (
            <>
              <button type="button" className="btn" onClick={scan.reset}>
                <RotateCw size={13} /> New scan
              </button>
              <button type="button" className="btn btn-primary" onClick={begin}>
                <Play size={13} /> Run again
              </button>
            </>
          ) : (
            <button type="button" className="btn btn-primary" onClick={begin}>
              <Zap size={14} /> Start Quick Scan
            </button>
          )
        }
      />

      <ErrorBanner message={scan.error} onDismiss={() => scan.reset()} />

      {scan.phase === "idle" ? (
        <div className="grid grid-cols-12 gap-4">
          <Card className="col-span-12 p-5 lg:col-span-7">
            <SectionTitle>What Quick Scan examines</SectionTitle>
            <ul className="space-y-2">
              {QUICK_CHECKS.map((c) => (
                <li key={c} className="flex items-start gap-2.5 text-[12.5px] leading-relaxed text-soft">
                  <Check size={14} className="mt-0.5 shrink-0 text-sev-ok" />
                  {c}
                </li>
              ))}
            </ul>
            <div className="divider my-4" />
            <SectionTitle>Not included in Quick Scan</SectionTitle>
            <ul className="space-y-1.5">
              {QUICK_SKIPS.map((c) => (
                <li key={c} className="flex items-start gap-2.5 text-[12.5px] leading-relaxed text-muted">
                  <Minus size={14} className="mt-0.5 shrink-0 text-faint" />
                  {c}
                </li>
              ))}
            </ul>
            <p className="mt-3 text-[12px] text-muted">Use Deep Scan or a Custom Scan when you need those sources.</p>
          </Card>
          <div className="col-span-12 flex flex-col gap-4 lg:col-span-5">
            <Card className="p-5">
              <SectionTitle>How to read the result</SectionTitle>
              <div className="space-y-2.5 text-[12.5px] leading-relaxed text-muted">
                <p>
                  <span className="badge badge-det mr-2">Detection</span> High-confidence, independently verified evidence: an exact SHA-256 match with a Detection-grade rule pack you imported, or confirmed tampering such as test signing enabled or the Security log cleared during this session.
                </p>
                <p>
                  <span className="badge badge-warn mr-2">Warning</span> A suspicious indicator that needs investigation. A single warning is never proof of cheating; OBS, debuggers, hardware tools and game mods can produce warnings.
                </p>
                <p>
                  <span className="badge badge-info mr-2">Information</span> Benign context recorded for the report.
                </p>
              </div>
            </Card>
            <InfoNote>
              DARK AC is read-only and offline. Nothing is uploaded. DARK AC does not install drivers, inject into processes, interact with anti-cheat systems or delete anything. Some sources (Security log, USN journal, modules of elevated processes) need administrator rights; when they are unavailable they are listed under collection issues and are not treated as negative evidence.
            </InfoNote>
          </div>
        </div>
      ) : null}

      {scan.phase === "running" ? <ScanProgressView progress={scan.progress} onCancel={scan.cancel} /> : null}

      {scan.phase === "done" && scan.result ? <ScanResultPanel result={scan.result} /> : null}
    </div>
  );
}
