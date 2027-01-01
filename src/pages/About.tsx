import { useEffect, useState } from "react";
import { Cpu, Database, EyeOff, FileText, FolderOpen, Lock, ScrollText, ShieldCheck } from "lucide-react";
import type { AppInfo, AppPaths } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { Card, ErrorBanner, InfoNote, PageHeader, SectionTitle, Spinner } from "../components/ui";
import { CopyButton } from "../components/ui";
import { LogoMark } from "../components/LogoMark";
import { useApp } from "../context";

const SCOPE_SUPPORTED = [
  "Processes, loaded modules, image paths, embedded signatures, SHA-256 and TCP endpoint mapping",
  "Kernel and file system driver inventory with known-vulnerable driver heuristics",
  "Autoruns (Run/RunOnce, Winlogon, AppInit, startup folders, IFEO), COM hijacking candidates, file associations, PowerShell history and logging, event log configuration",
  "Security / System log clearing events, Windows Defender detection history",
  "Prefetch parsing (versions 17, 23, 26, 30, 31 including MAM compression) and BAM execution records",
  "Amcache.hve inventory (minimal read-only regf parser), USN journal state per volume",
  "SMBIOS firmware identity, Secure Boot, test signing, kernel debugging, HVCI, VBS, vulnerable driver blocklist, hypervisor presence, ACPI DMAR/IVRS tables, USB device history, TPM presence",
  "File heuristics, script and LNK string analysis, IOC packs (SHA-256, names, path fragments), YARA-subset content rules, trusted-baseline comparison",
  "13 independent game adapters with per-game capability matrices",
  "Live monitoring of processes, executable file changes, driver services and security settings",
];

const SCOPE_NOT_SUPPORTED = [
  "Reading process memory contents beyond the bounded first-64-byte header read of private executable regions performed by the scoped Deep Scan memory check (no code-page hashing, no thread/stack inspection and no memory writes)",
  "Installing kernel drivers, callbacks or filter drivers",
  "Injecting into, suspending or terminating processes",
  "Querying, bypassing or interacting with anti-cheat systems (Vanguard, VAC, EAC, BattlEye, Ricochet, Hyperion)",
  "Detecting kernel-mode cheats, hidden hypervisors, firmware implants or DMA hardware directly from user mode",
  "WMI event subscription persistence, TPM quotes / attestation, SRUM, USN journal content history, or detection of a deleted USN journal without a baseline",
  "Automatic remediation: nothing is deleted, quarantined, blocked or modified",
  "Online reputation lookups or automatic signature / rule downloads",
];

export default function About() {
  const { animations } = useApp();
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [paths, setPaths] = useState<AppPaths | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([api.getAppInfo(), api.getAppPaths()])
      .then(([i, p]) => {
        setInfo(i);
        setPaths(p);
      })
      .catch((e) => setError(errorMessage(e)));
  }, []);

  return (
    <div>
      <PageHeader title="About DARK AC" subtitle="Product identity, what the platform can and cannot do, and where local data lives." />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!info ? (
        <Spinner />
      ) : (
        <div className="grid grid-cols-12 gap-4">
          <Card className="col-span-12 p-6 lg:col-span-7">
            <div className="flex items-start gap-4">
              <LogoMark size={56} animate={animations} rounded="rounded-2xl" className="shadow-lift" title="DARK AC logo" />
              <div className="min-w-0">
                <h2 className="text-[22px] font-semibold tracking-[-0.025em]">{info.name}</h2>
                <p className="mt-0.5 text-[13px] text-soft">{info.tagline}</p>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  <span className="chip">Version {info.version}</span>
                  <span className="chip">Schema {info.schemaVersion}</span>
                  <span className="chip">Rust engine + Tauri 2 + React</span>
                </div>
              </div>
            </div>

            <div className="mt-5 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <Fact ok={info.offline} label="Fully offline" />
              <Fact ok={!info.requiresAccount} label="No account or login" />
              <Fact ok={!info.requiresSubscription} label="No subscription" />
              <Fact ok={!info.networkUsedForScanning} label="No network for scanning" />
            </div>

            <div className="divider my-5" />
            <SectionTitle>Principles</SectionTitle>
            <ul className="space-y-1.5">
              {info.principles.map((p) => (
                <li key={p} className="flex items-start gap-2 text-[12.5px] text-soft">
                  <ShieldCheck size={14} className="mt-0.5 shrink-0 text-sev-ok" />
                  {p}
                </li>
              ))}
            </ul>

            <div className="divider my-5" />
            <SectionTitle>False-positive philosophy</SectionTitle>
            <p className="text-[12.5px] leading-relaxed text-soft">
              Suspicious indicators are never treated as proof. OBS, Discord, Steam, Overwolf, MSI Afterburner, RivaTuner, RGB and peripheral software, hardware monitors, optimizers, virtual machines, debuggers, legitimate drivers, accessibility tools and game mods can all produce warnings. Every severity has an explanation, every heuristic warning lists its limitations, and correlation can raise confidence only when findings describe the same subject — it never turns a Warning into a Detection. Allowlist entries downgrade findings transparently and leave the original severity in the report.
            </p>
            <p className="mt-2 text-[12px] leading-relaxed text-muted">
              Built-in rules contain no cheat file hashes. Detection-grade results come from exact matches against rule packs you import with recorded provenance, or from independently verified tampering evidence (for example the Security log being cleared during the current session, or test signing being enabled).
            </p>
          </Card>

          <div className="col-span-12 flex flex-col gap-4 lg:col-span-5">
            <Card className="p-5">
              <SectionTitle>Local data locations</SectionTitle>
              {paths ? (
                <div className="flex flex-col gap-2.5">
                  <PathRow label="Application data" value={paths.dataDir} />
                  <PathRow label="Baselines folder" value={paths.baselineDir} />
                  <PathRow label="Scan history database" value={paths.databasePath} />
                  <PathRow label="Structured log" value={paths.logPath} />
                </div>
              ) : null}
              <p className="mt-3 text-[11.5px] leading-relaxed text-muted">
                The SQLite database stores scans, findings, settings, allowlist entries, rule packs and game profiles. Baselines are plain JSON files you provide: <code className="code">{`{ "files": { "relative/path": "sha256" } }`}</code>.
              </p>
            </Card>
            <InfoNote>
              <span className="inline-flex items-center gap-1.5"><Lock size={12} /> No login, no subscription, no license activation, no payments, no website dependency and no mandatory cloud API. DARK AC runs completely on this computer.</span>
            </InfoNote>
            <InfoNote tone="warn">
              DARK AC is an investigation aid, not an anti-cheat. It is read-only and operates in user mode. Findings are evidence to review, not verdicts. Do not use it to harass or accuse anyone; confirm every Detection-grade result against the rule pack provenance and the raw evidence shown.
            </InfoNote>
          </div>

          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle right={<span className="inline-flex items-center gap-1.5 text-[11px] text-faint"><Cpu size={12} /> user-mode, read-only</span>}>What DARK AC can investigate</SectionTitle>
            <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-soft">
              {SCOPE_SUPPORTED.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          </Card>

          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle right={<span className="inline-flex items-center gap-1.5 text-[11px] text-faint"><EyeOff size={12} /> by design</span>}>What DARK AC deliberately does not do</SectionTitle>
            <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-muted">
              {SCOPE_NOT_SUPPORTED.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          </Card>

          <Card className="col-span-12 p-5">
            <SectionTitle>Documentation and support files</SectionTitle>
            <div className="grid gap-2 text-[12px] text-muted md:grid-cols-2">
              <div className="flex items-start gap-2"><FileText size={13} className="mt-0.5 shrink-0" /> <span><span className="text-soft">docs/DETECT_AC_RESEARCH.md</span> — research of the detect.ac documentation and independent implementation notes.</span></div>
              <div className="flex items-start gap-2"><ScrollText size={13} className="mt-0.5 shrink-0" /> <span><span className="text-soft">docs/DETECTION_COVERAGE.md</span> and <span className="text-soft">DETECTION_COVERAGE.md</span> — category-by-category coverage matrix and limitation record.</span></div>
              <div className="flex items-start gap-2"><FolderOpen size={13} className="mt-0.5 shrink-0" /> <span><span className="text-soft">docs/DETECTION_ENGINE_ARCHITECTURE.md</span> / <span className="text-soft">ARCHITECTURE.md</span> — crate responsibilities, data flow and evidence model.</span></div>
              <div className="flex items-start gap-2"><Database size={13} className="mt-0.5 shrink-0" /> <span><span className="text-soft">TEST_REPORT.md</span>, <span className="text-soft">SECURITY_REPORT.md</span>, <span className="text-soft">KNOWN_ISSUES.md</span>, <span className="text-soft">CHANGELOG.md</span>, <span className="text-soft">PROJECT_STATUS.md</span>, <span className="text-soft">DEVELOPMENT_GUIDELINES.md</span>.</span></div>
            </div>
            <p className="mt-3 text-[11.5px] leading-relaxed text-faint">DARK AC is an independent implementation. It does not copy proprietary source code, private detection signatures, backend services, branding or protected assets from any third party.</p>
          </Card>
        </div>
      )}
    </div>
  );
}

function Fact({ ok, label }: { ok: boolean; label: string }) {
  return (
    <div className="rounded-xl border border-[var(--line)] bg-white/[0.02] px-3 py-2.5">
      <div className={`text-[11px] font-semibold uppercase tracking-[0.07em] ${ok ? "text-sev-ok" : "text-[#ff9aa4]"}`}>{ok ? "Yes" : "No"}</div>
      <div className="mt-0.5 text-[12px] text-soft">{label}</div>
    </div>
  );
}

function PathRow({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="mb-0.5 flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium uppercase tracking-[0.06em] text-muted">{label}</span>
        <CopyButton text={value} compact />
      </div>
      <code className="code block">{value}</code>
    </div>
  );
}
