import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Activity, Cpu, FileSearch, FileText, Gamepad2, HardDrive, History, Info, Layers, LayoutDashboard, ListChecks, Radar, ScrollText, Settings as SettingsIcon, ShieldCheck, Zap, type LucideIcon } from "lucide-react";
import type { AppInfo, Finding, PageId, SelfIntegrity, Settings } from "./lib/types";
import { api, isDesktopRuntime } from "./lib/api";
import { AppContext, type AppContextValue } from "./context";
import { InvestigationDrawer } from "./components/InvestigationDrawer";
import { LogoMark } from "./components/LogoMark";
import { toastToneClass } from "./components/ui";
import Dashboard from "./pages/Dashboard";
import QuickScan from "./pages/QuickScan";
import DeepScan from "./pages/DeepScan";
import LiveMonitoring from "./pages/LiveMonitoring";
import GameDetection from "./pages/GameDetection";
import ProcessExplorer from "./pages/ProcessExplorer";
import DriverAnalysis from "./pages/DriverAnalysis";
import FileAnalysis from "./pages/FileAnalysis";
import RegistryAnalysis from "./pages/RegistryAnalysis";
import HardwareAnalysis from "./pages/HardwareAnalysis";
import DetectionRules from "./pages/DetectionRules";
import ScanHistory from "./pages/ScanHistory";
import Reports from "./pages/Reports";
import SettingsPage from "./pages/Settings";
import About from "./pages/About";

interface NavItem {
  id: PageId;
  label: string;
  icon: LucideIcon;
}

const NAV: { group: string; items: NavItem[] }[] = [
  { group: "Overview", items: [{ id: "dashboard", label: "Dashboard", icon: LayoutDashboard }] },
  {
    group: "Scanning",
    items: [
      { id: "quick", label: "Quick Scan", icon: Zap },
      { id: "deep", label: "Deep Scan", icon: Layers },
      { id: "monitor", label: "Live Monitoring", icon: Radar },
    ],
  },
  {
    group: "Investigation",
    items: [
      { id: "games", label: "Game Detection", icon: Gamepad2 },
      { id: "processes", label: "Process Explorer", icon: Activity },
      { id: "drivers", label: "Driver Analysis", icon: HardDrive },
      { id: "files", label: "File Analysis", icon: FileSearch },
      { id: "registry", label: "Registry Analysis", icon: ScrollText },
      { id: "hardware", label: "Hardware Analysis", icon: Cpu },
    ],
  },
  {
    group: "Library",
    items: [
      { id: "rules", label: "Detection Rules", icon: ListChecks },
      { id: "history", label: "Scan History", icon: History },
      { id: "reports", label: "Reports", icon: FileText },
    ],
  },
  {
    group: "Application",
    items: [
      { id: "settings", label: "Settings", icon: SettingsIcon },
      { id: "about", label: "About DARK AC", icon: Info },
    ],
  },
];

function renderPage(page: PageId) {
  switch (page) {
    case "dashboard":
      return <Dashboard />;
    case "quick":
      return <QuickScan />;
    case "deep":
      return <DeepScan />;
    case "monitor":
      return <LiveMonitoring />;
    case "games":
      return <GameDetection />;
    case "processes":
      return <ProcessExplorer />;
    case "drivers":
      return <DriverAnalysis />;
    case "files":
      return <FileAnalysis />;
    case "registry":
      return <RegistryAnalysis />;
    case "hardware":
      return <HardwareAnalysis />;
    case "rules":
      return <DetectionRules />;
    case "history":
      return <ScanHistory />;
    case "reports":
      return <Reports />;
    case "settings":
      return <SettingsPage />;
    case "about":
      return <About />;
    default:
      return <Dashboard />;
  }
}

interface Toast {
  id: number;
  message: string;
  tone: "ok" | "error" | "info";
}

export default function App() {
  const desktop = isDesktopRuntime();
  const [page, setPage] = useState<PageId>("dashboard");
  const [settings, setSettings] = useState<Settings | null>(null);
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [drawerFinding, setDrawerFinding] = useState<Finding | null>(null);
  const [inspectPath, setInspectPath] = useState("");
  const [reportScanId, setReportScanId] = useState<string | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);
  const [monitoringActive, setMonitoringActive] = useState(false);
  const [selfIntegrity, setSelfIntegrity] = useState<SelfIntegrity | null>(null);
  const scrollRef = useRef<HTMLElement | null>(null);
  const toastSeq = useRef(1);

  useEffect(() => {
    if (!desktop) return;
    api
      .getSettings()
      .then(setSettings)
      .catch(() => undefined);
    api
      .getAppInfo()
      .then(setAppInfo)
      .catch(() => undefined);
    api
      .monitoringState()
      .then((s) => setMonitoringActive(s.running))
      .catch(() => undefined);
    api
      .getSelfIntegrity()
      .then(setSelfIntegrity)
      .catch(() => undefined);
  }, [desktop]);

  useEffect(() => {
    document.documentElement.dataset.theme = settings?.theme ?? "graphite";
  }, [settings?.theme]);

  const toast = useCallback((message: string, tone: "ok" | "error" | "info" = "info") => {
    const id = toastSeq.current++;
    setToasts((t) => [...t.slice(-3), { id, message, tone }]);
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 5200);
  }, []);

  const navigate = useCallback((p: PageId) => {
    setPage(p);
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, []);

  const inspectFileAt = useCallback(
    (path: string) => {
      setInspectPath(path);
      setPage("files");
      if (scrollRef.current) scrollRef.current.scrollTop = 0;
    },
    [],
  );

  const openReport = useCallback((scanId: string) => {
    setReportScanId(scanId);
    setPage("reports");
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, []);

  const refreshDashboard = useCallback(() => setRefreshTick((t) => t + 1), []);

  const ctx = useMemo<AppContextValue>(
    () => ({
      page,
      navigate,
      settings,
      updateSettings: setSettings,
      appInfo,
      animations: settings?.animations ?? true,
      openFinding: setDrawerFinding,
      inspectFileAt,
      inspectPath,
      openReport,
      reportScanId,
      toast,
      refreshTick,
      refreshDashboard,
      monitoringActive,
      setMonitoringActive,
    }),
    [page, navigate, settings, appInfo, inspectFileAt, inspectPath, openReport, reportScanId, toast, refreshTick, refreshDashboard, monitoringActive],
  );

  if (!desktop) {
    return (
      <div className="app-bg flex h-full items-center justify-center p-8">
        <div className="glass max-w-lg rounded-3xl p-8 text-center">
          <div className="mb-4 flex justify-center">
            <LogoMark size={56} animate rounded="rounded-2xl" title="DARK AC logo" />
          </div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em]">DARK AC runs inside its desktop window</h1>
          <p className="mt-2 text-[13px] leading-relaxed text-muted">
            This page needs the Rust backend for read-only Windows inspection. Start the desktop application with <code className="code">npm run tauri dev</code> or install the release build and open DARK AC from the Start menu. No account, subscription or internet connection is required.
          </p>
        </div>
      </div>
    );
  }

  const pageLabel = NAV.flatMap((g) => g.items).find((i) => i.id === page)?.label ?? "DARK AC";
  const duration = ctx.animations ? 0.22 : 0;

  return (
    <AppContext.Provider value={ctx}>
      <div className="app-bg flex h-full w-full overflow-hidden">
        <aside className="sidebar flex w-[228px] shrink-0 flex-col">
          <div className="flex items-center gap-2 px-3.5 pb-5 pt-6">
            <LogoMark size={40} animate={ctx.animations} className="shadow-lift" />
            <div className="min-w-0">
              <div className="text-[15px] font-semibold leading-tight tracking-[-0.01em]">DARK AC</div>
              <div className="whitespace-nowrap text-[10.5px] leading-tight tracking-[-0.02em] text-muted">Created By : Adithiyan/red.fanboy</div>
            </div>
          </div>

          <nav className="scroll flex-1 overflow-y-auto px-3 pb-3" aria-label="Main navigation">
            {NAV.map((group) => (
              <div key={group.group} className="mb-4">
                <div className="mb-1.5 px-3 text-[9.5px] font-semibold uppercase tracking-[0.14em] text-faint">{group.group}</div>
                <div className="flex flex-col gap-0.5">
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const active = page === item.id;
                    return (
                      <button key={item.id} type="button" className={`nav-item ${active ? "nav-item-active" : ""}`} onClick={() => navigate(item.id)} aria-current={active ? "page" : undefined}>
                        <Icon size={15} className={active ? "text-accent" : ""} />
                        <span className="truncate">{item.label}</span>
                        {item.id === "monitor" && monitoringActive ? <span className="live-dot ml-auto inline-block h-1.5 w-1.5 rounded-full bg-sev-ok" /> : null}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>

          <div className="border-t border-[var(--line)] px-5 py-3.5">
            <div className="flex items-center gap-2 text-[11px] text-muted">
              <ShieldCheck size={13} className="text-sev-ok" />
              <span>Read-only · Offline</span>
            </div>
            <div className="mt-1 flex items-center justify-between text-[10.5px] text-faint">
              <span>Version {appInfo?.version ?? "1.0.0"}</span>
              {monitoringActive ? (
                <span className="flex items-center gap-1 text-sev-ok">
                  <span className="live-dot inline-block h-1.5 w-1.5 rounded-full bg-sev-ok" /> Monitoring
                </span>
              ) : (
                <span>No account needed</span>
              )}
            </div>
          </div>
        </aside>

        <main ref={scrollRef} className="scroll relative flex-1 overflow-y-auto" aria-label={pageLabel}>
          {selfIntegrity && !selfIntegrity.ok ? (
            <div role="alert" className="mx-7 mt-5 rounded-xl border border-sev-bad/50 bg-sev-bad/10 px-4 py-3 text-[12px] leading-relaxed text-soft">
              <span className="font-semibold text-sev-bad">Integrity check failed — treat every result from this build as untrusted.</span>{" "}
              The DARK AC executable no longer matches its embedded integrity digest, its in-memory code was modified, or rule/catalogue invariants failed
              {selfIntegrity.details.length > 0 ? ` (${selfIntegrity.details.join("; ")})` : ""}. Replace the executable with an unmodified copy from a trusted source and re-run the scan.
            </div>
          ) : null}
          {selfIntegrity && selfIntegrity.ok && selfIntegrity.debuggerAttached ? (
            <div role="status" className="mx-7 mt-5 rounded-xl border border-sev-warn/40 bg-sev-warn/10 px-4 py-2.5 text-[12px] leading-relaxed text-soft">
              A debugger appears to be attached to DARK AC. Scans will include a <code className="code">W-SELF-DEBUGGER-ATTACHED</code> warning; close the debugger before relying on results.
            </div>
          ) : null}
          <AnimatePresence mode="wait" initial={false}>
            <motion.div key={page} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -5 }} transition={{ duration, ease: [0.22, 1, 0.36, 1] }} className="mx-auto w-full max-w-[1360px] px-7 py-7">
              {renderPage(page)}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <InvestigationDrawer finding={drawerFinding} onClose={() => setDrawerFinding(null)} />

      <div className="pointer-events-none fixed bottom-5 right-5 z-[70] flex w-[360px] flex-col gap-2">
        <AnimatePresence>
          {toasts.map((t) => (
            <motion.div key={t.id} initial={{ opacity: 0, y: 10, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: 6, scale: 0.98 }} transition={{ duration: ctx.animations ? 0.2 : 0 }} className={`glass pointer-events-auto rounded-xl border px-4 py-2.5 text-[12.5px] leading-relaxed text-soft shadow-lift ${toastToneClass(t.tone)}`} role="status">
              {t.message}
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </AppContext.Provider>
  );
}
