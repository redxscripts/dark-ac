import { createContext, useContext } from "react";
import type { AppInfo, Finding, PageId, Settings } from "./lib/types";

export interface AppContextValue {
  page: PageId;
  navigate: (page: PageId) => void;
  settings: Settings | null;
  updateSettings: (s: Settings) => void;
  appInfo: AppInfo | null;
  animations: boolean;
  /** Open the Investigation Center drawer for a finding. */
  openFinding: (finding: Finding) => void;
  /** Jump to File Analysis with a prefilled path. */
  inspectFileAt: (path: string) => void;
  inspectPath: string;
  /** Jump to Reports with a scan selected. */
  openReport: (scanId: string) => void;
  reportScanId: string | null;
  toast: (message: string, tone?: "ok" | "error" | "info") => void;
  refreshTick: number;
  refreshDashboard: () => void;
  monitoringActive: boolean;
  setMonitoringActive: (v: boolean) => void;
}

export const AppContext = createContext<AppContextValue | null>(null);

export function useApp(): AppContextValue {
  const v = useContext(AppContext);
  if (!v) throw new Error("useApp must be used inside the App provider");
  return v;
}
