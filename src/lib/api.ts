// Typed bridge to the Rust backend (Tauri invoke + events). No detection logic lives here.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AllowlistEntry,
  AppInfo,
  AppPaths,
  DashboardData,
  DetectionCatalogue,
  DriverInfo,
  ExportResult,
  FileInspection,
  GameAdapterInfo,
  GameCheckResult,
  HardwareInfo,
  ModuleInfo,
  MonitorConfig,
  MonitorEvent,
  MonitorState,
  ProcessInfo,
  RegistryOverview,
  RuleInfo,
  RulePackInfo,
  ScanComparison,
  ScanProgress,
  ScanRequest,
  ScanResult,
  ScanSummary,
  SelfIntegrity,
  Settings,
} from "./types";

export function isDesktopRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export const api = {
  getAppInfo: () => invoke<AppInfo>("get_app_info"),
  getAppPaths: () => invoke<AppPaths>("get_app_paths"),
  getDashboard: () => invoke<DashboardData>("get_dashboard"),

  startScan: (request: ScanRequest) => invoke<string>("start_scan", { request }),
  cancelScan: () => invoke<boolean>("cancel_scan"),
  getScan: (id: string) => invoke<ScanResult>("get_scan", { id }),
  listScans: () => invoke<ScanSummary[]>("list_scans"),
  deleteScan: (id: string) => invoke<boolean>("delete_scan", { id }),
  clearHistory: () => invoke<number>("clear_history"),
  clearAllData: (confirm: string) => invoke<boolean>("clear_all_data", { confirm }),
  compareScans: (baseId: string, compareId: string) => invoke<ScanComparison>("compare_scans", { baseId, compareId }),
  exportReport: (scanId: string, format: string, scope: string, path: string) => invoke<ExportResult>("export_report", { scanId, format, scope, path }),

  listProcesses: () => invoke<ProcessInfo[]>("list_processes"),
  listProcessModules: (pid: number) => invoke<ModuleInfo[]>("list_process_modules", { pid }),
  getSelfIntegrity: () => invoke<SelfIntegrity>("get_self_integrity"),
  listDrivers: () => invoke<DriverInfo[]>("list_drivers"),
  inspectFile: (path: string) => invoke<FileInspection>("inspect_file", { path }),
  getRegistryOverview: () => invoke<RegistryOverview>("get_registry_overview"),
  getHardware: () => invoke<HardwareInfo>("get_hardware"),
  getGames: () => invoke<GameAdapterInfo[]>("get_games"),
  checkGame: (gameId: string) => invoke<GameCheckResult>("check_game", { gameId }),
  listDrives: () => invoke<string[]>("list_drives"),
  revealInExplorer: (path: string) => invoke<boolean>("reveal_in_explorer", { path }),

  monitoringStart: (config: MonitorConfig) => invoke<MonitorState>("monitoring_start", { config }),
  monitoringPause: (paused: boolean) => invoke<MonitorState>("monitoring_pause", { paused }),
  monitoringStop: () => invoke<MonitorState>("monitoring_stop"),
  monitoringState: () => invoke<MonitorState>("monitoring_state"),
  monitoringEvents: () => invoke<MonitorEvent[]>("monitoring_events"),
  monitoringClearEvents: () => invoke<MonitorState>("monitoring_clear_events"),

  getSettings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<Settings>("save_settings", { settings }),
  listAllowlist: () => invoke<AllowlistEntry[]>("list_allowlist"),
  addAllowlist: (kind: string, value: string, note: string) => invoke<AllowlistEntry>("add_allowlist", { kind, value, note }),
  removeAllowlist: (id: string) => invoke<boolean>("remove_allowlist", { id }),

  listRules: () => invoke<RuleInfo[]>("list_rules"),
  listDetectionCatalogue: () => invoke<DetectionCatalogue>("list_detection_catalogue"),
  listPacks: () => invoke<RulePackInfo[]>("list_packs"),
  importPack: (path: string) => invoke<RulePackInfo>("import_pack", { path }),
  removePack: (id: string) => invoke<boolean>("remove_pack", { id }),
};

export function onScanProgress(cb: (p: ScanProgress) => void): Promise<UnlistenFn> {
  return listen<ScanProgress>("scan://progress", (e) => cb(e.payload));
}
export function onScanComplete(cb: (r: ScanResult) => void): Promise<UnlistenFn> {
  return listen<ScanResult>("scan://complete", (e) => cb(e.payload));
}
export function onScanError(cb: (message: string) => void): Promise<UnlistenFn> {
  return listen<string>("scan://error", (e) => cb(e.payload));
}
export function onMonitorEvent(cb: (ev: MonitorEvent) => void): Promise<UnlistenFn> {
  return listen<MonitorEvent>("monitor://event", (e) => cb(e.payload));
}

/** Convert an unknown thrown value into a readable message. */
export function errorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}
