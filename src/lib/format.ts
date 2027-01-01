// Pure presentation helpers shared by pages. All values come from backend DTOs.
import type { Confidence, Severity, SupportLevel } from "./types";

export const SEVERITY_ORDER: Record<Severity, number> = { detection: 3, warning: 2, information: 1 };
export const CONFIDENCE_ORDER: Record<Confidence, number> = { confirmed: 4, high: 3, medium: 2, low: 1 };

export function severityRank(s: Severity): number {
  return SEVERITY_ORDER[s] ?? 0;
}

export function severityLabel(s: Severity): string {
  switch (s) {
    case "detection":
      return "Detection";
    case "warning":
      return "Warning";
    default:
      return "Information";
  }
}

export function severityClass(s: Severity | null | undefined): string {
  switch (s) {
    case "detection":
      return "badge-det";
    case "warning":
      return "badge-warn";
    case "information":
      return "badge-info";
    default:
      return "badge-neutral";
  }
}

export function severityColor(s: Severity): string {
  return s === "detection" ? "#FF5D6C" : s === "warning" ? "#F5B544" : "#67B7FF";
}

export function supportLabel(level: SupportLevel): string {
  return level === "supported" ? "Supported" : level === "partial" ? "Partial" : "Limited";
}

export function confidenceLabel(c: Confidence): string {
  return c.charAt(0).toUpperCase() + c.slice(1);
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return `${value >= 100 ? value.toFixed(0) : value >= 10 ? value.toFixed(1) : value.toFixed(2)} ${units[i]}`;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(s >= 10 ? 0 : 1)} s`;
  const m = Math.floor(s / 60);
  const rem = Math.round(s % 60);
  if (m < 60) return `${m}m ${rem}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export function formatUptime(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || seconds < 0) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const parts: string[] = [];
  if (d) parts.push(`${d}d`);
  if (h) parts.push(`${h}h`);
  parts.push(`${m}m`);
  return parts.join(" ");
}

/** Format an RFC 3339 timestamp for display in local time. Returns "—" for missing data. */
export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatClock(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function modeLabel(mode: string): string {
  return mode === "quick" ? "Quick Scan" : mode === "deep" ? "Deep Scan" : "Custom Scan";
}

/** Integrity tone buckets. The score is a cleanliness aid, never a cheat probability. */
export function integrityTone(score: number): { color: string; label: string } {
  if (score >= 90) return { color: "#5BD68A", label: "Excellent" };
  if (score >= 75) return { color: "#9DB7FF", label: "Good" };
  if (score >= 55) return { color: "#F5B544", label: "Fair" };
  if (score >= 30) return { color: "#F58B44", label: "Poor" };
  return { color: "#FF5D6C", label: "Critical" };
}

export function clampPercent(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(100, n));
}

export function pluralize(n: number, singular: string, plural?: string): string {
  return `${n} ${n === 1 ? singular : plural ?? singular + "s"}`;
}

export function shortenHash(hash: string | null | undefined, head = 12, tail = 8): string {
  if (!hash) return "—";
  if (hash.length <= head + tail + 1) return hash;
  return `${hash.slice(0, head)}…${hash.slice(-tail)}`;
}

export function copyToClipboard(text: string): Promise<boolean> {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text).then(
      () => true,
      () => fallbackCopy(text),
    );
  }
  return Promise.resolve(fallbackCopy(text));
}

function fallbackCopy(text: string): boolean {
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

export function categoryLabel(id: string): string {
  return CATEGORY_LABELS[id] ?? id.replace(/_/g, " ");
}

/** Categories a user can select for a Custom Scan (matches Rust `Category::ALL`). */
export const SCAN_CATEGORIES: { id: string; label: string }[] = [
  { id: "system_integrity", label: "System Integrity" },
  { id: "process_execution", label: "Process & Execution History" },
  { id: "file_system", label: "File System Forensics" },
  { id: "prefetch", label: "Prefetch Analysis" },
  { id: "amcache_bam", label: "Amcache & BAM" },
  { id: "event_logs", label: "Windows Event Logs" },
  { id: "usn_journal", label: "USN Journal" },
  { id: "registry", label: "Registry Forensics" },
  { id: "powershell", label: "PowerShell History" },
  { id: "scheduled_tasks", label: "Scheduled Tasks" },
  { id: "services", label: "Windows Services" },
  { id: "driver_analysis", label: "Driver Analysis" },
  { id: "kernel_integrity", label: "Kernel Integrity" },
  { id: "dll_injection", label: "DLL & Injection Indicators" },
  { id: "hardware_firmware", label: "Hardware & Firmware" },
  { id: "dma_iommu", label: "DMA & IOMMU" },
  { id: "usb_history", label: "USB Device History" },
  { id: "suspicious_files", label: "Suspicious Files" },
  { id: "cheat_loader", label: "Cheat Loader" },
  { id: "game_artifacts", label: "Game Artifacts" },
  { id: "anti_forensics", label: "Anti-Forensic Activity" },
  { id: "persistence", label: "Persistence" },
  { id: "overlay_memory", label: "Overlay & Memory Access" },
  { id: "network_activity", label: "Network Activity" },
];

export const CATEGORY_LABELS: Record<string, string> = Object.fromEntries(SCAN_CATEGORIES.map((c) => [c.id, c.label]));
