import type { MouseEvent as ReactMouseEvent, ReactNode } from "react";
import { AlertTriangle, Check, Copy, Loader2, X } from "lucide-react";
import type { Severity } from "../lib/types";
import { copyToClipboard, integrityTone, severityClass, severityLabel } from "../lib/format";

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[26px] font-semibold leading-tight tracking-[-0.025em] text-[var(--text)]">{title}</h1>
        {subtitle ? <p className="mt-1 max-w-3xl text-[13px] leading-relaxed text-muted">{subtitle}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Card({ children, className = "", flat = false }: { children: ReactNode; className?: string; flat?: boolean }) {
  return <div className={`${flat ? "surface-flat" : "surface"} ${className}`}>{children}</div>;
}

export function SectionTitle({ children, right }: { children: ReactNode; right?: ReactNode }) {
  return (
    <div className="mb-3 flex items-center justify-between gap-3">
      <h2 className="text-[11px] font-semibold uppercase tracking-[0.09em] text-muted">{children}</h2>
      {right}
    </div>
  );
}

export function StatCard({ label, value, hint, tone, icon, onClick }: { label: string; value: ReactNode; hint?: string; tone?: string; icon?: ReactNode; onClick?: () => void }) {
  return (
    <div
      className={`surface px-4 py-3.5 transition-colors ${onClick ? "cursor-pointer hover:!bg-[var(--panel-hover)]" : ""}`}
      onClick={onClick}
      role={onClick ? "button" : undefined}
    >
      <div className="flex items-center justify-between">
        <span className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-muted">{label}</span>
        {icon ? <span className="text-faint">{icon}</span> : null}
      </div>
      <div className="mt-1.5 text-[25px] font-semibold leading-none tracking-[-0.03em]" style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      {hint ? <div className="mt-1.5 text-[11.5px] leading-snug text-muted">{hint}</div> : null}
    </div>
  );
}

export function EmptyState({ icon, title, children, action }: { icon?: ReactNode; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      {icon ? <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-2xl border border-[var(--line)] bg-white/[0.04] text-muted">{icon}</div> : null}
      <div className="text-[14px] font-medium text-[var(--text)]">{title}</div>
      {children ? <div className="mt-1.5 max-w-md text-[12.5px] leading-relaxed text-muted">{children}</div> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-6 text-[12.5px] text-muted">
      <Loader2 size={15} className="spin" />
      {label ?? "Loading…"}
    </div>
  );
}

export function ErrorBanner({ message, onDismiss }: { message: string; onDismiss?: () => void }) {
  if (!message) return null;
  return (
    <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-[rgba(255,93,108,0.3)] bg-[rgba(255,93,108,0.09)] px-3.5 py-2.5 text-[12.5px] text-[#ff9aa4]">
      <AlertTriangle size={15} className="mt-0.5 shrink-0" />
      <div className="flex-1 whitespace-pre-wrap break-words">{message}</div>
      {onDismiss ? (
        <button className="btn-quiet rounded p-0.5" onClick={onDismiss} aria-label="Dismiss">
          <X size={14} />
        </button>
      ) : null}
    </div>
  );
}

export function InfoNote({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "warn" }) {
  return (
    <div
      className={`rounded-xl border px-3.5 py-2.5 text-[12px] leading-relaxed ${
        tone === "warn" ? "border-[rgba(245,181,68,0.28)] bg-[rgba(245,181,68,0.07)] text-[#e9c27a]" : "border-[var(--line)] bg-white/[0.025] text-muted"
      }`}
    >
      {children}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: Severity | null | undefined }) {
  if (!severity) return <span className="badge badge-neutral">Event</span>;
  return <span className={`badge ${severityClass(severity)}`}>{severityLabel(severity)}</span>;
}

export function ToneDot({ tone, pulse = false }: { tone: string; pulse?: boolean }) {
  const color = tone === "ok" ? "#5BD68A" : tone === "warn" ? "#F5B544" : tone === "bad" ? "#FF5D6C" : tone === "unknown" ? "#61616f" : "#8B8B9B";
  return <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${pulse ? "live-dot" : ""}`} style={{ background: color }} />;
}

export function ScoreRing({ score, size = 92, stroke = 7 }: { score: number; size?: number; stroke?: number }) {
  const tone = integrityTone(score);
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score)) / 100;
  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="rgba(255,255,255,0.07)" strokeWidth={stroke} fill="none" />
        <circle cx={size / 2} cy={size / 2} r={r} stroke={tone.color} strokeWidth={stroke} fill="none" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c * (1 - pct)} style={{ transition: "stroke-dashoffset .6s ease" }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-[24px] font-semibold leading-none tracking-[-0.03em]" style={{ color: tone.color }}>
          {score}
        </span>
        <span className="mt-0.5 text-[9.5px] uppercase tracking-[0.1em] text-faint">of 100</span>
      </div>
    </div>
  );
}

export function Seg<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: { value: T; label: ReactNode }[] }) {
  return (
    <div className="seg">
      {options.map((o) => (
        <button key={o.value} className={`seg-btn ${value === o.value ? "seg-btn-active" : ""}`} onClick={() => onChange(o.value)} type="button">
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label?: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className="relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors"
      style={{ background: checked ? "var(--accent)" : "rgba(255,255,255,0.08)", borderColor: checked ? "transparent" : "var(--line-strong)" }}
    >
      <span className="inline-block h-[16px] w-[16px] rounded-full bg-white shadow transition-transform" style={{ transform: checked ? "translateX(18px)" : "translateX(3px)" }} />
    </button>
  );
}

export function CopyButton({ text, label = "Copy", compact = false }: { text: string; label?: string; compact?: boolean }) {
  const copy = async (e: ReactMouseEvent<HTMLButtonElement>) => {
    e.stopPropagation();
    const ok = await copyToClipboard(text);
    if (ok) {
      const btn = e.currentTarget as HTMLElement;
      btn.dataset.copied = "1";
      window.setTimeout(() => {
        if (btn.isConnected) delete btn.dataset.copied;
      }, 1200);
    }
  };
  return (
    <button type="button" className={`btn btn-sm ${compact ? "btn-quiet" : ""}`} onClick={copy} title="Copy to clipboard">
      <Copy size={12} />
      {compact ? null : <span>{label}</span>}
    </button>
  );
}

export function KV({ rows, className = "" }: { rows: [string, ReactNode][]; className?: string }) {
  return (
    <div className={`grid gap-x-6 gap-y-2 ${className}`}>
      {rows.map(([k, v], i) => (
        <div key={i} className="flex min-w-0 flex-col gap-0.5 sm:flex-row sm:items-baseline sm:gap-3">
          <span className="w-44 shrink-0 text-[11.5px] text-muted">{k}</span>
          <span className="min-w-0 flex-1 break-words text-[12.5px] text-soft">{v}</span>
        </div>
      ))}
    </div>
  );
}

export function toastToneClass(tone: "ok" | "error" | "info"): string {
  return tone === "ok" ? "border-[rgba(91,214,138,0.35)]" : tone === "error" ? "border-[rgba(255,93,108,0.4)]" : "border-[var(--line-strong)]";
}

export function BooleanChip({ value, goodWhenTrue = true, onLabel = "Enabled", offLabel = "Disabled" }: { value: boolean | null | undefined; goodWhenTrue?: boolean; onLabel?: string; offLabel?: string }) {
  if (value === null || value === undefined) return <span className="chip">Unknown</span>;
  const good = goodWhenTrue ? value : !value;
  return (
    <span className={`badge ${good ? "badge-ok" : "badge-warn"}`}>
      <Check size={10} className={good ? "" : "hidden"} />
      {value ? onLabel : offLabel}
    </span>
  );
}
