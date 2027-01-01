import type { ReactNode } from "react";
import { CheckCircle2, HelpCircle, ShieldAlert, ShieldX } from "lucide-react";
import type { SignatureInfo } from "../lib/types";

export { CopyButton } from "./ui";

/** Small signature status chip shared by Process Explorer, Driver Analysis and File Analysis. */
export function SigChip({ sig }: { sig: SignatureInfo | null }) {
  if (!sig) return <span className="badge badge-neutral">not checked</span>;
  switch (sig.status) {
    case "valid":
      return (
        <span className="badge badge-ok" title={sig.note}>
          <CheckCircle2 size={10} /> valid
        </span>
      );
    case "invalid":
      return (
        <span className="badge badge-det" title={sig.note}>
          <ShieldX size={10} /> invalid
        </span>
      );
    case "unsigned":
      return (
        <span className="badge badge-warn" title={sig.note}>
          <ShieldAlert size={10} /> unsigned
        </span>
      );
    default:
      return (
        <span className="badge badge-neutral" title={sig.note}>
          <HelpCircle size={10} /> unknown
        </span>
      );
  }
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[11.5px] font-medium text-muted">{label}</span>
      {children}
      {hint ? <span className="mt-1 block text-[11px] leading-relaxed text-faint">{hint}</span> : null}
    </label>
  );
}

export function Page({ children }: { children: ReactNode }) {
  return <div className="mx-auto w-full max-w-[1320px] px-7 py-7">{children}</div>;
}
