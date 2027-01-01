import { useCallback, useEffect, useState } from "react";
import { Check, Database, Eye, Lock, Save, ShieldCheck, Trash2, X } from "lucide-react";
import type { AllowlistEntry, Settings } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { formatDateTime } from "../lib/format";
import { useApp } from "../context";
import { Card, ErrorBanner, InfoNote, PageHeader, SectionTitle, Spinner, Toggle } from "../components/ui";
import { Field } from "../components/bits";

const THEMES = [
  { value: "graphite", label: "Graphite (default)", hint: "Neutral dark grey glass with a cool silver-blue accent." },
  { value: "obsidian", label: "Obsidian", hint: "Deeper black surfaces for dark rooms." },
  { value: "slate", label: "Slate", hint: "Cool blue-grey tint with a brighter blue accent." },
];

export default function Settings() {
  const app = useApp();
  const [form, setForm] = useState<Settings | null>(null);
  const [allow, setAllow] = useState<AllowlistEntry[] | null>(null);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [savedFlash, setSavedFlash] = useState(false);
  const [newExcl, setNewExcl] = useState("");
  const [awKind, setAwKind] = useState("sha256");
  const [awValue, setAwValue] = useState("");
  const [awNote, setAwNote] = useState("");
  const [confirmClearAll, setConfirmClearAll] = useState("");
  const [confirmHistory, setConfirmHistory] = useState(false);

  const load = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([api.getSettings(), api.listAllowlist()]);
      setForm(s);
      setAllow(a);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  if (!form) {
    return (
      <div>
        <PageHeader title="Settings" subtitle="Theme, animation, scan, exclusion, export, logging and privacy preferences. Everything is stored locally in SQLite." />
        <ErrorBanner message={error} />
        <Spinner label="Loading settings…" />
      </div>
    );
  }

  const set = <K extends keyof Settings>(key: K, value: Settings[K]) => setForm({ ...form, [key]: value });

  const save = async () => {
    setSaving(true);
    setError("");
    try {
      const saved = await api.saveSettings(form);
      setForm(saved);
      app.updateSettings(saved);
      setSavedFlash(true);
      window.setTimeout(() => setSavedFlash(false), 1800);
      app.toast("Settings saved locally.", "ok");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };

  const addExclusion = () => {
    const v = newExcl.trim();
    if (!v) return;
    if (form.exclusions.some((e) => e.toLowerCase() === v.toLowerCase())) return;
    set("exclusions", [...form.exclusions, v]);
    setNewExcl("");
  };

  const addAllow = async () => {
    setError("");
    try {
      const entry = await api.addAllowlist(awKind, awValue, awNote);
      setAllow((a) => [entry, ...(a ?? [])]);
      setAwValue("");
      setAwNote("");
      app.toast(`Allowlist entry saved (${entry.kind}).`, "ok");
    } catch (e) {
      setError(errorMessage(e));
    }
  };
  const removeAllow = async (id: string) => {
    try {
      await api.removeAllowlist(id);
      setAllow((a) => (a ?? []).filter((e) => e.id !== id));
      app.toast("Allowlist entry removed.", "ok");
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const clearHistory = async () => {
    if (!confirmHistory) {
      setConfirmHistory(true);
      return;
    }
    try {
      const n = await api.clearHistory();
      setConfirmHistory(false);
      app.toast(`Deleted ${n} stored scan(s).`, "ok");
      app.refreshDashboard();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const clearAll = async () => {
    if (confirmClearAll !== "CLEAR ALL DARK AC DATA") return;
    try {
      await api.clearAllData(confirmClearAll);
      setConfirmClearAll("");
      setAllow([]);
      await load();
      app.toast("All local DARK AC data was cleared: scans, settings, allowlist and imported rule packs.", "ok");
      app.refreshDashboard();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <div>
      <PageHeader
        title="Settings"
        subtitle="Theme, animation, scanning, exclusions, allowlist, exports, logging and privacy. Everything is stored locally in SQLite and takes effect for the next scan or immediately where noted."
        actions={
          <>
            {savedFlash ? (
              <span className="flex items-center gap-1.5 text-[12px] text-sev-ok">
                <Check size={13} /> Saved
              </span>
            ) : null}
            <button type="button" className="btn btn-primary" onClick={save} disabled={saving}>
              <Save size={14} /> {saving ? "Saving…" : "Save settings"}
            </button>
          </>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 p-5 lg:col-span-6">
          <SectionTitle>Appearance</SectionTitle>
          <div className="flex flex-col gap-3">
            <Field label="Theme" hint="Applied after saving.">
              <select className="field" value={form.theme} onChange={(e) => set("theme", e.target.value)}>
                {THEMES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
            </Field>
            <p className="-mt-1 text-[11px] text-faint">{THEMES.find((t) => t.value === form.theme)?.hint}</p>
            <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--line)] px-3.5 py-3">
              <div>
                <div className="text-[12.5px] font-medium">Animations</div>
                <div className="text-[11.5px] text-muted">Page transitions, drawer slide and hover motion. Turn off for a fully static interface.</div>
              </div>
              <Toggle checked={form.animations} onChange={(v) => set("animations", v)} label="Animations" />
            </div>
          </div>

          <div className="divider my-4" />
          <SectionTitle>Scanning</SectionTitle>
          <div className="grid gap-3">
            <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--line)] px-3.5 py-3">
              <div>
                <div className="text-[12.5px] font-medium">Hash suspicious candidates</div>
                <div className="text-[11.5px] text-muted">Compute SHA-256 for flagged files and new processes so IOC hash rules can match.</div>
              </div>
              <Toggle checked={form.hashCandidates} onChange={(v) => set("hashCandidates", v)} label="Hash candidates" />
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Hashing limit (MB)" hint="Files larger than this are not hashed (1–4096).">
                <input className="field" type="number" min={1} max={4096} value={form.maxHashSizeMb} onChange={(e) => set("maxHashSizeMb", Number(e.target.value))} />
              </Field>
              <Field label="Deep scan folder depth" hint="Sub-folder levels walked in Deep and Custom scans (1–12).">
                <input className="field" type="number" min={1} max={12} value={form.deepScanMaxDepth} onChange={(e) => set("deepScanMaxDepth", Number(e.target.value))} />
              </Field>
              <Field label="Monitor snapshot interval (ms)" hint="How often processes, drivers and security settings are compared while monitoring runs (500–60000).">
                <input className="field" type="number" min={500} max={60000} step={500} value={form.monitoringIntervalMs} onChange={(e) => set("monitoringIntervalMs", Number(e.target.value))} />
              </Field>
              <Field label="Default export format" hint="Preselected on the Reports page.">
                <select className="field" value={form.exportFormat} onChange={(e) => set("exportFormat", e.target.value)}>
                  <option value="html">HTML report</option>
                  <option value="json">JSON export</option>
                  <option value="csv">CSV export</option>
                  <option value="javadto">Java DTOs</option>
                </select>
              </Field>
            </div>
          </div>
        </Card>

        <div className="col-span-12 flex flex-col gap-4 lg:col-span-6">
          <Card className="p-5">
            <SectionTitle>Exclusions</SectionTitle>
            <p className="mb-2 text-[12px] leading-relaxed text-muted">Folders listed here are skipped by file scans, game folder walks and allowlist path checks. Use them for large or noisy folders you trust (for example a modding tools directory).</p>
            <div className="flex gap-2">
              <input className="field font-mono !text-[12px]" placeholder="C:\Tools\MyModdingFolder" value={newExcl} onChange={(e) => setNewExcl(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addExclusion()} />
              <button type="button" className="btn" onClick={addExclusion}>
                Add
              </button>
            </div>
            <div className="mt-2.5 flex flex-col gap-1">
              {form.exclusions.length === 0 ? <div className="text-[12px] text-faint">No exclusions.</div> : null}
              {form.exclusions.map((ex) => (
                <div key={ex} className="flex items-center gap-2 rounded-lg border border-[var(--line)] px-2.5 py-1.5">
                  <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-soft">{ex}</span>
                  <button type="button" className="btn btn-sm btn-quiet" onClick={() => set("exclusions", form.exclusions.filter((x) => x !== ex))} aria-label="Remove exclusion">
                    <X size={12} />
                  </button>
                </div>
              ))}
            </div>
          </Card>

          <Card className="p-5">
            <SectionTitle>Exports and logging</SectionTitle>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Log level" hint="Local log: logs/dark-ac.log (JSON lines).">
                <select className="field" value={form.logLevel} onChange={(e) => set("logLevel", e.target.value)}>
                  <option value="debug">Debug</option>
                  <option value="info">Info</option>
                  <option value="warn">Warn</option>
                  <option value="error">Error</option>
                </select>
              </Field>
              <Field label="Rule definitions" hint="DARK AC works offline with the built-in rules and any pack you import. There is no automatic download.">
                <input className="field" value={form.updatedChecks ? "Updated definitions flag set" : "Built-in definitions (offline)"} readOnly />
              </Field>
            </div>
            <div className="mt-3">
              <InfoNote>
                <span className="inline-flex items-center gap-1.5"><Lock size={12} /> Privacy: usage telemetry is permanently disabled and cannot be enabled. DARK AC has no account, no subscription and no cloud sync. Only scans you explicitly export leave the application, to a path you choose.
                </span>
              </InfoNote>
            </div>
          </Card>
        </div>

        <Card className="col-span-12 p-5">
          <SectionTitle right={<span className="text-[11px] text-faint">{allow?.length ?? 0} entries</span>}>Allowlist (false-positive management)</SectionTitle>
          <p className="mb-3 max-w-4xl text-[12px] leading-relaxed text-muted">
            Allowlist entries downgrade matching findings to <strong className="font-medium text-soft">Information</strong> with an "allowlisted" tag and keep the original severity in the evidence. Entries are narrow: a SHA-256 covers one exact file, a path covers that path and everything below it, a process name covers processes with that exact name. The allowlist is applied by the Rust risk engine on every scan, live check and monitor event.
          </p>
          <div className="grid gap-2 md:grid-cols-[130px_1fr_1fr_auto]">
            <select className="field" value={awKind} onChange={(e) => setAwKind(e.target.value)}>
              <option value="sha256">SHA-256</option>
              <option value="path">Path</option>
              <option value="name">Process name</option>
            </select>
            <input className="field font-mono !text-[12px]" placeholder={awKind === "sha256" ? "64 hex characters" : awKind === "path" ? "C:\Program Files\OBS Studio" : "obs64.exe"} value={awValue} onChange={(e) => setAwValue(e.target.value)} spellCheck={false} />
            <input className="field" placeholder="Note (why is this a false positive?)" value={awNote} onChange={(e) => setAwNote(e.target.value)} />
            <button type="button" className="btn btn-primary" onClick={addAllow} disabled={!awValue.trim()}>
              Add entry
            </button>
          </div>
          {allow && allow.length > 0 ? (
            <div className="mt-3 overflow-hidden rounded-xl border border-[var(--line)]">
              <table className="tbl">
                <thead>
                  <tr>
                    <th className="w-[100px]">Kind</th>
                    <th>Value</th>
                    <th>Note</th>
                    <th className="w-[150px]">Added</th>
                    <th className="w-[60px]"></th>
                  </tr>
                </thead>
                <tbody>
                  {allow.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <span className="chip">{a.kind}</span>
                      </td>
                      <td className="break-all font-mono text-[11.5px]">{a.value}</td>
                      <td className="text-[11.5px] text-muted">{a.note || "—"}</td>
                      <td className="text-[11.5px]">{formatDateTime(a.createdAt)}</td>
                      <td>
                        <button type="button" className="btn btn-sm btn-quiet" onClick={() => removeAllow(a.id)} aria-label="Remove allowlist entry">
                          <X size={13} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="mt-3 text-[12px] text-faint">No allowlist entries yet. You can also add entries directly from the Investigation Center for a finding.</div>
          )}
        </Card>

        <Card className="col-span-12 p-5">
          <SectionTitle>Data management</SectionTitle>
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-[var(--line)] p-4">
              <div className="flex items-center gap-2 text-[13px] font-medium">
                <Database size={14} className="text-muted" /> Scan history
              </div>
              <p className="mt-1 text-[12px] leading-relaxed text-muted">Delete all stored scans and findings. Settings, the allowlist and imported rule packs are kept.</p>
              <button type="button" className={`btn btn-sm mt-3 ${confirmHistory ? "btn-danger" : ""}`} onClick={clearHistory} onBlur={() => setConfirmHistory(false)}>
                <Trash2 size={12} /> {confirmHistory ? "Click again to delete all scans" : "Clear scan history"}
              </button>
            </div>
            <div className="rounded-xl border border-[rgba(255,93,108,0.28)] p-4">
              <div className="flex items-center gap-2 text-[13px] font-medium text-[#ff9aa4]">
                <Trash2 size={14} /> Clear all DARK AC data
              </div>
              <p className="mt-1 text-[12px] leading-relaxed text-muted">Removes every scan, finding, setting, allowlist entry, game profile and imported rule pack from the local database, stops monitoring and restores defaults. This cannot be undone.</p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <input className="field !w-[250px] font-mono !text-[12px]" placeholder="Type: CLEAR ALL DARK AC DATA" value={confirmClearAll} onChange={(e) => setConfirmClearAll(e.target.value)} spellCheck={false} />
                <button type="button" className="btn btn-sm btn-danger" onClick={clearAll} disabled={confirmClearAll !== "CLEAR ALL DARK AC DATA"}>
                  Clear everything
                </button>
              </div>
            </div>
          </div>
          <p className="mt-3 flex items-center gap-1.5 text-[11px] text-faint">
            <Eye size={12} /> DARK AC does not store credentials, browser data, account identifiers or personal files. The database holds only what the scans produced and what you entered here.
          </p>
        </Card>

        <div className="col-span-12">
          <InfoNote>
            <span className="inline-flex items-center gap-1.5"><ShieldCheck size={12} /> Precedence reminder:</span> allowlisting never hides a Detection silently. Downgraded findings remain in the report as Information and keep their original severity, the allowlist entry and its note in the evidence.
          </InfoNote>
        </div>
      </div>
    </div>
  );
}

