import { useEffect, useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Check, FolderPlus, Gamepad2, Layers, Play, Plus, RotateCw, X } from "lucide-react";
import type { GameAdapterInfo, ScanRequest } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { SCAN_CATEGORIES } from "../lib/format";
import { useScan } from "../hooks/useScan";
import { useApp } from "../context";
import { Card, ErrorBanner, InfoNote, PageHeader, SectionTitle, Seg } from "../components/ui";
import { ScanProgressView } from "../components/ScanProgress";
import { ScanResultPanel } from "../components/ScanResultPanel";

const DEEP_INCLUDES = [
  "Everything in Quick Scan",
  "Deep walk of AppData, LocalAppData, ProgramData, Public, Desktop, Documents, Downloads and Temp (bounded depth, noise folders skipped)",
  "Full game folder checks for every installed game: suspicious names and scripts, IOC and YARA-subset rule matching, mod/plugin review, baseline comparison",
  "Amcache.hve application inventory (read-only, parsed without loading the hive into Windows)",
  "USN journal state for every fixed volume (administrator rights needed to read it)",
];

export default function DeepScan() {
  const app = useApp();
  const scan = useScan(() => app.refreshDashboard());
  const [tab, setTab] = useState<"deep" | "custom">("deep");

  // Custom scan builder state
  const [games, setGames] = useState<GameAdapterInfo[]>([]);
  const [drives, setDrives] = useState<string[]>([]);
  const [selGames, setSelGames] = useState<string[]>([]);
  const [selCats, setSelCats] = useState<string[]>([]);
  const [selDrives, setSelDrives] = useState<string[]>([]);
  const [dirs, setDirs] = useState<string[]>([]);
  const [files, setFiles] = useState<string[]>([]);
  const [builderError, setBuilderError] = useState("");

  useEffect(() => {
    if (tab !== "custom" || games.length > 0) return;
    Promise.all([api.getGames(), api.listDrives()])
      .then(([g, d]) => {
        setGames(g);
        setDrives(d);
      })
      .catch((e) => setBuilderError(errorMessage(e)));
  }, [tab, games.length]);

  const request = useMemo<ScanRequest>(() => ({ mode: "custom", drives: selDrives, directories: dirs, files, games: selGames, categories: selCats }), [selDrives, dirs, files, selGames, selCats]);

  const toggle = (list: string[], value: string, set: (v: string[]) => void) => set(list.includes(value) ? list.filter((x) => x !== value) : [...list, value]);

  const addDirs = async () => {
    try {
      const picked = await open({ directory: true, multiple: true, title: "Select folders to scan" });
      if (!picked) return;
      const list = Array.isArray(picked) ? picked : [picked];
      setDirs((d) => Array.from(new Set([...d, ...list])));
    } catch (e) {
      setBuilderError(errorMessage(e));
    }
  };
  const addFiles = async () => {
    try {
      const picked = await open({ directory: false, multiple: true, title: "Select files to inspect" });
      if (!picked) return;
      const list = Array.isArray(picked) ? picked : [picked];
      setFiles((d) => Array.from(new Set([...d, ...list])));
    } catch (e) {
      setBuilderError(errorMessage(e));
    }
  };

  const beginDeep = () => void scan.start({ mode: "deep", drives: [], directories: [], files: [], games: [], categories: [] });
  const beginCustom = () => {
    setBuilderError("");
    void scan.start(request);
  };

  return (
    <div>
      <PageHeader
        title={tab === "deep" ? "Deep Scan" : "Custom Scan"}
        subtitle={tab === "deep" ? "A comprehensive, read-only examination of forensic artifacts, persistence, drivers, game folders and execution history. It takes longer than Quick Scan." : "Choose exactly what to examine: categories, games, drives, folders or single files. Only the selected work runs."}
        actions={
          scan.phase === "running" ? null : scan.phase === "done" ? (
            <>
              <button type="button" className="btn" onClick={scan.reset}>
                <RotateCw size={13} /> New scan
              </button>
              <button type="button" className="btn btn-primary" onClick={tab === "deep" ? beginDeep : beginCustom}>
                <Play size={13} /> Run again
              </button>
            </>
          ) : (
            <button type="button" className="btn btn-primary" onClick={tab === "deep" ? beginDeep : beginCustom}>
              {tab === "deep" ? <Layers size={14} /> : <Play size={14} />} {tab === "deep" ? "Start Deep Scan" : "Start Custom Scan"}
            </button>
          )
        }
      />

      <div className="mb-4">
        <Seg
          value={tab}
          onChange={(v) => setTab(v)}
          options={[
            { value: "deep", label: "Deep Scan" },
            { value: "custom", label: "Custom Scan" },
          ]}
        />
      </div>

      <ErrorBanner message={builderError} onDismiss={() => setBuilderError("")} />
      <ErrorBanner message={scan.error} onDismiss={() => scan.reset()} />

      {scan.phase === "idle" && tab === "deep" ? (
        <div className="grid grid-cols-12 gap-4">
          <Card className="col-span-12 p-5 lg:col-span-7">
            <SectionTitle>What Deep Scan examines</SectionTitle>
            <ul className="space-y-2">
              {DEEP_INCLUDES.map((c) => (
                <li key={c} className="flex items-start gap-2.5 text-[12.5px] leading-relaxed text-soft">
                  <Check size={14} className="mt-0.5 shrink-0 text-sev-ok" />
                  {c}
                </li>
              ))}
            </ul>
            <div className="divider my-4" />
            <SectionTitle>Engine limits</SectionTitle>
            <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-muted">
              <li>File heuristic findings are capped at 400 items per scan; files beyond the cap are still listed and a collection issue is recorded.</li>
              <li>Folder depth and the excluded folders come from Settings. Reparse points and junctions are skipped to avoid loops.</li>
              <li>Only files up to the hashing limit in Settings are hashed; YARA-subset content rules run on files up to 8 MB.</li>
            </ul>
          </Card>
          <div className="col-span-12 flex flex-col gap-4 lg:col-span-5">
            <InfoNote tone="warn">
              Deep Scan can take several minutes depending on how many files live in your user folders and game installations. Progress is real: it reflects finished work units reported by the scanner. You can cancel at any time; a cancelled scan is marked incomplete and its results are kept separate.
            </InfoNote>
            <InfoNote>No findings does not prove a PC is clean. User-mode inspection cannot see kernel-mode cheats, hidden hypervisors or firmware implants. Check the collection issues and limitations in every report.</InfoNote>
          </div>
        </div>
      ) : null}

      {scan.phase === "idle" && tab === "custom" ? (
        <div className="grid grid-cols-12 gap-4">
          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle right={<span className="text-[11px] text-faint">{selGames.length} selected</span>}>Games</SectionTitle>
            {games.length === 0 ? (
              <div className="flex items-center gap-2 text-[12px] text-muted">
                <Gamepad2 size={14} /> Loading game adapters…
              </div>
            ) : (
              <div className="grid grid-cols-2 gap-1.5">
                {games.map((g) => (
                  <label key={g.id} className="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-1.5 text-[12.5px] hover:bg-white/[0.04]">
                    <input type="checkbox" checked={selGames.includes(g.id)} onChange={() => toggle(selGames, g.id, setSelGames)} />
                    <span className="truncate text-soft">{g.name}</span>
                    {g.installed ? <span className="ml-auto text-[10px] uppercase tracking-wide text-sev-ok">installed</span> : null}
                  </label>
                ))}
              </div>
            )}
            <p className="mt-2 text-[11px] leading-relaxed text-muted">Selecting a game adds its adapter's full folder checks. With no game selected, every installed game is checked.</p>
          </Card>

          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle right={<span className="text-[11px] text-faint">{selCats.length} selected</span>}>Detection categories</SectionTitle>
            <div className="grid max-h-[240px] grid-cols-2 gap-1.5 overflow-y-auto pr-1 scroll">
              {SCAN_CATEGORIES.map((c) => (
                <label key={c.id} className="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-1.5 text-[12.5px] hover:bg-white/[0.04]">
                  <input type="checkbox" checked={selCats.includes(c.id)} onChange={() => toggle(selCats, c.id, setSelCats)} />
                  <span className="truncate text-soft">{c.label}</span>
                </label>
              ))}
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-muted">With no category selected, all categories run. System information is always collected.</p>
          </Card>

          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle right={<span className="text-[11px] text-faint">folders & drives</span>}>Targets</SectionTitle>
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <button type="button" className="btn btn-sm" onClick={addDirs}>
                <FolderPlus size={12} /> Add folders
              </button>
              {drives.map((d) => (
                <label key={d} className="chip cursor-pointer">
                  <input type="checkbox" checked={selDrives.includes(d)} onChange={() => toggle(selDrives, d, setSelDrives)} />
                  {d}
                </label>
              ))}
            </div>
            {dirs.length === 0 ? (
              <p className="text-[12px] text-muted">No folders selected. If no target or category is selected either, the scan uses the default locations.</p>
            ) : (
              <div className="flex flex-col gap-1">
                {dirs.map((d) => (
                  <div key={d} className="flex items-center gap-2 rounded-lg border border-[var(--line)] px-2.5 py-1.5">
                    <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-soft">{d}</span>
                    <button type="button" className="btn btn-sm btn-quiet" onClick={() => setDirs(dirs.filter((x) => x !== d))} aria-label="Remove folder">
                      <X size={12} />
                    </button>
                  </div>
                ))}
              </div>
            )}
            <p className="mt-2 text-[11px] leading-relaxed text-muted">Drives are walked to a shallow depth with noise folders skipped. Selecting any folder, drive or file replaces the default file locations with your targets.</p>
          </Card>

          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle right={<span className="text-[11px] text-faint">{files.length} files</span>}>Individual files</SectionTitle>
            <button type="button" className="btn btn-sm" onClick={addFiles}>
              <Plus size={12} /> Add files
            </button>
            <div className="mt-3 flex flex-col gap-1">
              {files.map((f) => (
                <div key={f} className="flex items-center gap-2 rounded-lg border border-[var(--line)] px-2.5 py-1.5">
                  <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-soft">{f}</span>
                  <button type="button" className="btn btn-sm btn-quiet" onClick={() => setFiles(files.filter((x) => x !== f))} aria-label="Remove file">
                    <X size={12} />
                  </button>
                </div>
              ))}
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-muted">Files are inspected read-only: name heuristics, script content, IOC and YARA-subset rules, SHA-256 and embedded signature. They are never opened or executed.</p>
          </Card>

          <div className="col-span-12">
            <InfoNote>
              Custom request: {selGames.length} game(s), {selCats.length} categor{selCats.length === 1 ? "y" : "ies"}, {dirs.length} folder(s), {files.length} file(s), {selDrives.length} drive(s).
              {selCats.length === 0 && selGames.length === 0 && dirs.length === 0 && files.length === 0 && selDrives.length === 0 ? " Nothing is selected, so the scan runs all categories with default locations (like a Deep Scan)." : ""}
            </InfoNote>
          </div>
        </div>
      ) : null}

      {scan.phase === "running" ? <ScanProgressView progress={scan.progress} onCancel={scan.cancel} /> : null}

      {scan.phase === "done" && scan.result ? <ScanResultPanel result={scan.result} /> : null}
    </div>
  );
}
