import { useCallback, useEffect, useState } from "react";
import { Cpu, RefreshCw } from "lucide-react";
import type { HardwareInfo } from "../lib/types";
import { api, errorMessage } from "../lib/api";
import { formatDateTime, formatUptime } from "../lib/format";
import { Card, ErrorBanner, InfoNote, PageHeader, SectionTitle, Spinner, ToneDot } from "../components/ui";
import { BooleanChip } from "../components/ui";

function postureRow(label: string, value: boolean | null, goodWhenTrue: boolean, detail: string) {
  const tone = value === null ? "unknown" : (goodWhenTrue ? value : !value) ? "ok" : "warn";
  return (
    <div key={label} className="flex items-start gap-2.5 rounded-lg px-2 py-2 hover:bg-white/[0.03]">
      <span className="mt-1.5">
        <ToneDot tone={tone} />
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[12.5px] text-soft">{label}</span>
          <BooleanChip value={value} goodWhenTrue={goodWhenTrue} />
        </div>
        <div className="text-[11px] leading-relaxed text-faint">{detail}</div>
      </div>
    </div>
  );
}

export default function HardwareAnalysis() {
  const [data, setData] = useState<HardwareInfo | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setData(await api.getHardware());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div>
      <PageHeader
        title="Hardware Analysis"
        subtitle="Hardware, firmware and platform security state: SMBIOS identity, CPU and memory, GPU adapters, TPM, Secure Boot, test signing, HVCI, VBS, vulnerable driver blocklist, hypervisor presence and DMA remapping tables."
        actions={
          <button type="button" className="btn" onClick={load} disabled={loading}>
            <RefreshCw size={13} className={loading ? "spin" : ""} /> Refresh
          </button>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError("")} />

      {!data ? (
        <Spinner label="Reading firmware tables, CPU features and security posture…" />
      ) : (
        <div className="grid grid-cols-12 gap-4">
          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle>System</SectionTitle>
            <div className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-2 text-[12.5px]">
              <span className="text-muted">Computer name</span>
              <span className="text-soft">{data.system.computerName}</span>
              <span className="text-muted">User</span>
              <span className="text-soft">{data.system.userName}</span>
              <span className="text-muted">Operating system</span>
              <span className="text-soft">{data.system.osName} {data.system.osEdition} ({data.system.osVersion})</span>
              <span className="text-muted">Build / architecture</span>
              <span className="text-soft">{data.system.osBuild} · {data.system.osArch}</span>
              <span className="text-muted">Install date</span>
              <span className="text-soft">{formatDateTime(data.system.installDate)}</span>
              <span className="text-muted">Boot time / uptime</span>
              <span className="text-soft">{formatDateTime(data.system.bootTime)} · {formatUptime(data.system.uptimeSeconds)}</span>
              <span className="text-muted">Firmware type</span>
              <span className="text-soft">{data.posture.firmwareType ?? data.system.firmwareType ?? "unknown"}</span>
              <span className="text-muted">Scan elevated</span>
              <span className="text-soft">{data.system.isAdmin ? "yes" : "no (some sources are unavailable)"}</span>
            </div>
            <div className="divider my-4" />
            <SectionTitle>CPU, memory and graphics</SectionTitle>
            <div className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-2 text-[12.5px]">
              <span className="text-muted">CPU</span>
              <span className="text-soft">{data.cpuBrand || "unknown"}</span>
              <span className="text-muted">Logical processors</span>
              <span className="text-soft">{data.logicalCpus}</span>
              <span className="text-muted">Physical memory</span>
              <span className="text-soft">{data.totalMemoryMb >= 1024 ? `${(data.totalMemoryMb / 1024).toFixed(1)} GB` : `${data.totalMemoryMb} MB`}</span>
              <span className="text-muted">Displays / GPUs</span>
              <span className="text-soft">{data.gpus.length > 0 ? data.gpus.join(" · ") : "not enumerated"}</span>
            </div>
          </Card>

          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle right={<span className="text-[11px] text-faint">from the raw SMBIOS firmware table</span>}>SMBIOS / firmware identity</SectionTitle>
            <div className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-2 text-[12.5px]">
              {(
                [
                  ["BIOS vendor", data.smbios.biosVendor],
                  ["BIOS version", data.smbios.biosVersion],
                  ["BIOS date", data.smbios.biosDate],
                  ["System vendor", data.smbios.systemVendor],
                  ["System product", data.smbios.systemProduct],
                  ["System serial", data.smbios.systemSerial],
                  ["System UUID", data.smbios.systemUuid],
                  ["Board vendor", data.smbios.boardVendor],
                  ["Board product", data.smbios.boardProduct],
                  ["Board serial", data.smbios.boardSerial],
                ] as [string, string | null][]
              ).map(([k, v]) => (
                <div key={k} className="contents">
                  <span className="text-muted">{k}</span>
                  <span className="break-all font-mono text-[11.5px] text-soft">{v ?? "—"}</span>
                </div>
              ))}
            </div>
            <p className="mt-3 text-[11.5px] leading-relaxed text-faint">{data.smbiosNote || "SMBIOS strings are compared with OEM defaults where relevant. Serial numbers and UUIDs are used only locally in findings and reports."}</p>
            <div className="divider my-4" />
            <SectionTitle>TPM</SectionTitle>
            <div className="flex items-start gap-2.5 text-[12.5px]">
              <BooleanChip value={data.tpmPresent} onLabel="Present" offLabel="Not detected" />
              <span className="text-[11.5px] leading-relaxed text-muted">{data.tpmNote}</span>
            </div>
          </Card>

          <Card className="col-span-12 p-5 lg:col-span-6">
            <SectionTitle right={<span className="text-[11px] text-faint">live read-only checks</span>}>Platform security posture</SectionTitle>
            <div className="flex flex-col gap-0.5">
              {postureRow("Secure Boot", data.posture.secureBootEnabled, true, "UEFI SecureBoot variable and registry state. Secure Boot blocks unsigned boot components.")}
              {postureRow("Test Signing", data.posture.testSigning, false, "Kernel-mode code with test signatures can load while this boot option is on. Cheat drivers are sometimes test-signed.")}
              {postureRow("Kernel Debugging", data.posture.kernelDebugging, false, "Debug boot option allows a kernel debugger to attach to Windows.")}
              {postureRow("No Integrity Checks", data.posture.noIntegrityChecks, false, "Disables driver signature enforcement for this boot (nointegritychecks).")}
              {postureRow("Memory Integrity (HVCI)", data.posture.hvciEnabled, true, "Hypervisor-protected code integrity blocks unsigned or known-vulnerable drivers.")}
              {postureRow("Virtualization-Based Security (VBS)", data.posture.vbsEnabled, true, "Required for HVCI and credential guard.")}
              {postureRow("Vulnerable Driver Blocklist", data.posture.vulnerableDriverBlocklist, true, "Microsoft's list of known vulnerable drivers.")}
              {postureRow("Hypervisor Present", data.posture.hypervisorPresent, false, data.posture.hypervisorVendor ? `CPUID reports hypervisor vendor '${data.posture.hypervisorVendor}'. Common for Hyper-V, WSL2, virtualization and some anti-cheat.` : "CPUID hypervisor-present bit. Common for Hyper-V, WSL2, virtualization and some anti-cheat.")}
              {postureRow("DMA Remapping (DMAR/IVRS)", data.posture.dmaDmarTable === true || data.posture.dmaIvrsTable === true ? true : data.posture.dmaDmarTable === false && data.posture.dmaIvrsTable === false ? false : null, true, data.posture.ioMmuNote || "Presence of ACPI DMAR (Intel) or IVRS (AMD) tables used for IOMMU / DMA remapping.")}
            </div>
            {data.posture.systemStartOptions ? <p className="mt-2 break-all px-2 font-mono text-[10.5px] text-faint">SystemStartOptions: {data.posture.systemStartOptions}</p> : null}
          </Card>

          <Card className="col-span-12 overflow-hidden lg:col-span-6">
            <div className="px-5 pt-5">
              <SectionTitle right={<span className="text-[11px] text-faint">{data.usbDevices.length} devices</span>}>USB and removable device history</SectionTitle>
            </div>
            {data.usbDevices.length === 0 ? (
              <div className="px-5 pb-5">
                <InfoNote>No USB or removable storage entries were read from the registry. This can happen when the device history keys are empty or restricted.</InfoNote>
              </div>
            ) : (
              <div className="scroll max-h-[300px] overflow-auto">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th className="w-[78px]">Class</th>
                      <th>Name</th>
                      <th>Vendor / product</th>
                      <th>Serial</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.usbDevices.map((d) => (
                      <tr key={d.id}>
                        <td>
                          <span className="chip">{d.category}</span>
                        </td>
                        <td className="text-[var(--text)]">{d.friendlyName}</td>
                        <td className="text-[11.5px]">{[d.vendor, d.product].filter(Boolean).join(" / ") || "—"}</td>
                        <td className="max-w-[170px] truncate font-mono text-[11px]">{d.serial || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          {data.collectionIssues.length > 0 || data.system.collectionNotes.length > 0 ? (
            <Card className="col-span-12 p-5">
              <SectionTitle>Collection notes and issues</SectionTitle>
              <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-muted">
                {[...data.collectionIssues.map((i) => `${i.source}: ${i.reason}`), ...data.system.collectionNotes].map((n, i) => (
                  <li key={i}>{n}</li>
                ))}
              </ul>
            </Card>
          ) : null}

          <div className="col-span-12">
            <InfoNote>
              <span className="mr-1 inline-flex items-center gap-1"><Cpu size={12} /> Virtual machines and hypervisors are legitimate.</span>
              Running in a VM, having Hyper-V or WSL2 enabled, or using test signing for driver development are all normal. DARK AC explains each indicator instead of accusing. Firmware attestation, TPM quotes and IOMMU internals are not queried; DARK AC only reads documented tables and settings.
            </InfoNote>
          </div>
        </div>
      )}
    </div>
  );
}
