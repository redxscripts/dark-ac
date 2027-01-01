use crate::ctx::{FindingSink, ScanCtx};
use crate::util::{ev, mk};
use darkac_core::*;
use darkac_windows::helpers::{hklm, reg_get_string, reg_get_u32};
use darkac_windows::usn::list_mounted_folders;

/// System identity, hardware summary, security posture, USB history and mounted folders.
pub fn run(ctx: &mut ScanCtx, system: &SystemInfo, hardware: &HardwareInfo) {
    ctx.start_phase("system", "Reading Windows version and security posture");
    for issue in &hardware.collection_issues {
        ctx.issue(issue.clone());
    }
    let posture = &hardware.posture;

    // --- Windows version (Information) ---
    let mut f = mk(
        "INFO-WINDOWS-VERSION",
        Severity::Information,
        Confidence::Confirmed,
    );
    f.description = format!(
        "{} {} (build {}, {}).",
        system.os_name, system.os_edition, system.os_build, system.os_arch
    );
    f.why_flagged = "Windows identity captured as context for other findings.".into();
    f.explanation =
        "Information only: operating system identity does not change the integrity score.".into();
    for (label, value) in [
        ("ProductName", system.os_name.clone()),
        ("DisplayVersion", system.os_version.clone()),
        ("CurrentBuild.UBR", system.os_build.clone()),
        ("Architecture", system.os_arch.clone()),
        (
            "InstallDate",
            system
                .install_date
                .clone()
                .unwrap_or_else(|| "not recorded".into()),
        ),
        ("Computer", system.computer_name.clone()),
        ("User", system.user_name.clone()),
        ("Elevated scan", system.is_admin.to_string()),
    ] {
        f.evidence.push(ev(
            "system",
            label,
            value,
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        ));
    }
    if let Some(boot) = &system.boot_time {
        f.evidence.push(ev(
            "time",
            "Boot time",
            boot.clone(),
            "GetTickCount64 + system clock",
        ));
    }
    for note in &system.collection_notes {
        f.evidence.push(ev(
            "note",
            "Collection note",
            note.clone(),
            "system collector",
        ));
    }
    ctx.push(f);
    ctx.advance("System identity collected", &system.os_name);

    // --- Security posture (Information) ---
    let mut f = mk(
        "INFO-SECURITY-POSTURE",
        Severity::Information,
        Confidence::High,
    );
    f.why_flagged = "Platform security configuration collected for context.".into();
    f.explanation = "Information only: values reflect registry configuration (and ACPI/CPUID checks for IOMMU and hypervisor) at scan time.".into();
    let yn = |v: Option<bool>| match v {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "not readable",
    };
    f.evidence.push(ev(
        "security",
        "Secure Boot",
        yn(posture.secure_boot_enabled),
        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
    ));
    f.evidence.push(ev(
        "security",
        "Firmware type",
        posture
            .firmware_type
            .clone()
            .unwrap_or_else(|| "unknown".into()),
        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\PEFirmwareType",
    ));
    f.evidence.push(ev(
        "security",
        "Hypervisor",
        match posture.hypervisor_present {
            Some(true) => format!(
                "present ({})",
                posture
                    .hypervisor_vendor
                    .clone()
                    .unwrap_or_else(|| "unknown vendor".into())
            ),
            Some(false) => "not present".into(),
            None => "unknown".into(),
        },
        "CPUID leaf 1 / 0x40000000",
    ));
    f.evidence.push(ev(
        "security",
        "Memory integrity (HVCI)",
        yn(posture.hvci_enabled),
        "DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
    ));
    f.evidence.push(ev(
        "security",
        "Virtualization-based security (VBS)",
        yn(posture.vbs_enabled),
        "DeviceGuard",
    ));
    f.evidence.push(ev(
        "security",
        "Vulnerable driver blocklist",
        yn(posture.vulnerable_driver_blocklist),
        "Control\\CI\\Config",
    ));
    f.evidence.push(ev(
        "security",
        "IOMMU",
        format!(
            "DMAR={}, IVRS={}",
            posture.dma_dmar_table.unwrap_or(false),
            posture.dma_ivrs_table.unwrap_or(false)
        ),
        posture.io_mmu_note.clone(),
    ));
    f.evidence.push(ev(
        "security",
        "SystemStartOptions",
        posture
            .system_start_options
            .clone()
            .unwrap_or_else(|| "not readable".into()),
        "HKLM\\SYSTEM\\CurrentControlSet\\Control",
    ));
    f.evidence.push(ev(
        "hardware",
        "BIOS",
        format!(
            "{} {}",
            hardware.smbios.bios_vendor.clone().unwrap_or_default(),
            hardware.smbios.bios_version.clone().unwrap_or_default()
        )
        .trim()
        .to_string(),
        "SMBIOS",
    ));
    f.evidence.push(ev(
        "hardware",
        "System",
        format!(
            "{} {}",
            hardware.smbios.system_vendor.clone().unwrap_or_default(),
            hardware.smbios.system_product.clone().unwrap_or_default()
        )
        .trim()
        .to_string(),
        "SMBIOS",
    ));
    f.evidence.push(ev(
        "hardware",
        "CPU",
        format!("{} ({} logical)", hardware.cpu_brand, hardware.logical_cpus),
        "registry",
    ));
    f.evidence.push(ev(
        "hardware",
        "Memory",
        format!("{} MB", hardware.total_memory_mb),
        "GlobalMemoryStatusEx",
    ));
    for g in &hardware.gpus {
        f.evidence
            .push(ev("hardware", "GPU", g.clone(), "display adapter registry"));
    }
    ctx.push(f);

    // --- Kernel integrity findings ---
    let start_options = posture.system_start_options.clone().unwrap_or_default();
    if posture.test_signing == Some(true) {
        let mut f = mk(
            "T-TESTSIGNING-ENABLED",
            Severity::Detection,
            Confidence::Confirmed,
        );
        f.why_flagged = format!("SystemStartOptions contains TESTSIGNING: '{}'. With test signing on, unsigned kernel drivers can load.", start_options);
        f.evidence.push(ev(
            "registry",
            "SystemStartOptions",
            start_options.clone(),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemStartOptions",
        ));
        ctx.push(f);
    }
    if posture.kernel_debugging == Some(true) {
        let mut f = mk(
            "T-KERNEL-DEBUG-ENABLED",
            Severity::Detection,
            Confidence::Confirmed,
        );
        f.why_flagged = format!(
            "SystemStartOptions contains DEBUG: '{}'. Kernel debugging is enabled.",
            start_options
        );
        f.evidence.push(ev(
            "registry",
            "SystemStartOptions",
            start_options.clone(),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemStartOptions",
        ));
        ctx.push(f);
    }
    if posture.no_integrity_checks == Some(true) {
        let mut f = mk(
            "T-INTEGRITY-CHECKS-DISABLED",
            Severity::Detection,
            Confidence::Confirmed,
        );
        f.why_flagged = format!(
            "SystemStartOptions disables integrity checks: '{}'. Unsigned drivers can load.",
            start_options
        );
        f.evidence.push(ev(
            "registry",
            "SystemStartOptions",
            start_options.clone(),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemStartOptions",
        ));
        ctx.push(f);
    }
    if posture.system_start_options.is_none() {
        ctx.issue(CollectionIssue::degraded("kernel_integrity", "SystemStartOptions", "Boot options could not be read from the registry, so test signing and kernel debugging could not be verified.", false));
    }
    if posture.vulnerable_driver_blocklist == Some(false) {
        let mut f = mk(
            "W-VULN-BLOCKLIST-OFF",
            Severity::Warning,
            Confidence::Medium,
        );
        f.why_flagged = "VulnerableDriverBlocklistEnable is 0 or the value is absent on a system where the blocklist key exists.".into();
        f.evidence.push(ev(
            "registry",
            "VulnerableDriverBlocklistEnable",
            format!("{:?}", posture.vulnerable_driver_blocklist),
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        ));
        ctx.push(f);
    }
    if posture.uac_enable_lua == Some(0) {
        let mut f = mk("W-UAC-DISABLED", Severity::Warning, Confidence::Medium);
        f.why_flagged = "EnableLUA is 0: User Account Control is switched off.".into();
        f.evidence.push(ev(
            "registry",
            "EnableLUA",
            "0",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        ));
        ctx.push(f);
    }

    // --- Defender state (policy / service) ---
    let defender_off = reg_get_u32(
        hklm(),
        "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection",
        "DisableRealtimeMonitoring",
    ) == Some(1);
    let defender_policy_off = reg_get_u32(
        hklm(),
        "SOFTWARE\\Policies\\Microsoft\\Windows Defender",
        "DisableAntiSpyware",
    ) == Some(1)
        || reg_get_u32(
            hklm(),
            "SOFTWARE\\Microsoft\\Windows Defender",
            "DisableAntiSpyware",
        ) == Some(1);
    let windefend_start = darkac_windows::drivers::service_reg_u32("WinDefend", "Start");
    if defender_off || defender_policy_off || windefend_start == Some(4) {
        let mut f = mk(
            "W-DEFENDER-DISABLED",
            Severity::Warning,
            if defender_off {
                Confidence::High
            } else {
                Confidence::Medium
            },
        );
        f.why_flagged = match (defender_off, defender_policy_off, windefend_start) {
            (true, _, _) => {
                "Policy DisableRealtimeMonitoring is set to 1, so real-time protection is off."
                    .into()
            }
            (_, true, _) => "Policy DisableAntiSpyware is set to 1.".into(),
            (_, _, Some(4)) => "The WinDefend service Start value is 4 (disabled).".into(),
            _ => "Defender appears disabled.".into(),
        };
        f.explanation = "Warning: Defender can be turned off legitimately by third-party antivirus or a managed device policy. Confidence is higher when an explicit policy key disables real-time protection.".into();
        f.evidence.push(ev(
            "registry",
            "DisableRealtimeMonitoring",
            defender_off.to_string(),
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection",
        ));
        f.evidence.push(ev(
            "registry",
            "DisableAntiSpyware (policy)",
            defender_policy_off.to_string(),
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",
        ));
        f.evidence.push(ev(
            "service",
            "WinDefend Start",
            format!("{:?}", windefend_start),
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend",
        ));
        f.tags.push("legit-explanation".into());
        f.limitations = format!(
            "{} Third-party antivirus and managed policies commonly disable Defender.",
            f.limitations.trim()
        );
        ctx.push(f);
    }
    let _ = reg_get_string(
        hklm(),
        "SOFTWARE\\Microsoft\\Windows Defender",
        "ProductStatus",
    );
    ctx.advance(
        "Kernel integrity checks done",
        "test signing, debugging, HVCI, Defender",
    );

    // --- Mounted folders (USN bypass indicator, information) ---
    let mounted = list_mounted_folders();
    if !mounted.is_empty() {
        let mut f = mk(
            "INFO-USN-MOUNTED-FOLDER",
            Severity::Information,
            Confidence::High,
        );
        f.why_flagged = format!(
            "{} volume(s) are mounted inside folders instead of drive letters.",
            mounted.len()
        );
        f.explanation = "Information only: folder mount points are legitimate in many setups (recovery volumes, sandboxed folders). Some USN journal bypasses use them.".into();
        for m in mounted.iter().take(12) {
            f.evidence.push(ev(
                "volume",
                "Volume",
                m.volume.clone(),
                format!("mounted at {}", m.mount_point),
            ));
        }
        ctx.push(f);
    }

    // --- USB device history (Information) ---
    if !hardware.usb_devices.is_empty() {
        let mut f = mk("INFO-USB-HISTORY", Severity::Information, Confidence::High);
        f.why_flagged = format!(
            "{} USB device record(s) found in the registry.",
            hardware.usb_devices.len()
        );
        f.explanation =
            "Information only: USB history is context for device investigations.".into();
        for d in hardware.usb_devices.iter().take(20) {
            let name = if d.friendly_name.is_empty() {
                d.id.clone()
            } else {
                d.friendly_name.clone()
            };
            f.evidence.push(ev(
                "usb",
                format!("{} device", d.category),
                format!(
                    "{} | vendor {} | product {} | serial {}",
                    name, d.vendor, d.product, d.serial
                ),
                "HKLM\\SYSTEM\\CurrentControlSet\\Enum",
            ));
        }
        if hardware.usb_devices.len() > 20 {
            f.evidence.push(ev(
                "note",
                "More devices",
                format!(
                    "{} more device records not listed.",
                    hardware.usb_devices.len() - 20
                ),
                "USB enumeration",
            ));
        }
        ctx.push(f);
    }

    // --- Configuration checks: hosts, proxy/PAC, static DNS, firewall, PATH, Defender exclusions ---
    super::config::run(ctx);
}
