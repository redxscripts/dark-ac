//! Kernel integrity, firmware and platform security posture (read-only).

use crate::helpers::{hklm, reg_get_string, reg_get_u32};
use darkac_core::SecurityPosture;
use windows::Win32::System::SystemInformation::{GetSystemFirmwareTable, FIRMWARE_TABLE_PROVIDER};

const CONTROL: &str = "SYSTEM\\CurrentControlSet\\Control";

fn has_acpi_table(signature: &[u8; 4]) -> bool {
    let id = u32::from_be_bytes(*signature);
    let size = unsafe {
        GetSystemFirmwareTable(FIRMWARE_TABLE_PROVIDER(0x4143_5049 /* 'ACPI' */), id, None)
    };
    size > 0
}

#[cfg(target_arch = "x86_64")]
fn hypervisor_cpuid() -> (bool, Option<String>) {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    let leaf1 = __cpuid(1);
    let present = (leaf1.ecx & (1 << 31)) != 0;
    if !present {
        return (false, None);
    }
    let leaf = __cpuid_count(0x4000_0000, 0);
    let mut bytes = [0u8; 12];
    bytes[0..4].copy_from_slice(&leaf.ebx.to_le_bytes());
    bytes[4..8].copy_from_slice(&leaf.ecx.to_le_bytes());
    bytes[8..12].copy_from_slice(&leaf.edx.to_le_bytes());
    let vendor = String::from_utf8_lossy(&bytes)
        .trim_matches(char::from(0))
        .trim()
        .to_string();
    (
        true,
        if vendor.is_empty() {
            None
        } else {
            Some(vendor)
        },
    )
}

#[cfg(not(target_arch = "x86_64"))]
fn hypervisor_cpuid() -> (bool, Option<String>) {
    (false, None)
}

fn parse_start_options(options: &str, token: &str) -> Option<bool> {
    let upper = options.to_ascii_uppercase();
    let present = upper
        .split_whitespace()
        .any(|t| t == token || t.starts_with(&format!("{}=", token)));
    Some(present)
}

/// Collect security posture from documented registry values, ACPI tables and CPUID.
pub fn collect_security_posture() -> SecurityPosture {
    let start_options = reg_get_string(hklm(), CONTROL, "SystemStartOptions");
    let (test_signing, kernel_debugging, no_integrity_checks) = match &start_options {
        Some(opts) => (
            parse_start_options(opts, "TESTSIGNING"),
            parse_start_options(opts, "DEBUG"),
            Some(
                parse_start_options(opts, "NOINTEGRITYCHECKS").unwrap_or(false)
                    || parse_start_options(opts, "DISABLE_INTEGRITY_CHECKS").unwrap_or(false),
            ),
        ),
        None => (None, None, None),
    };

    let hvci = reg_get_u32(hklm(), "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", "Enabled").map(|v| v != 0);
    let vbs = reg_get_u32(
        hklm(),
        "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
        "EnableVirtualizationBasedSecurity",
    )
    .map(|v| v != 0);
    let blocklist = reg_get_u32(
        hklm(),
        "SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        "VulnerableDriverBlocklistEnable",
    )
    .map(|v| v != 0);
    let firmware_type = reg_get_u32(hklm(), CONTROL, "PEFirmwareType").map(|v| match v {
        1 => "BIOS (legacy)".to_string(),
        2 => "UEFI".to_string(),
        other => format!("Unknown ({})", other),
    });
    let secure_boot = reg_get_u32(
        hklm(),
        "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        "UEFISecureBootEnabled",
    )
    .map(|v| v == 1);
    let uac_enable_lua = reg_get_u32(
        hklm(),
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "EnableLUA",
    );
    let dmar = has_acpi_table(b"DMAR");
    let ivrs = has_acpi_table(b"IVRS");
    let (hypervisor_present, hypervisor_vendor) = hypervisor_cpuid();

    let io_mmu_note = if dmar || ivrs {
        "An ACPI IOMMU table (DMAR or IVRS) is present in firmware. Presence is an indicator only; DARK AC cannot verify from user mode whether the IOMMU is enabled or enforced.".to_string()
    } else {
        "No ACPI DMAR or IVRS IOMMU table was found. DMA-capable devices may not be isolated by an IOMMU. This is common on consumer systems.".to_string()
    };

    SecurityPosture {
        secure_boot_enabled: secure_boot,
        test_signing,
        kernel_debugging,
        no_integrity_checks,
        hvci_enabled: hvci,
        vbs_enabled: vbs,
        vulnerable_driver_blocklist: blocklist,
        firmware_type,
        dma_dmar_table: Some(dmar),
        dma_ivrs_table: Some(ivrs),
        hypervisor_present: Some(hypervisor_present),
        hypervisor_vendor,
        system_start_options: start_options,
        uac_enable_lua,
        io_mmu_note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_boot_options_tokens() {
        assert_eq!(
            parse_start_options("NOEXECUTE=OPTIN TESTSIGNING DEBUG", "TESTSIGNING"),
            Some(true)
        );
        assert_eq!(
            parse_start_options("NOEXECUTE=OPTIN", "TESTSIGNING"),
            Some(false)
        );
        assert_eq!(
            parse_start_options("DISABLE_INTEGRITY_CHECKS", "DISABLE_INTEGRITY_CHECKS"),
            Some(true)
        );
    }

    #[test]
    fn collects_posture_without_panicking() {
        let p = collect_security_posture();
        assert!(p.dma_dmar_table.is_some());
        assert!(p.io_mmu_note.contains("IOMMU"));
        if let Some(opts) = &p.system_start_options {
            assert!(!opts.is_empty());
        }
    }
}
