//! System, firmware and hardware information collection.

use crate::helpers::{
    file_name_of, hklm, is_elevated, read_smbios, reg_enum_subkeys_view, reg_get_string,
    reg_get_u32, VIEW_64,
};
use crate::security;
use crate::usb::enumerate_usb_devices;
use chrono::{DateTime, Duration, Utc};
use darkac_core::{CollectionIssue, HardwareInfo, SmbiosInfo, SystemInfo};
use std::mem::size_of;
use windows::Win32::System::SystemInformation::{
    GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};

const CURRENT_VERSION: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

/// Collect operating system identity, boot time, install date and key security flags.
pub fn collect_system_info() -> SystemInfo {
    let mut notes = Vec::new();
    let mut product =
        reg_get_string(hklm(), CURRENT_VERSION, "ProductName").unwrap_or_else(|| "Windows".into());
    let display_version = reg_get_string(hklm(), CURRENT_VERSION, "DisplayVersion")
        .or_else(|| reg_get_string(hklm(), CURRENT_VERSION, "ReleaseId"))
        .unwrap_or_default();
    let edition = reg_get_string(hklm(), CURRENT_VERSION, "EditionID").unwrap_or_default();
    let build = reg_get_string(hklm(), CURRENT_VERSION, "CurrentBuildNumber")
        .or_else(|| reg_get_string(hklm(), CURRENT_VERSION, "CurrentBuild"))
        .unwrap_or_default();
    let ubr = reg_get_u32(hklm(), CURRENT_VERSION, "UBR");

    // Windows 11 keeps the "Windows 10" ProductName value for compatibility.
    if let Ok(b) = build.parse::<u32>() {
        if b >= 22000 && product.contains("Windows 10") {
            product = product.replace("Windows 10", "Windows 11");
            notes.push(
                "ProductName reports Windows 10, but build >= 22000 identifies Windows 11.".into(),
            );
        }
    }
    let os_build = match ubr {
        Some(u) => format!("{}.{}", build, u),
        None => build.clone(),
    };
    let os_version = if display_version.is_empty() {
        build.clone()
    } else {
        display_version
    };
    let os_arch = match std::env::var("PROCESSOR_ARCHITECTURE")
        .unwrap_or_default()
        .as_str()
    {
        "AMD64" => "x64",
        "ARM64" => "ARM64",
        "x86" => "x86",
        other if !other.is_empty() => other,
        _ => "unknown",
    }
    .to_string();

    let install_date = reg_get_u32(hklm(), CURRENT_VERSION, "InstallDate")
        .and_then(|secs| DateTime::<Utc>::from_timestamp(secs as i64, 0))
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    if install_date.is_none() {
        notes.push("Windows InstallDate value is not present in the registry.".into());
    }

    let uptime_seconds = unsafe { GetTickCount64() / 1000 };
    let now = Utc::now();
    let boot_time = Some(
        (now - Duration::seconds(uptime_seconds as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    );
    let posture = security::collect_security_posture();

    SystemInfo {
        os_name: product,
        os_edition: edition,
        os_version,
        os_build,
        os_arch,
        computer_name: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN".into()),
        user_name: std::env::var("USERNAME").unwrap_or_else(|_| "UNKNOWN".into()),
        is_admin: is_elevated(),
        install_date,
        boot_time,
        uptime_seconds,
        scan_time: crate::helpers::now_rfc3339(),
        secure_boot_enabled: posture.secure_boot_enabled,
        firmware_type: posture.firmware_type.clone(),
        hypervisor_present: posture.hypervisor_present,
        collection_notes: notes,
    }
}

fn gpu_list() -> Vec<String> {
    let mut gpus = Vec::new();
    let class = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    for sub in reg_enum_subkeys_view(hklm(), class, VIEW_64) {
        if !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!("{}\\{}", class, sub);
        if let Some(desc) = reg_get_string(hklm(), &path, "DriverDesc") {
            if !desc.is_empty() && !gpus.contains(&desc) {
                gpus.push(desc);
            }
        }
    }
    gpus
}

fn total_memory_mb() -> u64 {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    unsafe {
        if GlobalMemoryStatusEx(&mut status).is_ok() {
            return status.ullTotalPhys / (1024 * 1024);
        }
    }
    0
}

/// Collect hardware, firmware (SMBIOS), GPU, memory and security posture information.
pub fn collect_hardware_info() -> HardwareInfo {
    let system = collect_system_info();
    let mut issues = Vec::new();
    let (smbios, smbios_note) = match read_smbios() {
        Some(info) => (
            info,
            "Firmware identity read from the SMBIOS table (GetSystemFirmwareTable).".to_string(),
        ),
        None => {
            issues.push(CollectionIssue::unavailable(
                "hardware",
                "SMBIOS table",
                "GetSystemFirmwareTable('RSMB') did not return a table.",
            ));
            (
                SmbiosInfo {
                    bios_vendor: None,
                    bios_version: None,
                    bios_date: None,
                    system_vendor: None,
                    system_product: None,
                    system_serial: None,
                    system_uuid: None,
                    board_vendor: None,
                    board_product: None,
                    board_serial: None,
                },
                "SMBIOS data is unavailable on this system.".to_string(),
            )
        }
    };
    let cpu_brand = reg_get_string(
        hklm(),
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        "ProcessorNameString",
    )
    .map(|s| s.trim().to_string())
    .unwrap_or_else(|| "Unknown CPU".into());
    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(0);
    let posture = security::collect_security_posture();
    let usb_devices = enumerate_usb_devices();

    HardwareInfo {
        system,
        smbios,
        smbios_note,
        cpu_brand,
        logical_cpus,
        total_memory_mb: total_memory_mb(),
        gpus: gpu_list(),
        tpm_present: None,
        tpm_note: "TPM state is not queried by DARK AC 1.0; see docs/DETECTION_COVERAGE.md.".into(),
        posture,
        usb_devices,
        collection_issues: issues,
    }
}

/// Short helper used by evidence lists.
pub fn exe_name(path: &str) -> String {
    file_name_of(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_info_is_plausible() {
        let s = collect_system_info();
        assert!(s.os_name.contains("Windows"));
        assert!(!s.os_build.is_empty());
        assert!(s.uptime_seconds > 0);
        assert!(s.boot_time.is_some());
        assert!(!s.scan_time.is_empty());
    }

    #[test]
    fn hardware_info_collects() {
        let h = collect_hardware_info();
        assert!(h.logical_cpus >= 1);
        assert!(h.total_memory_mb > 0);
        assert!(!h.cpu_brand.is_empty());
    }
}
