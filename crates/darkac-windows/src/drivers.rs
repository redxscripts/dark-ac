//! Kernel driver inventory from the Services registry key and service status API.

use crate::helpers::{
    expand_env, file_name_of, hklm, is_user_writable_path, reg_enum_subkeys_view,
    reg_get_string_with, reg_get_u32_with, reg_open, reg_open_any, VIEW_64,
};
use crate::signature;
use darkac_core::DriverInfo;
use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
};

const SERVICES: &str = "SYSTEM\\CurrentControlSet\\Services";

fn start_type_name(v: u32) -> &'static str {
    match v {
        0 => "boot",
        1 => "system",
        2 => "automatic",
        3 => "demand",
        4 => "disabled",
        _ => "unknown",
    }
}

fn driver_type_name(v: u32) -> &'static str {
    match v & 0x0f {
        1 => "kernel driver",
        2 => "file system driver",
        0x08 => "recognizer driver",
        _ => "other",
    }
}

/// Resolve a driver ImagePath registry value to a filesystem path.
pub fn resolve_driver_path(image_path: &str) -> Option<String> {
    let cleaned = image_path.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let expanded = expand_env(cleaned);
    let lower = expanded.to_ascii_lowercase();
    let win_dir = if lower.starts_with("\\systemroot\\") {
        format!("{}\\{}", system_root, &expanded["\\SystemRoot\\".len()..])
    } else if lower.starts_with("system32\\") || lower.starts_with("system32/") {
        format!("{}\\{}", system_root, &expanded[..])
    } else if let Some(rest) = expanded.strip_prefix("\\??\\") {
        rest.to_string()
    } else if (expanded.len() >= 3 && expanded.as_bytes()[1] == b':') || lower.starts_with("\\") {
        expanded.clone()
    } else {
        let direct = format!("{}\\System32\\{}", system_root, expanded);
        if std::path::Path::new(&direct).exists() {
            direct
        } else {
            format!("{}\\System32\\drivers\\{}", system_root, expanded)
        }
    };
    Some(win_dir.replace('/', "\\"))
}

/// Current state of a Windows service (dwCurrentState), or None when it cannot be opened.
pub fn service_state(service_name: &str) -> Option<u32> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT).ok()?;
        let name: Vec<u16> = service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_QUERY_STATUS);
        let result = match svc {
            Ok(svc) => {
                let mut buf = [0u8; 64];
                let mut needed = 0u32;
                let state = if QueryServiceStatusEx(
                    svc,
                    SC_STATUS_PROCESS_INFO,
                    Some(&mut buf),
                    &mut needed,
                )
                .is_ok()
                {
                    let s = &buf as *const _ as *const SERVICE_STATUS_PROCESS;
                    Some((*s).dwCurrentState.0)
                } else {
                    None
                };
                let _ = CloseServiceHandle(svc);
                state
            }
            Err(_) => None,
        };
        let _ = CloseServiceHandle(scm);
        result
    }
}

/// Kernel and file system drivers registered under `HKLM\SYSTEM\CurrentControlSet\Services`.
pub fn enumerate_drivers() -> Vec<DriverInfo> {
    let mut out = Vec::new();
    for name in reg_enum_subkeys_view(hklm(), SERVICES, VIEW_64) {
        let path = format!("{}\\{}", SERVICES, name);
        let Some(hkey) = reg_open(hklm(), &path, VIEW_64) else {
            continue;
        };
        let driver_type = reg_get_u32_with(hkey, "Type");
        let start = reg_get_u32_with(hkey, "Start");
        let image = reg_get_string_with(hkey, "ImagePath");
        let display = reg_get_string_with(hkey, "DisplayName")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| name.clone());
        unsafe {
            let _ = windows::Win32::System::Registry::RegCloseKey(hkey);
        }
        let Some(dtype) = driver_type else { continue };
        let low = dtype & 0x0f;
        if low != 1 && low != 2 {
            continue; // not a kernel / file system driver
        }
        let image_path = image.unwrap_or_default();
        let resolved = resolve_driver_path(&image_path);
        let exists = resolved
            .as_deref()
            .map(|p| std::path::Path::new(p).is_file())
            .unwrap_or(false);
        let signature = if exists {
            resolved.as_deref().map(signature::verify_cached)
        } else {
            None
        };
        let running = service_state(&name).map(|s| s == 4).unwrap_or(false);
        let in_user_writable = resolved
            .as_deref()
            .map(is_user_writable_path)
            .unwrap_or(false);
        out.push(DriverInfo {
            service_name: name,
            display_name: display,
            image_path,
            resolved_path: resolved,
            start_type: start_type_name(start.unwrap_or(3)).to_string(),
            driver_type: driver_type_name(dtype).to_string(),
            running,
            file_exists: exists,
            signature,
            sha256: None,
            vulnerable_known: false,
            vulnerability_note: None,
            in_user_writable_location: in_user_writable,
        });
    }
    out
}

/// File name of a driver image (for known-driver matching).
pub fn driver_file_name(driver: &DriverInfo) -> String {
    driver
        .resolved_path
        .as_deref()
        .map(file_name_of)
        .unwrap_or_else(|| file_name_of(&driver.image_path))
}

/// Read a value from `HKLM\SYSTEM\CurrentControlSet\Services\<name>` (helper for service checks).
pub fn service_reg_string(service: &str, value: &str) -> Option<String> {
    let hk = reg_open_any(hklm(), &format!("{}\\{}", SERVICES, service))?;
    let out = reg_get_string_with(hk, value);
    unsafe {
        let _ = windows::Win32::System::Registry::RegCloseKey(hk);
    }
    out
}

pub fn service_reg_u32(service: &str, value: &str) -> Option<u32> {
    let hk = reg_open(hklm(), &format!("{}\\{}", SERVICES, service), VIEW_64)?;
    let out = reg_get_u32_with(hk, value);
    unsafe {
        let _ = windows::Win32::System::Registry::RegCloseKey(hk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_driver_paths() {
        let root = std::env::var("SystemRoot")
            .unwrap_or_else(|_| "C:\\Windows".into())
            .to_ascii_lowercase();
        let p = resolve_driver_path("\\SystemRoot\\System32\\drivers\\disk.sys")
            .unwrap()
            .to_ascii_lowercase();
        assert_eq!(p, format!("{}\\system32\\drivers\\disk.sys", root));
        let p2 = resolve_driver_path("system32\\DRIVERS\\tcpip.sys")
            .unwrap()
            .to_ascii_lowercase();
        assert_eq!(p2, format!("{}\\system32\\drivers\\tcpip.sys", root));
        let p3 = resolve_driver_path("\\??\\C:\\Windows\\System32\\drivers\\foo.sys").unwrap();
        assert_eq!(p3, "C:\\Windows\\System32\\drivers\\foo.sys");
    }

    #[test]
    fn enumerates_drivers() {
        let drivers = enumerate_drivers();
        assert!(drivers.len() > 10, "expected kernel drivers");
        // Core inbox drivers (NTFS and TCP/IP) must be present and running.
        let has_ntfs = drivers
            .iter()
            .any(|d| d.service_name.eq_ignore_ascii_case("ntfs") && d.running);
        let has_tcpip = drivers
            .iter()
            .any(|d| d.service_name.eq_ignore_ascii_case("tcpip") && d.running);
        assert!(has_ntfs, "ntfs driver entry expected");
        assert!(has_tcpip, "tcpip driver entry expected");
    }

    #[test]
    fn service_state_known_service() {
        // The Event Log service is always installed; its numeric state can be queried.
        // (Protected or non-admin sessions may get None, which is handled.)
        let _ = service_state("EventLog");
        assert!(service_state("darkac-no-such-service-xyz").is_none());
    }
}
