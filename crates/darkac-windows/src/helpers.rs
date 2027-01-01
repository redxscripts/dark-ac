use chrono::{DateTime, Utc};
use darkac_core::SmbiosInfo;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const VIEW_DEFAULT: u32 = 0;
pub const VIEW_64: u32 = KEY_WOW64_64KEY.0;
pub const VIEW_32: u32 = KEY_WOW64_32KEY.0;

pub fn widen(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn filetime_u64(ft: windows::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

pub fn filetime_to_dt(ft: windows::Win32::Foundation::FILETIME) -> Option<DateTime<Utc>> {
    darkac_forensics::prefetch::filetime_to_datetime(filetime_u64(ft))
}

/// Expand `%VAR%` references with the current process environment.
pub fn expand_env(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let name: String = chars[i + 1..i + 1 + end].iter().collect();
                if let Ok(val) = std::env::var(&name) {
                    out.push_str(&val);
                    i = i + end + 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

pub fn hklm() -> HKEY {
    HKEY_LOCAL_MACHINE
}
pub fn hkcu() -> HKEY {
    HKEY_CURRENT_USER
}
pub fn hkcr() -> HKEY {
    HKEY_CLASSES_ROOT
}

fn parse_string_bytes(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

/// Open a registry key in a specific view. Returns None when the key does not exist or is denied.
pub fn reg_open(root: HKEY, path: &str, view: u32) -> Option<HKEY> {
    let wide_path = widen(path);
    let mut hkey = HKEY::default();
    let flags = if view == 0 {
        KEY_READ
    } else {
        KEY_READ | windows::Win32::System::Registry::REG_SAM_FLAGS(view)
    };
    let status = unsafe { RegOpenKeyExW(root, PCWSTR(wide_path.as_ptr()), 0, flags, &mut hkey) };
    if status == ERROR_SUCCESS {
        Some(hkey)
    } else {
        None
    }
}

fn close(hkey: HKEY) {
    unsafe {
        let _ = RegCloseKey(hkey);
    }
}

/// Open a key, trying the 64-bit view first, then the 32-bit view, then the default view.
pub fn reg_open_any(root: HKEY, path: &str) -> Option<HKEY> {
    reg_open(root, path, VIEW_64)
        .or_else(|| reg_open(root, path, VIEW_32))
        .or_else(|| reg_open(root, path, VIEW_DEFAULT))
}

pub fn reg_get_raw_with(hkey: HKEY, value: &str) -> Option<(u32, Vec<u8>)> {
    let wide_name = widen(value);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            None,
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS || size > 64 * 1024 * 1024 {
        // Some values have size 0 and no data; treat those as missing for our purposes.
        return None;
    }
    let mut buf = vec![0u8; size as usize + 2];
    let mut size2 = size;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size2),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    buf.truncate(size2 as usize);
    Some((value_type.0, buf))
}

/// Query a string value. Handles REG_SZ and REG_EXPAND_SZ (expanded).
pub fn reg_get_string_with(hkey: HKEY, value: &str) -> Option<String> {
    let (ty, data) = reg_get_raw_with(hkey, value)?;
    if ty == REG_SZ.0 {
        Some(parse_string_bytes(&data))
    } else if ty == REG_EXPAND_SZ.0 {
        Some(expand_env(&parse_string_bytes(&data)))
    } else {
        None
    }
}

pub fn reg_get_u32_with(hkey: HKEY, value: &str) -> Option<u32> {
    let (ty, data) = reg_get_raw_with(hkey, value)?;
    if ty == REG_DWORD.0 && data.len() >= 4 {
        Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    } else if ty == REG_SZ.0 {
        parse_string_bytes(&data).trim().parse::<u32>().ok()
    } else {
        None
    }
}

pub fn reg_get_qword_with(hkey: HKEY, value: &str) -> Option<u64> {
    let (_, data) = reg_get_raw_with(hkey, value)?;
    if data.len() >= 8 {
        Some(u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]))
    } else {
        None
    }
}

fn with_key<T>(root: HKEY, path: &str, view: u32, f: impl FnOnce(HKEY) -> T) -> Option<T> {
    let hk = reg_open(root, path, view)?;
    let out = f(hk);
    close(hk);
    Some(out)
}

/// Query a string value; tries 64-bit view, then 32-bit view, then default.
pub fn reg_get_string(root: HKEY, path: &str, value: &str) -> Option<String> {
    for view in [VIEW_64, VIEW_32, VIEW_DEFAULT] {
        if let Some(v) = with_key(root, path, view, |hk| reg_get_string_with(hk, value)).flatten() {
            return Some(v);
        }
    }
    None
}

pub fn reg_get_u32(root: HKEY, path: &str, value: &str) -> Option<u32> {
    for view in [VIEW_64, VIEW_32, VIEW_DEFAULT] {
        if let Some(v) = with_key(root, path, view, |hk| reg_get_u32_with(hk, value)).flatten() {
            return Some(v);
        }
    }
    None
}

pub fn reg_get_raw(root: HKEY, path: &str, value: &str) -> Option<(u32, Vec<u8>)> {
    let hk = reg_open_any(root, path)?;
    let out = reg_get_raw_with(hk, value);
    close(hk);
    out
}

pub fn reg_key_exists(root: HKEY, path: &str) -> bool {
    for view in [VIEW_64, VIEW_DEFAULT, VIEW_32] {
        if let Some(hk) = reg_open(root, path, view) {
            close(hk);
            return true;
        }
    }
    false
}

pub fn reg_enum_subkeys(root: HKEY, path: &str) -> Vec<String> {
    for view in [VIEW_64, VIEW_DEFAULT, VIEW_32] {
        if let Some(keys) = with_key(root, path, view, enum_subkeys_h) {
            if !keys.is_empty() || view == VIEW_32 {
                return keys;
            }
            // An existing but empty key is valid; stop as soon as the key opened.
            return keys;
        }
    }
    Vec::new()
}

pub fn reg_enum_subkeys_view(root: HKEY, path: &str, view: u32) -> Vec<String> {
    with_key(root, path, view, enum_subkeys_h).unwrap_or_default()
}

fn enum_subkeys_h(hk: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    for index in 0..4096u32 {
        let mut name = [0u16; 512];
        let mut len = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                hk,
                index,
                windows::core::PWSTR(name.as_mut_ptr()),
                &mut len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            break;
        }
        out.push(String::from_utf16_lossy(&name[..len as usize]));
    }
    out
}

/// Enumerate all values under a key: (name, type, data).
pub fn reg_enum_values(root: HKEY, path: &str, view: u32) -> Vec<(String, u32, Vec<u8>)> {
    with_key(root, path, view, enum_values_h).unwrap_or_default()
}

fn enum_values_h(hk: HKEY) -> Vec<(String, u32, Vec<u8>)> {
    let mut out = Vec::new();
    for index in 0..8192u32 {
        let mut name = [0u16; 1024];
        let mut name_len = name.len() as u32;
        let mut value_type: u32 = 0;
        let mut size: u32 = 0;
        let status = unsafe {
            RegEnumValueW(
                hk,
                index,
                windows::core::PWSTR(name.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut value_type),
                None,
                Some(&mut size),
            )
        };
        if status != ERROR_SUCCESS {
            break;
        }
        if size > 32 * 1024 * 1024 {
            continue;
        }
        let mut data = vec![0u8; size as usize + 2];
        let mut size2 = size;
        let status = unsafe {
            RegEnumValueW(
                hk,
                index,
                windows::core::PWSTR(name.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut value_type),
                Some(data.as_mut_ptr()),
                Some(&mut size2),
            )
        };
        if status != ERROR_SUCCESS {
            continue;
        }
        data.truncate(size2 as usize);
        let value_name = if name_len == 0 {
            String::new()
        } else {
            String::from_utf16_lossy(&name[..name_len as usize])
        };
        out.push((value_name, value_type, data));
    }
    out
}

pub fn reg_value_to_string(ty: u32, data: &[u8]) -> Option<String> {
    if ty == REG_SZ.0 {
        Some(parse_string_bytes(data))
    } else if ty == REG_EXPAND_SZ.0 {
        Some(expand_env(&parse_string_bytes(data)))
    } else {
        None
    }
}

pub fn reg_value_to_u32(ty: u32, data: &[u8]) -> Option<u32> {
    if ty == REG_DWORD.0 && data.len() >= 4 {
        Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    } else {
        None
    }
}

/// True when the current process has an elevated token.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        let _ = windows::Win32::Foundation::CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

/// Read RawSMBIOSData through the documented GetSystemFirmwareTable API.
pub fn read_smbios() -> Option<SmbiosInfo> {
    use windows::Win32::System::SystemInformation::{
        GetSystemFirmwareTable, FIRMWARE_TABLE_PROVIDER,
    };
    const RSMB: u32 = 0x52534D42; // 'RSMB'
    let size = unsafe { GetSystemFirmwareTable(FIRMWARE_TABLE_PROVIDER(RSMB), 0, None) };
    if size == 0 || size > 16 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let got = unsafe { GetSystemFirmwareTable(FIRMWARE_TABLE_PROVIDER(RSMB), 0, Some(&mut buf)) };
    if got == 0 {
        return None;
    }
    buf.truncate(got as usize);
    darkac_forensics::smbios::parse_raw_smbios(&buf)
}

/// Best-effort display of a path's file name.
pub fn file_name_of(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string())
}

pub fn os_string_from_wide(mut units: Vec<u16>) -> String {
    while units.last() == Some(&0) {
        units.pop();
    }
    OsString::from_wide(&units).to_string_lossy().to_string()
}

/// Locations that normal users (and unprivileged programs) can write to.
/// Executables, modules, drivers and autoruns located here get extra scrutiny.
pub fn user_writable_roots() -> Vec<String> {
    let mut roots = Vec::new();
    for var in [
        "TEMP",
        "TMP",
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMDATA",
        "PUBLIC",
        "USERPROFILE",
    ] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                roots.push(v);
            }
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        roots.push(format!("{}\\Downloads", profile));
        roots.push(format!("{}\\Desktop", profile));
        roots.push(format!("{}\\Documents", profile));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        roots.push(format!(
            "{}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            appdata
        ));
    }
    if let Ok(pd) = std::env::var("PROGRAMDATA") {
        roots.push(format!(
            "{}\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
            pd
        ));
    }
    roots
}

/// True when the path is outside the protected system/vendor directories
/// (Windows, Program Files, ProgramData on the system drive). This is a location
/// heuristic, not an ACL evaluation.
pub fn is_user_writable_path(path: &str) -> bool {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    let system_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".into())
        .replace('/', "\\")
        .to_ascii_lowercase();
    let sys_drive = system_root.get(..2).unwrap_or("c:").to_string();
    // Protected system/vendor directories on the system drive are not user-writable.
    let trusted = [
        format!("{}\\windows\\", sys_drive),
        format!("{}\\program files\\", sys_drive),
        format!("{}\\program files (x86)\\", sys_drive),
        format!("{}\\programdata\\", sys_drive),
    ];
    if trusted.iter().any(|t| lower.starts_with(t)) {
        return false;
    }
    // AppData under any user profile is writable by that user, even when it is not
    // the profile of the user running DARK AC.
    if lower.contains("\\users\\") && lower.contains("\\appdata\\") {
        return true;
    }
    for root in user_writable_roots() {
        let r = root.replace('/', "\\").to_ascii_lowercase();
        let r = r.trim_end_matches('\\');
        if lower == r || lower.starts_with(&format!("{}\\", r)) {
            return true;
        }
    }
    // Everything else (custom folders such as C:\Tools, other volumes) is outside
    // the protected vendor directories and counts as writable by the local user.
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_environment_variables() {
        std::env::set_var("DARKAC_TEST_VAR", "C:\\Probe");
        assert_eq!(expand_env("%DARKAC_TEST_VAR%\\x.exe"), "C:\\Probe\\x.exe");
        assert_eq!(
            expand_env("no vars %NOPE_NOT_SET%"),
            "no vars %NOPE_NOT_SET%"
        );
    }

    #[test]
    fn classifies_user_writable_locations() {
        assert!(is_user_writable_path(
            "C:\\Users\\a\\AppData\\Local\\Temp\\x.exe"
        ));
        assert!(is_user_writable_path("C:\\Tools\\x.exe"));
        assert!(!is_user_writable_path("C:\\Windows\\System32\\ntdll.dll"));
        assert!(!is_user_writable_path("C:\\Program Files\\OBS\\obs64.exe"));
    }

    #[test]
    fn reads_a_well_known_registry_value() {
        // Every Windows install has a CurrentVersion key with SystemRoot.
        let root = reg_get_string(
            hklm(),
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            "SystemRoot",
        );
        assert!(root.is_some());
        assert!(reg_get_string(hklm(), "SOFTWARE\\DARKAC-DoesNotExist-Key", "x").is_none());
    }
}
