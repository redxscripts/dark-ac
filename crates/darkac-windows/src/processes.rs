//! Process, module and command-line enumeration (read-only).

use crate::helpers::{filetime_to_dt, is_user_writable_path};
use crate::signature;
use darkac_core::{ModuleInfo, ProcessInfo};
use std::mem::size_of;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TokenUser, SID, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleFileNameExW, GetModuleInformation, LIST_MODULES_ALL, MODULEINFO,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

/// Query whether a process token is elevated and/or LocalSystem.
/// Uses only `OpenProcessToken` + `GetTokenInformation` (read-only, no memory access).
fn process_token_flags(process: HANDLE) -> (bool, bool) {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token).is_err() {
            return (false, false);
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let elevated = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
        .is_ok()
            && elevation.TokenIsElevated != 0;

        let mut is_system = false;
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed > 0 && needed <= 4096 {
            // Use usize storage so the buffer is suitably aligned for TOKEN_USER.
            let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr() as *mut _),
                needed,
                &mut needed,
            )
            .is_ok()
            {
                let user = &*(buf.as_ptr() as *const TOKEN_USER);
                let sid_ptr = user.User.Sid.0 as *const SID;
                if !sid_ptr.is_null() {
                    let sid = &*sid_ptr;
                    // LocalSystem is S-1-5-18: revision 1, one sub-authority,
                    // identifier authority 5 (NT AUTHORITY), RID 18.
                    is_system = sid.Revision == 1
                        && sid.SubAuthorityCount == 1
                        && sid.IdentifierAuthority.Value[5] == 5
                        && sid.SubAuthority[0] == 18;
                }
            }
        }
        let _ = CloseHandle(token);
        (elevated, is_system)
    }
}

fn wide_to_string(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Path of a process image, or None when access is denied / process is protected.
pub fn process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(h);
        if ok.is_ok() && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

fn process_start_time(handle: HANDLE) -> Option<String> {
    unsafe {
        let mut creation = windows::Win32::Foundation::FILETIME::default();
        let mut exit = windows::Win32::Foundation::FILETIME::default();
        let mut kernel = windows::Win32::Foundation::FILETIME::default();
        let mut user = windows::Win32::Foundation::FILETIME::default();
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        if ok.is_ok() {
            filetime_to_dt(creation).map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        } else {
            None
        }
    }
}

/// Enumerate running processes with image path, start time and cached signature status.
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    let mut out = Vec::new();
    unsafe {
        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(h) => h,
            Err(_) => return out,
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let name = wide_to_string(&entry.szExeFile);
                let mut path = None;
                let mut start_time = None;
                let mut is_elevated = false;
                let mut is_system = false;
                if pid != 0 {
                    if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                        start_time = process_start_time(h);
                        let (elevated, system) = process_token_flags(h);
                        is_elevated = elevated;
                        is_system = system;
                        let mut buf = [0u16; 1024];
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(
                            h,
                            PROCESS_NAME_WIN32,
                            windows::core::PWSTR(buf.as_mut_ptr()),
                            &mut len,
                        )
                        .is_ok()
                            && len > 0
                        {
                            path = Some(String::from_utf16_lossy(&buf[..len as usize]));
                        }
                        let _ = CloseHandle(h);
                    }
                }
                let signature = path.as_deref().map(signature::verify_cached);
                let in_user_writable_location =
                    path.as_deref().map(is_user_writable_path).unwrap_or(false);
                out.push(ProcessInfo {
                    pid,
                    parent_pid: entry.th32ParentProcessID,
                    name,
                    path,
                    start_time,
                    signature,
                    sha256: None,
                    command_line: None,
                    in_user_writable_location,
                    is_elevated,
                    is_system,
                    modules: Vec::new(),
                    modules_error: None,
                    remote_endpoints: Vec::new(),
                });
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    out
}

/// Enumerate loaded modules of a process using psapi. Requires PROCESS_QUERY_INFORMATION
/// and PROCESS_VM_READ; protected processes return an error that callers record as a
/// collection limitation.
pub fn enumerate_modules(pid: u32) -> Result<Vec<ModuleInfo>, String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
            .map_err(|e| format!("OpenProcess failed: {}", e))?;
        let mut needed: u32 = 0;
        let _ = EnumProcessModulesEx(
            handle,
            std::ptr::null_mut(),
            0,
            &mut needed,
            LIST_MODULES_ALL,
        );
        if needed == 0 {
            let _ = CloseHandle(handle);
            return Ok(Vec::new());
        }
        let count = (needed as usize / size_of::<HMODULE>()).min(4096);
        let mut modules: Vec<HMODULE> = vec![HMODULE::default(); count];
        let ok = EnumProcessModulesEx(
            handle,
            modules.as_mut_ptr(),
            (count * size_of::<HMODULE>()) as u32,
            &mut needed,
            LIST_MODULES_ALL,
        );
        if ok.is_err() {
            let _ = CloseHandle(handle);
            return Err("EnumProcessModulesEx failed".into());
        }
        let actual = (needed as usize / size_of::<HMODULE>()).min(count);
        let mut out = Vec::with_capacity(actual);
        for m in modules.into_iter().take(actual) {
            let mut buf = [0u16; 1024];
            let len = GetModuleFileNameExW(handle, m, &mut buf);
            if len == 0 {
                continue;
            }
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            let mut info = MODULEINFO::default();
            let size = if GetModuleInformation(handle, m, &mut info, size_of::<MODULEINFO>() as u32)
                .is_ok()
            {
                info.SizeOfImage as u64
            } else {
                0
            };
            let name = std::path::Path::new(&path)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| path.clone());
            out.push(ModuleInfo {
                name,
                in_user_writable_location: is_user_writable_path(&path),
                path,
                size,
                signature: None,
            });
        }
        let _ = CloseHandle(handle);
        Ok(out)
    }
}

/// Module list via a toolhelp snapshot (works for some processes where psapi is denied).
pub fn snapshot_modules(pid: u32) -> Vec<(String, String)> {
    let mut out = Vec::new();
    unsafe {
        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        {
            Ok(h) => h,
            Err(_) => return out,
        };
        let mut entry = MODULEENTRY32W {
            dwSize: size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        if Module32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                out.push((
                    wide_to_string(&entry.szModule),
                    wide_to_string(&entry.szExePath),
                ));
                if Module32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    out
}

/// Command line of a process (best effort; returns None when unavailable).
/// Uses NtQueryInformationProcess-free approach: read from WMI is avoided; instead
/// this returns None. Kept as a separate function so callers do not assume it works.
pub fn process_command_line(_pid: u32) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_contains_current_process() {
        let procs = enumerate_processes();
        assert!(procs.len() > 5, "expected several processes");
        let me = std::process::id();
        let mine = procs
            .iter()
            .find(|p| p.pid == me)
            .expect("current process must be listed");
        assert!(!mine.name.is_empty());
        assert!(mine
            .path
            .as_deref()
            .map(|p| p.to_ascii_lowercase().ends_with(".exe"))
            .unwrap_or(false));
    }

    #[test]
    fn modules_of_current_process_include_ntdll() {
        let mods = enumerate_modules(std::process::id()).expect("own modules must be readable");
        assert!(mods
            .iter()
            .any(|m| m.name.eq_ignore_ascii_case("ntdll.dll")));
    }

    #[test]
    fn bogus_pid_is_handled() {
        assert!(enumerate_modules(0xFFFF_FFF0).is_err());
        assert!(process_image_path(0xFFFF_FFF0).is_none());
    }

    #[test]
    fn token_flags_match_current_process_elevation() {
        let procs = enumerate_processes();
        let me = procs
            .iter()
            .find(|p| p.pid == std::process::id())
            .expect("current process must be listed");
        assert_eq!(me.is_elevated, crate::helpers::is_elevated());
        // A normal interactive user process is not LocalSystem; just ensure the
        // second query agrees with the snapshot on both flags.
        if let Ok(h) =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, std::process::id()) }
        {
            let (elevated, system) = process_token_flags(h);
            unsafe {
                let _ = CloseHandle(h);
            }
            assert_eq!(elevated, crate::helpers::is_elevated());
            assert_eq!(system, me.is_system);
        }
    }
}
