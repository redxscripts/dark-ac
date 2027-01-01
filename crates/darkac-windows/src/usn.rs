//! USN journal state queries (read-only) and mounted-folder enumeration.

use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstVolumeMountPointW, FindFirstVolumeW, FindNextVolumeMountPointW,
    FindNextVolumeW, FindVolumeClose, FindVolumeMountPointClose, FILE_ATTRIBUTE_NORMAL,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;

const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
const GENERIC_READ_AND_WRITE_FOR_QUERY: u32 = 0x8000_0000 | 0x4000_0000;

#[repr(C)]
#[derive(Default)]
struct UsnJournalDataV0 {
    journal_id: u64,
    first_usn: i64,
    next_usn: i64,
    lowest_valid_usn: i64,
    max_usn: i64,
    maximum_size: u64,
    allocation_delta: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsnVolumeState {
    pub volume: String,
    pub available: bool,
    pub journal_id: Option<u64>,
    pub first_usn: Option<i64>,
    pub next_usn: Option<i64>,
    pub lowest_valid_usn: Option<i64>,
    pub maximum_size: Option<u64>,
    pub allocation_delta: Option<u64>,
    pub error: Option<String>,
    pub access_denied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountedFolder {
    pub volume: String,
    pub mount_point: String,
}

fn volume_wide(volume: &str) -> Vec<u16> {
    let trimmed = volume.trim_end_matches('\\');
    format!("{}\\\\", trimmed)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

fn query_volume(volume: &str) -> UsnVolumeState {
    let mut state = UsnVolumeState {
        volume: volume.to_string(),
        available: false,
        journal_id: None,
        first_usn: None,
        next_usn: None,
        lowest_valid_usn: None,
        maximum_size: None,
        allocation_delta: None,
        error: None,
        access_denied: false,
    };
    let wide = volume_wide(volume);
    // Querying USN metadata requires GENERIC_READ|GENERIC_WRITE on the volume handle,
    // but DARK AC only ever issues FSCTL_QUERY_USN_JOURNAL (a read-only query).
    let handle = match unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ_AND_WRITE_FOR_QUERY,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    } {
        Ok(h) if h != INVALID_HANDLE_VALUE => h,
        Ok(_) => {
            state.error = Some("could not open volume handle".into());
            return state;
        }
        Err(e) => {
            let msg = e.to_string();
            state.access_denied = msg.to_ascii_lowercase().contains("denied")
                || msg.to_ascii_lowercase().contains("0x80070005");
            state.error = Some(format!("volume handle could not be opened: {}", e));
            return state;
        }
    };
    let mut data = UsnJournalDataV0::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some(&mut data as *mut _ as *mut c_void),
            std::mem::size_of::<UsnJournalDataV0>() as u32,
            Some(&mut returned),
            None,
        )
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    match ok {
        Ok(()) => {
            state.available = true;
            state.journal_id = Some(data.journal_id);
            state.first_usn = Some(data.first_usn);
            state.next_usn = Some(data.next_usn);
            state.lowest_valid_usn = Some(data.lowest_valid_usn);
            state.maximum_size = Some(data.maximum_size);
            state.allocation_delta = Some(data.allocation_delta);
        }
        Err(e) => {
            let msg = e.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("1179") || lower.contains("journal not active") {
                state.error = Some("no active USN journal on this volume".into());
            } else {
                state.access_denied = lower.contains("denied") || lower.contains("0x80070005");
                state.error = Some(format!("USN journal query failed: {}", msg.trim()));
            }
        }
    }
    state
}

fn volume_list(max: usize) -> Vec<String> {
    let mut vols = Vec::new();
    let mut buf = [0u16; 1024];
    unsafe {
        let find = match FindFirstVolumeW(&mut buf) {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            _ => return vols,
        };
        loop {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let vol = String::from_utf16_lossy(&buf[..end]);
            if !vol.is_empty() {
                vols.push(vol);
            }
            if vols.len() >= max || FindNextVolumeW(find, &mut buf).is_err() {
                break;
            }
        }
        let _ = FindVolumeClose(find);
    }
    vols
}

/// Query the USN journal state on every fixed volume. Requires elevation for the volume
/// handle; failures are recorded per volume and never reported as "clean".
pub fn query_usn_journals() -> Vec<UsnVolumeState> {
    volume_list(32).iter().map(|v| query_volume(v)).collect()
}

fn collect_mount_points(volume: &str) -> Vec<String> {
    let mut out = Vec::new();
    let wide: Vec<u16> = volume.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = [0u16; 1024];
    unsafe {
        let find = match FindFirstVolumeMountPointW(PCWSTR(wide.as_ptr()), &mut buf) {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            _ => return out,
        };
        loop {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            out.push(String::from_utf16_lossy(&buf[..end]));
            if out.len() >= 16 || FindNextVolumeMountPointW(find, &mut buf).is_err() {
                break;
            }
        }
        let _ = FindVolumeMountPointClose(find);
    }
    out
}

/// Volumes mounted inside folders (not assigned a drive letter). This setup is
/// uncommon for consumer PCs and is documented as part of some USN journal bypasses.
pub fn list_mounted_folders() -> Vec<MountedFolder> {
    let mut out = Vec::new();
    for vol in volume_list(64) {
        for mp in collect_mount_points(&vol) {
            out.push(MountedFolder {
                volume: vol.clone(),
                mount_point: mp,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_path_builder_adds_trailing_slashes() {
        let w = volume_wide("\\\\?\\Volume{abc}");
        let s = String::from_utf16_lossy(&w[..w.len() - 1]);
        assert!(s.ends_with("\\\\"));
    }

    #[test]
    fn query_does_not_panic() {
        let states = query_usn_journals();
        for s in &states {
            if !s.available {
                assert!(s.error.is_some(), "unavailable journal must carry a reason");
            }
        }
    }

    #[test]
    fn mount_points_enumerated() {
        let _ = list_mounted_folders();
    }
}
