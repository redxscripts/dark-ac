//! File metadata helpers (read-only).

use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::SystemTime;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
};

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const FILE_ATTRIBUTE_ENCRYPTED: u32 = 0x4000;

pub fn attributes_from_mask(mask: u32) -> Vec<String> {
    let mut out = Vec::new();
    if mask & FILE_ATTRIBUTE_READONLY != 0 {
        out.push("readonly".into());
    }
    if mask & FILE_ATTRIBUTE_HIDDEN != 0 {
        out.push("hidden".into());
    }
    if mask & FILE_ATTRIBUTE_SYSTEM != 0 {
        out.push("system".into());
    }
    if mask & FILE_ATTRIBUTE_ARCHIVE != 0 {
        out.push("archive".into());
    }
    if mask & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        out.push("reparse point".into());
    }
    if mask & FILE_ATTRIBUTE_SPARSE_FILE != 0 {
        out.push("sparse".into());
    }
    if mask & FILE_ATTRIBUTE_OFFLINE != 0 {
        out.push("offline".into());
    }
    if mask & FILE_ATTRIBUTE_ENCRYPTED != 0 {
        out.push("encrypted".into());
    }
    out
}

pub fn attributes_of(path: &Path) -> Vec<String> {
    std::fs::metadata(path)
        .map(|m| attributes_from_mask(m.file_attributes()))
        .unwrap_or_default()
}

pub fn system_time_rfc3339(t: SystemTime) -> Option<String> {
    let dt: chrono::DateTime<chrono::Utc> = t.into();
    Some(dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

pub fn created_rfc3339(meta: &std::fs::Metadata) -> Option<String> {
    meta.created().ok().and_then(system_time_rfc3339)
}

pub fn modified_rfc3339(meta: &std::fs::Metadata) -> Option<String> {
    meta.modified().ok().and_then(system_time_rfc3339)
}

pub fn is_hidden_or_system(mask: u32) -> bool {
    mask & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) != 0
}

/// One NTFS alternate data stream reported by `FindFirstStreamW` / `FindNextStreamW`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlternateDataStream {
    /// Full stream name as returned by Windows, for example `:Zone.Identifier:$DATA`.
    pub name: String,
    /// Stream size in bytes (0 when Windows reports an unknown/negative size).
    pub size: u64,
}

/// `WIN32_ERROR` codes that simply mean "this file has no named streams" or the
/// filesystem does not support streams (FAT/exFAT). They are not errors.
fn stream_error_is_absence(err: &windows::core::Error) -> bool {
    let code = (err.code().0 as u32) & 0xFFFF;
    // INVALID_FUNCTION, FILE_NOT_FOUND, NO_MORE_FILES, HANDLE_EOF, NOT_SUPPORTED, NO_MORE_ITEMS
    matches!(code, 1 | 2 | 18 | 38 | 50 | 259)
}

fn stream_data_to_entry(data: &WIN32_FIND_STREAM_DATA) -> AlternateDataStream {
    let end = data
        .cStreamName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(data.cStreamName.len());
    AlternateDataStream {
        name: String::from_utf16_lossy(&data.cStreamName[..end]),
        size: data.StreamSize.max(0) as u64,
    }
}

/// Enumerate NTFS alternate data streams of one file (read-only). The default
/// unnamed stream is included as `:$DATA`; callers decide which streams matter.
pub fn list_alternate_data_streams(path: &Path) -> Result<Vec<AlternateDataStream>, String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut data = WIN32_FIND_STREAM_DATA::default();
    let handle = match unsafe {
        FindFirstStreamW(
            PCWSTR(wide.as_ptr()),
            FindStreamInfoStandard,
            &mut data as *mut WIN32_FIND_STREAM_DATA as *mut c_void,
            0,
        )
    } {
        Ok(h) => h,
        Err(e) if stream_error_is_absence(&e) => return Ok(Vec::new()),
        Err(e) => return Err(format!("FindFirstStreamW failed: {}", e)),
    };
    let mut out = Vec::new();
    loop {
        out.push(stream_data_to_entry(&data));
        if out.len() >= 512 {
            break;
        }
        match unsafe {
            FindNextStreamW(
                handle,
                &mut data as *mut WIN32_FIND_STREAM_DATA as *mut c_void,
            )
        } {
            Ok(()) => {}
            Err(e) if stream_error_is_absence(&e) => break,
            Err(e) => {
                unsafe {
                    let _ = FindClose(handle);
                }
                return Err(format!("FindNextStreamW failed: {}", e));
            }
        }
    }
    unsafe {
        let _ = FindClose(handle);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_attribute_masks() {
        let attrs = attributes_from_mask(0x2 | 0x4 | 0x20);
        assert!(attrs.contains(&"hidden".to_string()));
        assert!(attrs.contains(&"system".to_string()));
        assert!(attrs.contains(&"archive".to_string()));
        assert!(is_hidden_or_system(0x2));
        assert!(!is_hidden_or_system(0x20));
    }

    #[test]
    fn reads_times_of_existing_file() {
        let p = std::env::current_exe().unwrap();
        let meta = std::fs::metadata(&p).unwrap();
        assert!(modified_rfc3339(&meta).is_some());
        assert!(!attributes_of(&p).is_empty());
    }

    #[test]
    fn enumerates_alternate_data_streams_when_supported() {
        let dir = std::env::temp_dir().join(format!("darkac-ads-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("stream-host.txt");
        std::fs::write(&file, b"base content").unwrap();
        // NTFS supports alternate data streams; FAT/exFAT does not. Only assert
        // the positive case when the test volume supports them.
        let stream_path = format!("{}:darkac_marker", file.display());
        if std::fs::write(&stream_path, b"stream payload").is_ok() {
            let streams = list_alternate_data_streams(&file).unwrap();
            assert!(
                streams
                    .iter()
                    .any(|s| s.name.to_ascii_lowercase().contains("darkac_marker")),
                "expected custom stream, got {:?}",
                streams
            );
            assert!(
                streams
                    .iter()
                    .any(|s| matches!(s.name.as_str(), "::$DATA" | ":$DATA")),
                "expected default stream, got {:?}",
                streams
            );
        }
        let missing = list_alternate_data_streams(&dir.join("does-not-exist.bin"));
        assert!(matches!(missing, Ok(ref v) if v.is_empty()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
