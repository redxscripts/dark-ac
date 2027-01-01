//! Windows Prefetch (.pf) parser.
//!
//! Layout reference: libyal/libscca "Windows Prefetch File (PF) format".
//! Supports uncompressed files and MAM-compressed files (Xpress Huffman,
//! decompressed with the documented ntdll `RtlDecompressBuffer` API).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const FILE_HEADER_LEN: usize = 0x54;
const FILE_INFO_MARKER: u32 = 0x41434353; // bytes "SCCA" read as little-endian u32

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PrefetchInfo {
    pub version: u32,
    pub executable_name: String,
    pub prefetch_hash: String,
    pub run_count: Option<u32>,
    /// RFC 3339 timestamps, newest first.
    pub last_run_times: Vec<String>,
    /// File names referenced by the prefetch entry (loaded DLLs and resources).
    pub loaded_paths: Vec<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrefetchError {
    #[error("file is too small to be a prefetch file")]
    TooSmall,
    #[error("missing SCCA signature")]
    BadSignature,
    #[error("unsupported prefetch version {0}")]
    UnsupportedVersion(u32),
    #[error("file information offsets are outside the file")]
    Truncated,
    #[error("unsupported MAM compression (flag 0x{0:02X})")]
    UnsupportedCompression(u8),
    #[error("MAM header is incomplete")]
    BadMamHeader,
    #[error("decompression failed with NTSTATUS 0x{0:08X}")]
    DecompressFailed(u32),
    #[error("declared uncompressed size is not plausible")]
    BadUncompressedSize,
}

/// Decompress a MAM-wrapped prefetch stream. Only called when the input starts with "MAM".
fn decompress_mam(raw: &[u8]) -> Result<Vec<u8>, PrefetchError> {
    if raw.len() < 8 {
        return Err(PrefetchError::BadMamHeader);
    }
    let flag = raw[3];
    if flag & 0x0f != 4 {
        return Err(PrefetchError::UnsupportedCompression(flag));
    }
    let header_len = if flag & 0x80 != 0 { 12 } else { 8 };
    if raw.len() <= header_len {
        return Err(PrefetchError::BadMamHeader);
    }
    let declared = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if declared == 0 || declared > 512 * 1024 * 1024 {
        return Err(PrefetchError::BadUncompressedSize);
    }
    let compressed = &raw[header_len..];
    let mut out = vec![0u8; declared as usize];
    let mut final_size: u32 = 0;
    // RtlDecompressBuffer cannot decode XPRESS Huffman (it fails with 0xC00000E8 on
    // every Windows 10 MAM prefetch file); RtlDecompressBufferEx needs a work-space buffer.
    let mut work_size: u32 = 0;
    let mut fragment_size: u32 = 0;
    // SAFETY: plain query for the required work-space sizes.
    let query =
        unsafe { RtlGetCompressionWorkSpaceSize(0x0004, &mut work_size, &mut fragment_size) };
    if query < 0 {
        return Err(PrefetchError::DecompressFailed(query as u32));
    }
    let mut workspace = vec![0u8; work_size.max(fragment_size).max(1) as usize];
    // SAFETY: all buffers are valid for the given lengths and the call is a pure decompression.
    let status = unsafe {
        RtlDecompressBufferEx(
            0x0004, // COMPRESSION_FORMAT_XPRESS_HUFF
            out.as_mut_ptr(),
            out.len() as u32,
            compressed.as_ptr() as *mut u8,
            compressed.len() as u32,
            &mut final_size,
            workspace.as_mut_ptr(),
        )
    };
    if status < 0 {
        return Err(PrefetchError::DecompressFailed(status as u32));
    }
    out.truncate(final_size.min(declared) as usize);
    Ok(out)
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlDecompressBufferEx(
        compression_format: u16,
        uncompressed_buffer: *mut u8,
        uncompressed_buffer_size: u32,
        compressed_buffer: *mut u8,
        compressed_buffer_size: u32,
        final_uncompressed_size: *mut u32,
        workspace: *mut u8,
    ) -> i32;
    fn RtlGetCompressionWorkSpaceSize(
        compression_format_and_engine: u16,
        compress_buffer_workspace_size: *mut u32,
        compress_fragment_workspace_size: *mut u32,
    ) -> i32;
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Params for the version-dependent part of the file information block.
fn run_layout(version: u32, metrics_offset: u32) -> Option<(usize, usize, usize)> {
    // Returns (first run time offset relative to file info, slot count, run count offset).
    match version {
        17 => Some((36, 1, 60)),
        23 => Some((44, 1, 68)),
        26 => Some((44, 8, 124)),
        30 => {
            if metrics_offset == 296 {
                Some((44, 8, 116))
            } else {
                Some((44, 8, 124))
            }
        }
        31 => Some((44, 8, 116)),
        _ => None,
    }
}

pub fn parse_prefetch(raw: &[u8]) -> Result<PrefetchInfo, PrefetchError> {
    let owned;
    let data: &[u8] = if raw.starts_with(b"MAM") {
        owned = decompress_mam(raw)?;
        &owned
    } else {
        raw
    };
    parse_uncompressed(data)
}

pub fn parse_uncompressed(data: &[u8]) -> Result<PrefetchInfo, PrefetchError> {
    if data.len() < FILE_HEADER_LEN + 0x88 {
        return Err(PrefetchError::TooSmall);
    }
    if u32_at(data, 4) != Some(FILE_INFO_MARKER) {
        return Err(PrefetchError::BadSignature);
    }
    let version = u32_at(data, 0).ok_or(PrefetchError::TooSmall)?;

    // Executable name: 60 bytes UTF-16LE at 0x10.
    let name_raw = &data[0x10..0x4c];
    let mut units: Vec<u16> = name_raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if let Some(pos) = units.iter().position(|&c| c == 0) {
        units.truncate(pos);
    }
    let executable_name = String::from_utf16_lossy(&units);
    let prefetch_hash = format!("{:08x}", u32_at(data, 0x4c).unwrap_or(0));

    let fi = FILE_HEADER_LEN;
    let metrics_offset = u32_at(data, fi).ok_or(PrefetchError::Truncated)?;
    let (run_off, slots, run_count_off) =
        run_layout(version, metrics_offset).ok_or(PrefetchError::UnsupportedVersion(version))?;

    let mut times: Vec<DateTime<Utc>> = Vec::new();
    for i in 0..slots {
        let ft = u64_at(data, fi + run_off + i * 8).unwrap_or(0);
        if let Some(dt) = filetime_to_datetime(ft) {
            if is_plausible_time(&dt) {
                times.push(dt);
            }
        }
    }
    times.sort();
    times.dedup();
    times.reverse();
    let last_run_times: Vec<String> = times.into_iter().map(|d| d.to_rfc3339()).collect();

    let run_count = u32_at(data, fi + run_count_off);

    // Loaded file names: UTF-16LE null-separated strings.
    let mut loaded_paths = Vec::new();
    let str_off = u32_at(data, fi + 16).unwrap_or(0) as usize;
    let str_size = u32_at(data, fi + 20).unwrap_or(0) as usize;
    if str_size > 0
        && str_size <= 4 * 1024 * 1024
        && str_off
            .checked_add(str_size)
            .map(|e| e <= data.len())
            .unwrap_or(false)
    {
        let region = &data[str_off..str_off + str_size];
        let mut current: Vec<u16> = Vec::new();
        for chunk in region.as_chunks::<2>().0 {
            let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
            if unit == 0 {
                if !current.is_empty() {
                    let s = String::from_utf16_lossy(&current);
                    if loaded_paths.len() < 400 {
                        loaded_paths.push(s);
                    }
                    current.clear();
                }
            } else if current.len() < 520 {
                current.push(unit);
            }
        }
    }

    Ok(PrefetchInfo {
        version,
        executable_name,
        prefetch_hash,
        run_count,
        last_run_times,
        loaded_paths,
    })
}

/// Convert a Windows FILETIME (100 ns ticks since 1601-01-01 UTC) to a UTC datetime.
pub fn filetime_to_datetime(ft: u64) -> Option<DateTime<Utc>> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    if secs <= 0 {
        return None;
    }
    DateTime::from_timestamp(secs, 0)
}

fn is_plausible_time(dt: &DateTime<Utc>) -> bool {
    let year = chrono::Datelike::year(dt);
    (1995..=2100).contains(&year)
}

/// Timestamp from raw FILETIME bytes (used for BAM and other registry records).
pub fn filetime_from_bytes(bytes: &[u8]) -> Option<DateTime<Utc>> {
    if bytes.len() < 8 {
        return None;
    }
    let ft = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    filetime_to_datetime(ft)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_utf16(buf: &mut [u8], off: usize, s: &str) {
        for (i, u) in s.encode_utf16().enumerate() {
            buf[off + i * 2..off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    /// FILETIME for 2026-01-15T12:00:00Z.
    fn ft_2026() -> u64 {
        let secs: i64 = 1768478400;
        ((secs + 11_644_473_600) as u64) * 10_000_000
    }
    fn ft_2025() -> u64 {
        let secs: i64 = 1735689600; // 2025-01-01T00:00:00Z
        ((secs + 11_644_473_600) as u64) * 10_000_000
    }

    fn synthetic_v30() -> Vec<u8> {
        let total_len = 0x54 + 0x80 + 256;
        let mut b = vec![0u8; total_len];
        put_u32(&mut b, 0, 30);
        b[4..8].copy_from_slice(b"SCCA");
        put_u32(&mut b, 0x0c, total_len as u32);
        put_utf16(&mut b, 0x10, "SUSPECT.EXE");
        put_u32(&mut b, 0x4c, 0xDEADBEEF);
        let fi = 0x54;
        put_u32(&mut b, fi, 304); // metrics offset -> variant 1
        put_u32(&mut b, fi + 16, (fi + 0xC0) as u32);
        put_u32(&mut b, fi + 20, 120);
        put_u64(&mut b, fi + 44, ft_2026()); // newest
        put_u64(&mut b, fi + 52, ft_2025());
        put_u32(&mut b, fi + 124, 7);
        // Strings region: two null-terminated UTF-16LE paths.
        let s_off = fi + 0xC0;
        put_utf16(&mut b, s_off, "\\VOLUME{01}\\TOOLS\\LOADER.DLL");
        // second string after 1 terminator
        let second = s_off + "\\VOLUME{01}\\TOOLS\\LOADER.DLL".len() * 2 + 2;
        put_utf16(&mut b, second, "\\VOLUME{01}\\TOOLS\\HELPER.DLL");
        b
    }

    #[test]
    fn parses_synthetic_v30_prefetch() {
        let info = parse_prefetch(&synthetic_v30()).unwrap();
        assert_eq!(info.version, 30);
        assert_eq!(info.executable_name, "SUSPECT.EXE");
        assert_eq!(info.prefetch_hash, "deadbeef");
        assert_eq!(info.run_count, Some(7));
        assert_eq!(info.last_run_times.len(), 2);
        assert!(info.last_run_times[0].starts_with("2026-01-15"));
        assert!(info.last_run_times[1].starts_with("2025-01-01"));
        assert_eq!(info.loaded_paths.len(), 2);
        assert!(info.loaded_paths[0].contains("LOADER.DLL"));
    }

    #[test]
    fn rejects_bad_signature() {
        let mut b = synthetic_v30();
        b[4] = b'X';
        assert_eq!(parse_prefetch(&b), Err(PrefetchError::BadSignature));
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut b = synthetic_v30();
        put_u32(&mut b, 0, 99);
        assert_eq!(
            parse_prefetch(&b),
            Err(PrefetchError::UnsupportedVersion(99))
        );
    }

    #[test]
    fn rejects_tiny_input() {
        assert_eq!(parse_prefetch(&[0u8; 8]), Err(PrefetchError::TooSmall));
    }

    #[test]
    fn rejects_bad_mam_flag() {
        let raw = b"MAM\x02\0\0\0\0rest";
        assert!(matches!(
            parse_prefetch(raw),
            Err(PrefetchError::UnsupportedCompression(2))
        ));
    }

    #[test]
    fn filetime_conversion() {
        let dt = filetime_to_datetime(ft_2025()).unwrap();
        assert_eq!(dt.to_rfc3339(), "2025-01-01T00:00:00+00:00");
        assert!(filetime_to_datetime(0).is_none());
    }

    #[test]
    fn parses_a_live_prefetch_file_when_present() {
        // Environment-dependent smoke test: passes on a clean non-Windows CI where the
        // folder does not exist, and validates real Windows files when they do.
        let dir = std::path::Path::new("C:\\Windows\\Prefetch");
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten().take(3) {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("pf"))
                != Some(true)
            {
                continue;
            }
            let bytes = match std::fs::read(&p) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let info =
                parse_prefetch(&bytes).unwrap_or_else(|e| panic!("failed to parse {:?}: {}", p, e));
            assert!(
                !info.executable_name.is_empty(),
                "executable name missing in {:?}",
                p
            );
            assert!(
                info.version == 17
                    || info.version == 23
                    || info.version == 26
                    || info.version == 30
                    || info.version == 31
            );
        }
    }
}
