//! Scoped, read-only memory-region metadata inspection.
//!
//! Uses `VirtualQueryEx` to enumerate committed regions of one process and,
//! only for private executable regions, reads a bounded header (first 64 bytes
//! plus a 4-byte PE signature at `e_lfanew` when in range) to detect an
//! in-memory MZ/PE image. Nothing here writes memory, allocates in the target
//! process, injects code or touches threads. Access is limited to processes
//! the scanner explicitly selects (deep scan only) and may fail for protected
//! processes, which callers must report as collection issues rather than clean.

use std::mem::size_of;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleInformation, LIST_MODULES_ALL, MODULEINFO,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

/// Hard cap on regions enumerated per process.
pub const MAX_REGIONS_PER_PROCESS: usize = 8192;
/// Header bytes read (at most) from a private executable region.
pub const HEADER_READ_BYTES: usize = 64;
/// Maximum `e_lfanew` value followed for the PE signature check.
const MAX_PE_OFFSET: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRegion {
    pub base: u64,
    pub size: u64,
    /// Label such as `rwx`, `rx`, `rw`, `r`, `noaccess`, `guard+...`, `other`.
    pub protection: String,
    /// `private`, `mapped`, `image` or `unknown`.
    pub region_type: String,
    pub executable: bool,
    pub writable: bool,
    pub guard: bool,
    /// Present only for private executable regions whose first bytes were read:
    /// `mz` (MZ header) or `mz-pe` (MZ header plus PE signature).
    pub header: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ProcessMemory {
    pub regions: Vec<MemoryRegion>,
    /// True when enumeration stopped at `MAX_REGIONS_PER_PROCESS`.
    pub truncated: bool,
}

/// Decode a Windows page protection value into (label, executable, writable, guard).
pub fn protection_info(protect: u32) -> (String, bool, bool, bool) {
    let guard = protect & 0x100 != 0;
    let base = protect & 0xff;
    let (executable, writable, name) = match base {
        0x01 => (false, false, "noaccess"),
        0x02 => (false, false, "r"),
        0x04 => (false, true, "rw"),
        0x08 => (false, true, "writecopy"),
        0x10 => (true, false, "x"),
        0x20 => (true, false, "rx"),
        0x40 => (true, true, "rwx"),
        0x80 => (true, true, "xwritecopy"),
        _ => (false, false, "other"),
    };
    let label = if guard {
        format!("guard+{}", name)
    } else {
        name.to_string()
    };
    (label, executable, writable, guard)
}

/// Decode a MEMORY_BASIC_INFORMATION `Type` value.
pub fn region_type_label(ty: u32) -> &'static str {
    if ty == MEM_PRIVATE.0 {
        "private"
    } else if ty == MEM_MAPPED.0 {
        "mapped"
    } else if ty == MEM_IMAGE.0 {
        "image"
    } else {
        "unknown"
    }
}

unsafe fn read_bytes(handle: HANDLE, address: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut read = 0usize;
    ReadProcessMemory(
        handle,
        address as *const core::ffi::c_void,
        buf.as_mut_ptr() as *mut core::ffi::c_void,
        len,
        Some(&mut read),
    )
    .ok()?;
    if read == 0 {
        return None;
    }
    buf.truncate(read);
    Some(buf)
}

/// Inspect the header of a private executable region (bounded read).
unsafe fn read_private_header(handle: HANDLE, base: u64, size: u64) -> Option<String> {
    let len = (size as usize).clamp(2, HEADER_READ_BYTES);
    let head = read_bytes(handle, base, len)?;
    if head.len() < 2 || &head[0..2] != b"MZ" {
        return None;
    }
    if head.len() >= 0x40 {
        let e_lfanew = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as u64;
        if e_lfanew >= 0x40 && e_lfanew + 4 <= size && e_lfanew <= MAX_PE_OFFSET {
            if let Some(sig) = read_bytes(handle, base + e_lfanew, 4) {
                if sig.len() == 4 && &sig[0..4] == b"PE\0\0" {
                    return Some("mz-pe".into());
                }
            }
        }
    }
    Some("mz".into())
}

/// Enumerate committed memory regions of one process (read-only metadata).
/// Private executable regions also receive a bounded header check.
pub fn inspect_process_memory(pid: u32) -> Result<ProcessMemory, String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
            .map_err(|e| format!("OpenProcess failed: {}", e))?;
        let mut out = ProcessMemory::default();
        let mut address: usize = 0;
        loop {
            if out.regions.len() >= MAX_REGIONS_PER_PROCESS {
                out.truncated = true;
                break;
            }
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let written = VirtualQueryEx(
                handle,
                Some(address as *const core::ffi::c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if written == 0 {
                break;
            }
            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            if size == 0 {
                break;
            }
            if mbi.State == MEM_COMMIT {
                let protect = mbi.Protect.0;
                let (protection, executable, writable, guard) = protection_info(protect);
                let ty = region_type_label(mbi.Type.0);
                // Bounded header read only for private, committed, executable pages.
                let header = if executable && !guard && ty == "private" {
                    read_private_header(handle, base as u64, size as u64)
                } else {
                    None
                };
                out.regions.push(MemoryRegion {
                    base: base as u64,
                    size: size as u64,
                    protection,
                    region_type: ty.to_string(),
                    executable,
                    writable,
                    guard,
                    header,
                });
            }
            let next = base.saturating_add(size);
            if next <= address {
                break;
            }
            address = next;
        }
        let _ = CloseHandle(handle);
        Ok(out)
    }
}

/// Enumerate (base, size) ranges of the modules currently mapped in a process.
/// Used to decide whether an executable region is backed by a loaded module.
pub fn enumerate_module_ranges(pid: u32) -> Result<Vec<(u64, u64)>, String> {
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
        if EnumProcessModulesEx(
            handle,
            modules.as_mut_ptr(),
            (count * size_of::<HMODULE>()) as u32,
            &mut needed,
            LIST_MODULES_ALL,
        )
        .is_err()
        {
            let _ = CloseHandle(handle);
            return Err("EnumProcessModulesEx failed".into());
        }
        let actual = (needed as usize / size_of::<HMODULE>()).min(count);
        let mut out = Vec::with_capacity(actual);
        for m in modules.into_iter().take(actual) {
            let mut info = MODULEINFO::default();
            if GetModuleInformation(handle, m, &mut info, size_of::<MODULEINFO>() as u32).is_ok()
                && info.SizeOfImage > 0
            {
                out.push((info.lpBaseOfDll as usize as u64, info.SizeOfImage as u64));
            }
        }
        let _ = CloseHandle(handle);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_protection_and_region_types() {
        assert_eq!(protection_info(0x40), ("rwx".into(), true, true, false));
        assert_eq!(protection_info(0x20), ("rx".into(), true, false, false));
        assert_eq!(protection_info(0x04), ("rw".into(), false, true, false));
        assert_eq!(
            protection_info(0x01),
            ("noaccess".into(), false, false, false)
        );
        assert_eq!(
            protection_info(0x100 | 0x04),
            ("guard+rw".into(), false, true, true)
        );
        assert_eq!(protection_info(0), ("other".into(), false, false, false));
        assert_eq!(region_type_label(MEM_PRIVATE.0), "private");
        assert_eq!(region_type_label(MEM_MAPPED.0), "mapped");
        assert_eq!(region_type_label(MEM_IMAGE.0), "image");
        assert_eq!(region_type_label(0), "unknown");
    }

    #[test]
    fn inspects_own_process_regions_and_modules() {
        let me = std::process::id();
        let mem = inspect_process_memory(me).expect("own process must be inspectable");
        assert!(!mem.regions.is_empty());
        assert!(
            mem.regions.iter().any(|r| r.executable),
            "expected executable regions"
        );
        let modules = enumerate_module_ranges(me).expect("own modules must be readable");
        assert!(!modules.is_empty());
        // Executable image-backed regions should overlap at least one module range.
        let in_module = mem.regions.iter().any(|r| {
            r.executable
                && modules.iter().any(|&(b, s)| {
                    r.base < b.saturating_add(s) && b < r.base.saturating_add(r.size)
                })
        });
        assert!(
            in_module,
            "expected executable regions inside module ranges"
        );
    }

    #[test]
    fn invalid_pid_is_reported_as_error() {
        assert!(inspect_process_memory(0xFFFF_FFF0).is_err());
        assert!(enumerate_module_ranges(0xFFFF_FFF0).is_err());
    }
}
