//! Offline static PE parser used by the file scanner.
//!
//! This module only reads bytes already loaded from disk. It never maps, loads,
//! executes or inspects an image in memory. The parser is deliberately bounded
//! and defensive: malformed files produce structured anomaly strings instead of
//! panics.

/// Maximum PE file size parsed by the scanner. Larger files are skipped with a
/// note in the scanner, not treated as clean.
pub const MAX_PE_PARSE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SECTIONS: usize = 96;
const MAX_IMPORT_DESCRIPTORS: usize = 512;
const MAX_IMPORTS: usize = 4096;
const MAX_EXPORT_NAMES: usize = 4096;
const MAX_CSTRING: usize = 512;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
const MIN_ENTROPY_SECTION_BYTES: u32 = 4096;

#[derive(Debug, Clone, Default)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

impl PeSection {
    pub fn readable(&self) -> bool {
        self.characteristics & 0x4000_0000 != 0
    }
    pub fn writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }
    pub fn executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }
    pub fn contains_rva(&self, rva: u32) -> bool {
        let span = self.virtual_size.max(self.raw_size);
        span > 0
            && rva >= self.virtual_address
            && (rva as u64) < self.virtual_address as u64 + span as u64
    }
}

#[derive(Debug, Clone, Default)]
pub struct PeInfo {
    /// File starts with the DOS `MZ` signature.
    pub has_mz: bool,
    /// The file has a structurally readable PE header (even if anomalies exist).
    pub valid_pe: bool,
    pub parse_error: Option<String>,
    pub is_dll: bool,
    pub machine: u16,
    pub optional_magic: u16,
    pub subsystem: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub section_count: usize,
    pub sections: Vec<PeSection>,
    pub imported_dlls: Vec<String>,
    pub imported_functions: Vec<String>,
    pub exported_functions: Vec<String>,
    pub forwarded_exports: Vec<String>,
    pub pdb_path: Option<String>,
    pub overlay_bytes: u64,
    pub structure_anomalies: Vec<String>,
    pub executable_section_anomalies: Vec<String>,
    pub import_anomalies: Vec<String>,
    pub file_size: u64,
}

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

fn cstring_at(data: &[u8], off: usize, max: usize) -> Option<String> {
    if off >= data.len() {
        return None;
    }
    let end = data[off..]
        .iter()
        .position(|&c| c == 0)
        .map(|p| off + p)
        .unwrap_or((off + max).min(data.len()));
    let end = end.min(off + max);
    if end <= off {
        return None;
    }
    Some(String::from_utf8_lossy(&data[off..end]).to_string())
}

fn section_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).to_string()
}

/// Shannon entropy over the raw bytes of a section.
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut e = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            e -= p * p.log2();
        }
    }
    e
}

fn rva_to_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if span == 0 {
            continue;
        }
        if rva >= s.virtual_address && (rva - s.virtual_address) < s.raw_size {
            return Some(s.raw_pointer as usize + (rva - s.virtual_address) as usize);
        }
    }
    None
}

fn read_cstring_rva(data: &[u8], sections: &[PeSection], rva: u32) -> Option<String> {
    let off = rva_to_offset(sections, rva)?;
    cstring_at(data, off, MAX_CSTRING)
}

fn parse_imports(
    data: &[u8],
    sections: &[PeSection],
    dir_rva: u32,
    dir_size: u32,
    is_pe32_plus: bool,
    info: &mut PeInfo,
) {
    if dir_rva == 0 || dir_size == 0 {
        return;
    }
    if dir_size > 16 * 1024 * 1024 {
        info.import_anomalies
            .push(format!("import directory size {} is implausible", dir_size));
        return;
    }
    let Some(dir_off) = rva_to_offset(sections, dir_rva) else {
        info.import_anomalies.push(format!(
            "import directory RVA 0x{:x} is not inside any section",
            dir_rva
        ));
        return;
    };
    let mut imported = std::collections::BTreeSet::new();
    for i in 0..MAX_IMPORT_DESCRIPTORS {
        let ent = dir_off + i * 20;
        let Some(original_first_thunk) = rd_u32(data, ent) else {
            info.import_anomalies
                .push("import descriptor table is truncated".into());
            return;
        };
        let timestamp = rd_u32(data, ent + 4).unwrap_or(0);
        let forwarder = rd_u32(data, ent + 8).unwrap_or(0);
        let name_rva = rd_u32(data, ent + 12).unwrap_or(0);
        let first_thunk = rd_u32(data, ent + 16).unwrap_or(0);
        if original_first_thunk == 0
            && timestamp == 0
            && forwarder == 0
            && name_rva == 0
            && first_thunk == 0
        {
            break;
        }
        if i == MAX_IMPORT_DESCRIPTORS - 1 {
            info.import_anomalies
                .push("import descriptor table exceeds the parser bound".into());
        }
        if let Some(dll) = read_cstring_rva(data, sections, name_rva) {
            if !dll.is_empty() && info.imported_dlls.len() < 256 {
                info.imported_dlls.push(dll);
            }
        } else {
            info.import_anomalies.push(format!(
                "import descriptor {} has an invalid DLL name RVA",
                i
            ));
        }
        let thunk_rva = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        if thunk_rva == 0 {
            continue;
        }
        let Some(mut thunk_off) = rva_to_offset(sections, thunk_rva) else {
            info.import_anomalies.push(format!(
                "import thunk table 0x{:x} is not mapped",
                thunk_rva
            ));
            continue;
        };
        let stride = if is_pe32_plus { 8 } else { 4 };
        for _ in 0..1024 {
            let raw = if is_pe32_plus {
                match rd_u64(data, thunk_off) {
                    Some(v) => v,
                    None => break,
                }
            } else {
                match rd_u32(data, thunk_off) {
                    Some(v) => v as u64,
                    None => break,
                }
            };
            if raw == 0 {
                break;
            }
            let ordinal_flag = if is_pe32_plus {
                0x8000_0000_0000_0000u64
            } else {
                0x8000_0000u64
            };
            if raw & ordinal_flag == 0 {
                let hint_name_rva = (raw & 0x7fff_ffff) as u32;
                if let Some(off) = rva_to_offset(sections, hint_name_rva) {
                    if let Some(name) = cstring_at(data, off.saturating_add(2), 256) {
                        if !name.is_empty() && info.imported_functions.len() < MAX_IMPORTS {
                            imported.insert(name.to_ascii_lowercase());
                            info.imported_functions.push(name);
                        }
                    }
                }
            }
            thunk_off = thunk_off.saturating_add(stride);
        }
    }
    if imported.contains("virtualallocex")
        && imported.contains("writeprocessmemory")
        && (imported.contains("createremotethread") || imported.contains("ntcreatethreadex"))
    {
        info.import_anomalies.push(
            "imports combine VirtualAllocEx, WriteProcessMemory and remote-thread creation APIs"
                .into(),
        );
    }
    if imported.contains("ntunmapviewofsection")
        && imported.contains("setthreadcontext")
        && (imported.contains("writeprocessmemory") || imported.contains("virtualallocex"))
    {
        info.import_anomalies.push(
            "imports combine NtUnmapViewOfSection, SetThreadContext and memory-write APIs (process-hollowing primitives)"
                .into(),
        );
    }
    if imported.contains("openprocess")
        && imported.contains("readprocessmemory")
        && imported.contains("writeprocessmemory")
    {
        info.import_anomalies
            .push("imports combine OpenProcess, ReadProcessMemory and WriteProcessMemory".into());
    }
}

fn parse_exports(
    data: &[u8],
    sections: &[PeSection],
    dir_rva: u32,
    dir_size: u32,
    info: &mut PeInfo,
) {
    if dir_rva == 0 || dir_size == 0 {
        return;
    }
    let Some(dir_off) = rva_to_offset(sections, dir_rva) else {
        info.structure_anomalies.push(format!(
            "export directory RVA 0x{:x} is not mapped",
            dir_rva
        ));
        return;
    };
    if dir_off + 40 > data.len() {
        info.structure_anomalies
            .push("export directory header is truncated".into());
        return;
    }
    let number_of_names = rd_u32(data, dir_off + 24)
        .unwrap_or(0)
        .min(MAX_EXPORT_NAMES as u32);
    let address_of_functions = rd_u32(data, dir_off + 28).unwrap_or(0);
    let address_of_names = rd_u32(data, dir_off + 32).unwrap_or(0);
    let address_of_name_ordinals = rd_u32(data, dir_off + 36).unwrap_or(0);
    if number_of_names == 0 {
        return;
    }
    let (Some(names_off), Some(ords_off), Some(funcs_off)) = (
        rva_to_offset(sections, address_of_names),
        rva_to_offset(sections, address_of_name_ordinals),
        rva_to_offset(sections, address_of_functions),
    ) else {
        info.structure_anomalies
            .push("export name or function table is not mapped".into());
        return;
    };
    let dir_end = dir_rva as u64 + dir_size.max(1) as u64;
    for i in 0..number_of_names as usize {
        let Some(name_rva) = rd_u32(data, names_off + i * 4) else {
            info.structure_anomalies
                .push("export name table is truncated".into());
            break;
        };
        let Some(ordinal) = rd_u16(data, ords_off + i * 2) else {
            break;
        };
        let Some(func_rva) = rd_u32(data, funcs_off + ordinal as usize * 4) else {
            info.structure_anomalies
                .push("export ordinal points outside the function table".into());
            break;
        };
        let Some(name) = read_cstring_rva(data, sections, name_rva) else {
            continue;
        };
        if func_rva as u64 >= dir_rva as u64 && (func_rva as u64) < dir_end {
            if let Some(forward) = read_cstring_rva(data, sections, func_rva) {
                if info.forwarded_exports.len() < 128 {
                    info.forwarded_exports
                        .push(format!("{} -> {}", name, forward));
                }
            }
        }
        if info.exported_functions.len() < MAX_EXPORT_NAMES {
            info.exported_functions.push(name);
        }
    }
}

fn parse_debug(data: &[u8], sections: &[PeSection], dir_rva: u32, dir_size: u32) -> Option<String> {
    if dir_rva == 0 || dir_size < 28 {
        return None;
    }
    let off = rva_to_offset(sections, dir_rva)?;
    let count = (dir_size / 28).min(16);
    for i in 0..count {
        let e = off + i as usize * 28;
        let debug_type = rd_u32(data, e + 12)?;
        let size_of_data = rd_u32(data, e + 16)? as usize;
        let address_of_raw_data = rd_u32(data, e + 24)? as usize;
        if debug_type != 2 || size_of_data < 24 || address_of_raw_data >= data.len() {
            continue;
        }
        if data.get(address_of_raw_data..address_of_raw_data + 4) != Some(b"RSDS") {
            continue;
        }
        let path_off = address_of_raw_data + 24;
        if let Some(path) = cstring_at(data, path_off, MAX_CSTRING) {
            if !path.trim().is_empty() {
                return Some(path);
            }
        }
    }
    None
}

/// Parse a PE image from bytes. `has_mz` is set whenever the file starts with MZ,
/// even if the rest of the header is malformed.
pub fn parse_pe(data: &[u8]) -> PeInfo {
    let mut info = PeInfo {
        has_mz: data.starts_with(b"MZ"),
        file_size: data.len() as u64,
        ..Default::default()
    };
    if !info.has_mz {
        info.parse_error = Some("missing MZ signature".into());
        return info;
    }
    if data.len() < 0x40 {
        info.parse_error = Some("DOS header is truncated".into());
        return info;
    }
    let pe_off = rd_u32(data, 0x3c).unwrap_or(0) as usize;
    if pe_off < 0x40
        || pe_off
            .checked_add(24)
            .map(|x| x > data.len())
            .unwrap_or(true)
    {
        info.parse_error = Some(format!("e_lfanew 0x{:x} is outside the file", pe_off));
        return info;
    }
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        info.parse_error = Some("PE signature is missing".into());
        return info;
    }
    let coff = pe_off + 4;
    let machine = rd_u16(data, coff).unwrap_or(0);
    let raw_section_count = rd_u16(data, coff + 2).unwrap_or(0) as usize;
    let opt_size = rd_u16(data, coff + 16).unwrap_or(0) as usize;
    let characteristics = rd_u16(data, coff + 18).unwrap_or(0);
    let opt = coff + 20;
    if opt_size < 96
        || opt
            .checked_add(opt_size)
            .map(|x| x > data.len())
            .unwrap_or(true)
    {
        info.parse_error = Some(format!(
            "optional header (size {}) is truncated or out of bounds",
            opt_size
        ));
        // Keep the COFF facts visible even when the optional header is broken.
        info.machine = machine;
        info.section_count = raw_section_count;
        return info;
    }
    let magic = rd_u16(data, opt).unwrap_or(0);
    let (is_pe32_plus, dir_base, dir_count_off) = match magic {
        0x10b => (false, opt + 96, opt + 92),
        0x20b => (true, opt + 112, opt + 108),
        _ => {
            info.machine = machine;
            info.section_count = raw_section_count;
            info.parse_error = Some(format!("unknown optional header magic 0x{:x}", magic));
            return info;
        }
    };
    info.machine = machine;
    info.optional_magic = magic;
    info.is_dll = characteristics & 0x2000 != 0;
    info.valid_pe = true;
    info.section_count = raw_section_count;
    info.entry_point_rva = rd_u32(data, opt + 16).unwrap_or(0);
    info.image_base = if is_pe32_plus {
        rd_u64(data, opt + 24).unwrap_or(0)
    } else {
        rd_u32(data, opt + 28).unwrap_or(0) as u64
    };
    info.subsystem = rd_u16(data, opt + 68).unwrap_or(0);
    info.size_of_image = rd_u32(data, opt + 56).unwrap_or(0);
    info.size_of_headers = rd_u32(data, opt + 60).unwrap_or(0);

    if raw_section_count == 0 || raw_section_count > MAX_SECTIONS {
        info.structure_anomalies.push(format!(
            "section count {} is outside the expected range 1..={}",
            raw_section_count, MAX_SECTIONS
        ));
    }
    if info.size_of_image == 0 {
        info.structure_anomalies.push("SizeOfImage is zero".into());
    }
    if info.size_of_headers as usize > data.len() || (info.size_of_headers as usize) < 0x40 {
        info.structure_anomalies.push(format!(
            "SizeOfHeaders {} is inconsistent with the file size {}",
            info.size_of_headers,
            data.len()
        ));
    }

    let sec_table = opt + opt_size;
    let sec_count = raw_section_count.min(MAX_SECTIONS);
    if sec_table
        .checked_add(sec_count * 40)
        .map(|x| x > data.len())
        .unwrap_or(true)
    {
        info.structure_anomalies
            .push("section table is truncated".into());
    }
    for i in 0..sec_count {
        let off = sec_table + i * 40;
        let Some(raw) = data.get(off..off + 40) else {
            break;
        };
        let name = section_name(&raw[0..8]);
        let virtual_size = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let virtual_address = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let raw_size = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let raw_pointer = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        let chars = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]);
        let start = raw_pointer as usize;
        let end = start.saturating_add(raw_size as usize);
        let ent = if raw_size > 0 && end <= data.len() && start <= data.len() {
            entropy(&data[start..end])
        } else {
            0.0
        };
        info.sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_pointer,
            characteristics: chars,
            entropy: ent,
        });
    }

    // Raw-bounds and overlap validation.
    for s in &info.sections {
        if s.raw_size > 0 && (s.raw_pointer as u64 + s.raw_size as u64) > data.len() as u64 {
            info.structure_anomalies.push(format!(
                "section '{}' raw data [0x{:x}, +0x{:x}) extends past end of file",
                s.name, s.raw_pointer, s.raw_size
            ));
        }
    }
    for i in 0..info.sections.len() {
        for j in (i + 1)..info.sections.len() {
            let a = &info.sections[i];
            let b = &info.sections[j];
            if a.raw_size == 0 || b.raw_size == 0 {
                continue;
            }
            let a0 = a.raw_pointer as u64;
            let a1 = a0 + a.raw_size as u64;
            let b0 = b.raw_pointer as u64;
            let b1 = b0 + b.raw_size as u64;
            if a0 < b1 && b0 < a1 {
                info.structure_anomalies.push(format!(
                    "sections '{}' and '{}' overlap in the raw file",
                    a.name, b.name
                ));
            }
        }
    }
    let max_virtual_end = info
        .sections
        .iter()
        .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
        .max()
        .unwrap_or(0);
    if info.size_of_image > 0 && max_virtual_end > info.size_of_image as u64 + 0x1000 {
        info.structure_anomalies.push(format!(
            "sections extend to RVA 0x{:x}, beyond SizeOfImage 0x{:x}",
            max_virtual_end, info.size_of_image
        ));
    }
    if info.entry_point_rva != 0 || (!info.is_dll && info.sections.iter().any(|s| s.executable())) {
        let inside_exec = info.sections.iter().any(|s| {
            s.executable()
                && s.virtual_size.max(s.raw_size) > 0
                && info.entry_point_rva >= s.virtual_address
                && (info.entry_point_rva as u64)
                    < s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64
        });
        if !inside_exec && !(info.is_dll && info.entry_point_rva == 0) {
            info.structure_anomalies.push(format!(
                "entry point RVA 0x{:x} is not inside an executable section",
                info.entry_point_rva
            ));
        }
    }
    for s in &info.sections {
        if s.executable() && s.writable() {
            info.executable_section_anomalies.push(format!(
                "section '{}' is writable and executable (W+X)",
                s.name
            ));
        }
        if s.executable()
            && s.raw_size >= MIN_ENTROPY_SECTION_BYTES
            && s.entropy >= HIGH_ENTROPY_THRESHOLD
        {
            info.executable_section_anomalies.push(format!(
                "executable section '{}' has high entropy {:.2} ({} raw bytes)",
                s.name, s.entropy, s.raw_size
            ));
        }
        if s.name.is_empty() && s.raw_size > 0 {
            info.structure_anomalies
                .push("a section has an empty name".into());
        }
    }

    // Data directories.
    let dir_count = rd_u32(data, dir_count_off).unwrap_or(0).min(16) as usize;
    let mut dirs: Vec<(u32, u32)> = Vec::with_capacity(dir_count);
    for i in 0..dir_count {
        let p = dir_base + i * 8;
        if p + 8 > opt + opt_size {
            break;
        }
        let rva = rd_u32(data, p).unwrap_or(0);
        let size = rd_u32(data, p + 4).unwrap_or(0);
        dirs.push((rva, size));
    }
    let sections_snapshot = info.sections.clone();
    if let Some(&(rva, size)) = dirs.get(1) {
        parse_imports(data, &sections_snapshot, rva, size, is_pe32_plus, &mut info);
    }
    if let Some(&(rva, size)) = dirs.first() {
        parse_exports(data, &sections_snapshot, rva, size, &mut info);
    }
    if let Some(&(rva, size)) = dirs.get(6) {
        info.pdb_path = parse_debug(data, &sections_snapshot, rva, size);
    }

    // Overlay: bytes after the end of headers, all sections, and the certificate table.
    let mut end = info.size_of_headers as u64;
    for s in &info.sections {
        if s.raw_size > 0 {
            end = end.max(s.raw_pointer as u64 + s.raw_size as u64);
        }
    }
    if let Some(&(sec_off, sec_size)) = dirs.get(4) {
        if sec_off > 0 && sec_size > 0 {
            let sec_end = sec_off as u64 + sec_size as u64;
            if sec_end <= data.len() as u64 {
                end = end.max(sec_end);
            }
        }
    }
    if (data.len() as u64) > end {
        info.overlay_bytes = data.len() as u64 - end;
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_pe_and_truncated_mz() {
        let a = parse_pe(b"hello world");
        assert!(!a.has_mz);
        assert!(!a.valid_pe);
        assert!(a.parse_error.is_some());

        let mut b = vec![0u8; 0x80];
        b[0] = b'M';
        b[1] = b'Z';
        let p = parse_pe(&b);
        assert!(p.has_mz);
        assert!(!p.valid_pe);
        assert!(p.parse_error.unwrap().contains("e_lfanew"));
    }

    #[test]
    fn entropy_is_bounded() {
        assert_eq!(entropy(b""), 0.0);
        assert!(entropy(&[0u8; 4096]) < 0.01);
        let varied: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((entropy(&varied) - 8.0).abs() < 0.001);
    }

    #[test]
    fn parses_current_executable() {
        let path = std::env::current_exe().expect("current exe");
        let data = std::fs::read(&path).expect("read current exe");
        let pe = parse_pe(&data);
        assert!(pe.valid_pe, "parse error: {:?}", pe.parse_error);
        assert!(pe.has_mz);
        assert!(!pe.sections.is_empty());
        assert!(pe.size_of_image > 0);
        assert!(pe
            .imported_dlls
            .iter()
            .any(|d| d.to_ascii_lowercase().contains("kernel32")));
    }

    /// Build a minimal syntactically valid PE32+ image in memory for anomaly tests.
    fn minimal_pe(section_chars: u32, entry_rva: u32) -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        d[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        d[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        d[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        d[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
        d[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        d[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        d[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        d[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        d[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 240;
        d[sec..sec + 6].copy_from_slice(b".text\0");
        d[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        d[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        d[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        d[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        d[sec + 36..sec + 40].copy_from_slice(&section_chars.to_le_bytes());
        d.resize(0x400, 0);
        d
    }

    #[test]
    fn detects_wx_section_and_bad_entry_point() {
        let normal = minimal_pe(0x6000_0020, 0x1000);
        let p = parse_pe(&normal);
        assert!(p.valid_pe);
        assert!(
            p.structure_anomalies.is_empty(),
            "{:?}",
            p.structure_anomalies
        );
        assert!(p.executable_section_anomalies.is_empty());

        let wx = minimal_pe(0xe000_0020, 0x1000);
        let p = parse_pe(&wx);
        assert!(p
            .executable_section_anomalies
            .iter()
            .any(|a| a.contains("W+X")));

        let bad_entry = minimal_pe(0x6000_0020, 0x9000);
        let p = parse_pe(&bad_entry);
        assert!(p
            .structure_anomalies
            .iter()
            .any(|a| a.contains("entry point")));
    }

    // The synthetic image maps section raw bytes 0x200..0x400 at RVA 0x1000..0x1200.
    fn rva_raw(rva: u32) -> usize {
        0x200 + (rva as usize - 0x1000)
    }
    fn put_rva(d: &mut [u8], rva: u32, bytes: &[u8]) {
        let o = rva_raw(rva);
        d[o..o + bytes.len()].copy_from_slice(bytes);
    }
    fn put_cstr_rva(d: &mut [u8], rva: u32, s: &str) {
        put_rva(d, rva, s.as_bytes());
        let o = rva_raw(rva) + s.len();
        d[o] = 0;
    }
    fn set_dir(d: &mut [u8], index: usize, rva: u32, size: u32) {
        let at = 0x98 + 112 + index * 8;
        d[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        d[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
    }

    #[test]
    fn parses_imports_and_flags_injection_primitives() {
        let mut d = minimal_pe(0x6000_0020, 0x1000);
        // Import directory: one descriptor (plus null terminator), size 40.
        set_dir(&mut d, 1, 0x1000, 40);
        // ILT at 0x1040 with three hint/name RVAs, IAT at 0x1060, DLL name at 0x10C0.
        put_rva(&mut d, 0x1040, &0x10E0u64.to_le_bytes());
        put_rva(&mut d, 0x1048, &0x1100u64.to_le_bytes());
        put_rva(&mut d, 0x1050, &0x1120u64.to_le_bytes());
        put_rva(&mut d, 0x1058, &0u64.to_le_bytes());
        let mut desc = [0u8; 20];
        desc[0..4].copy_from_slice(&0x1040u32.to_le_bytes());
        desc[12..16].copy_from_slice(&0x10C0u32.to_le_bytes());
        desc[16..20].copy_from_slice(&0x1060u32.to_le_bytes());
        put_rva(&mut d, 0x1000, &desc);
        put_cstr_rva(&mut d, 0x10C0, "evil.dll");
        for (rva, name) in [
            (0x10E0u32, "VirtualAllocEx"),
            (0x1100, "WriteProcessMemory"),
            (0x1120, "CreateRemoteThread"),
        ] {
            put_rva(&mut d, rva, &[0, 0]);
            put_cstr_rva(&mut d, rva + 2, name);
        }
        let p = parse_pe(&d);
        assert!(p.valid_pe, "{:?}", p.parse_error);
        assert_eq!(p.imported_dlls, vec!["evil.dll"]);
        assert!(p.imported_functions.iter().any(|f| f == "VirtualAllocEx"));
        assert!(p
            .imported_functions
            .iter()
            .any(|f| f == "WriteProcessMemory"));
        assert!(p
            .imported_functions
            .iter()
            .any(|f| f == "CreateRemoteThread"));
        assert!(
            p.import_anomalies
                .iter()
                .any(|a| a.contains("VirtualAllocEx")),
            "{:?}",
            p.import_anomalies
        );
    }

    #[test]
    fn parses_exported_and_forwarded_exports() {
        let mut d = minimal_pe(0x6000_0020, 0x1000);
        set_dir(&mut d, 0, 0x1000, 0x100);
        put_rva(&mut d, 0x1000 + 24, &1u32.to_le_bytes()); // NumberOfNames
        put_rva(&mut d, 0x1000 + 28, &0x1040u32.to_le_bytes()); // AddressOfFunctions
        put_rva(&mut d, 0x1000 + 32, &0x1044u32.to_le_bytes()); // AddressOfNames
        put_rva(&mut d, 0x1000 + 36, &0x1048u32.to_le_bytes()); // AddressOfNameOrdinals
        put_rva(&mut d, 0x1040, &0x1060u32.to_le_bytes()); // function RVA inside export dir -> forwarder
        put_rva(&mut d, 0x1044, &0x1080u32.to_le_bytes()); // name RVA
        put_rva(&mut d, 0x1048, &0u16.to_le_bytes()); // ordinal index 0
        put_cstr_rva(&mut d, 0x1060, "KERNEL32.Sleep");
        put_cstr_rva(&mut d, 0x1080, "ForwardedFunc");
        let p = parse_pe(&d);
        assert!(p.valid_pe, "{:?}", p.parse_error);
        assert_eq!(p.exported_functions, vec!["ForwardedFunc"]);
        assert_eq!(p.forwarded_exports, vec!["ForwardedFunc -> KERNEL32.Sleep"]);
    }

    #[test]
    fn parses_codeview_debug_pdb_path() {
        let mut d = minimal_pe(0x6000_0020, 0x1000);
        let path = "C:\\Users\\dev\\build\\app.pdb";
        let mut entry = [0u8; 28];
        entry[12..16].copy_from_slice(&2u32.to_le_bytes()); // IMAGE_DEBUG_TYPE_CODEVIEW
        entry[16..20].copy_from_slice(&(24u32 + path.len() as u32 + 1).to_le_bytes());
        entry[24..28].copy_from_slice(&0x240u32.to_le_bytes()); // PointerToRawData
        put_rva(&mut d, 0x1000, &entry);
        set_dir(&mut d, 6, 0x1000, 28);
        let mut rsds = Vec::new();
        rsds.extend_from_slice(b"RSDS");
        rsds.extend_from_slice(&[0u8; 16]); // GUID
        rsds.extend_from_slice(&1u32.to_le_bytes()); // age
        rsds.extend_from_slice(path.as_bytes());
        rsds.push(0);
        d[0x240..0x240 + rsds.len()].copy_from_slice(&rsds);
        let p = parse_pe(&d);
        assert!(p.valid_pe, "{:?}", p.parse_error);
        assert_eq!(p.pdb_path.as_deref(), Some(path));
    }

    #[test]
    fn computes_overlay_after_last_section() {
        let clean = minimal_pe(0x6000_0020, 0x1000);
        assert_eq!(parse_pe(&clean).overlay_bytes, 0);
        let mut with_overlay = clean;
        with_overlay.extend(std::iter::repeat_n(0xAAu8, 5000));
        assert_eq!(parse_pe(&with_overlay).overlay_bytes, 5000);
    }
}
