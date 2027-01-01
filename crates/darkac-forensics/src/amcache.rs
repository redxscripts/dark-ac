//! Minimal read-only parser for Windows registry hive files (regf).
//!
//! DARK AC uses it to read `Amcache.hve` without modifying or locking it.
//! Only the features needed for read-only key/value traversal are implemented.

use serde::{Deserialize, Serialize};

const BASE_BLOCK_SIZE: usize = 4096;
const KEY_ASCII_FLAG: u16 = 0x0020;
const VALUE_ASCII_FLAG: u16 = 0x0001;
const INLINE_DATA_FLAG: u32 = 0x8000_0000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HiveValue {
    pub name: String,
    pub data_type: u32,
    pub data: Vec<u8>,
}

impl HiveValue {
    pub fn as_string(&self) -> Option<String> {
        match self.data_type {
            1 | 2 => {
                // REG_SZ / REG_EXPAND_SZ, UTF-16LE, strip trailing NULs.
                let mut units: Vec<u16> = self
                    .data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                while units.last() == Some(&0) {
                    units.pop();
                }
                Some(String::from_utf16_lossy(&units))
            }
            _ => None,
        }
    }
    pub fn as_u32(&self) -> Option<u32> {
        if self.data.len() >= 4 && (self.data_type == 4 || self.data_type == 0) {
            Some(u32::from_le_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
            ]))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct KeyNode {
    pub rel_offset: usize,
    pub name: String,
    pub subkey_count: u32,
    pub subkey_list_offset: u32,
    pub value_count: u32,
    pub value_list_offset: u32,
}

#[derive(Debug, Clone)]
pub struct Hive {
    data: Vec<u8>,
    root_offset: usize,
}

impl Hive {
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < BASE_BLOCK_SIZE + 32 || &data[0..4] != b"regf" {
            return Err("not a registry hive (missing regf header)".into());
        }
        let root = u32::from_le_bytes([data[0x24], data[0x25], data[0x26], data[0x27]]) as usize;
        if root == 0 || BASE_BLOCK_SIZE + root + 4 >= data.len() {
            return Err("root cell offset is outside the hive".into());
        }
        Ok(Self {
            data,
            root_offset: root,
        })
    }

    /// Read a hive file with shared access so Windows keeps working normally.
    pub fn read_file(path: &std::path::Path, max_bytes: u64) -> Result<Self, String> {
        use std::io::Read;
        use std::os::windows::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x7) // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            .open(path)
            .map_err(|e| format!("cannot open hive: {}", e))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat hive: {}", e))?;
        if meta.len() > max_bytes {
            return Err(format!(
                "hive is larger than the {} MB limit",
                max_bytes / (1024 * 1024)
            ));
        }
        let mut data = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut data)
            .map_err(|e| format!("cannot read hive: {}", e))?;
        Self::parse(data)
    }

    /// Returns (payload, allocated) for a cell at a hive-bin-relative offset.
    fn cell(&self, rel_offset: usize) -> Option<&[u8]> {
        let abs = BASE_BLOCK_SIZE.checked_add(rel_offset)?;
        let size_bytes = self.data.get(abs..abs + 4)?;
        let raw_size =
            i32::from_le_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]);
        if raw_size >= 0 {
            // Free cell.
            return None;
        }
        let size = (-raw_size) as usize;
        if size < 4 || abs + size > self.data.len() {
            return None;
        }
        Some(&self.data[abs + 4..abs + size])
    }

    fn key_at(&self, rel_offset: usize) -> Option<KeyNode> {
        let p = self.cell(rel_offset)?;
        if p.len() < 0x4c || &p[0..2] != b"nk" {
            return None;
        }
        let flags = u16::from_le_bytes([p[2], p[3]]);
        let subkey_count = u32::from_le_bytes([p[0x14], p[0x15], p[0x16], p[0x17]]);
        let subkey_list_offset = u32::from_le_bytes([p[0x1c], p[0x1d], p[0x1e], p[0x1f]]);
        let value_count = u32::from_le_bytes([p[0x24], p[0x25], p[0x26], p[0x27]]);
        let value_list_offset = u32::from_le_bytes([p[0x28], p[0x29], p[0x2a], p[0x2b]]);
        let name_len = u16::from_le_bytes([p[0x48], p[0x49]]) as usize;
        let name_end = 0x4cusize.checked_add(name_len)?;
        if name_end > p.len() {
            return None;
        }
        let name = if flags & KEY_ASCII_FLAG != 0 {
            String::from_utf8_lossy(&p[0x4c..name_end]).to_string()
        } else {
            let mut units: Vec<u16> = p[0x4c..name_end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            while units.last() == Some(&0) {
                units.pop();
            }
            String::from_utf16_lossy(&units)
        };
        Some(KeyNode {
            rel_offset,
            name,
            subkey_count,
            subkey_list_offset,
            value_count,
            value_list_offset,
        })
    }

    pub fn root(&self) -> Option<KeyNode> {
        self.key_at(self.root_offset)
    }

    /// Collect direct child offsets from a subkey list ("lf", "lh", "li", or "ri").
    fn subkey_offsets(&self, list_offset: u32, depth: u8) -> Vec<u32> {
        if list_offset == 0 || depth > 2 {
            return Vec::new();
        }
        let Some(p) = self.cell(list_offset as usize) else {
            return Vec::new();
        };
        if p.len() < 4 {
            return Vec::new();
        }
        let sig = &p[0..2];
        let count = u16::from_le_bytes([p[2], p[3]]) as usize;
        let mut out = Vec::new();
        match sig {
            b"lf" | b"lh" => {
                for i in 0..count.min(200_000) {
                    let off = 4 + i * 8;
                    if off + 4 > p.len() {
                        break;
                    }
                    out.push(u32::from_le_bytes([
                        p[off],
                        p[off + 1],
                        p[off + 2],
                        p[off + 3],
                    ]));
                }
            }
            b"li" => {
                for i in 0..count.min(200_000) {
                    let off = 4 + i * 4;
                    if off + 4 > p.len() {
                        break;
                    }
                    out.push(u32::from_le_bytes([
                        p[off],
                        p[off + 1],
                        p[off + 2],
                        p[off + 3],
                    ]));
                }
            }
            b"ri" => {
                for i in 0..count.min(100_000) {
                    let off = 4 + i * 4;
                    if off + 4 > p.len() {
                        break;
                    }
                    let sub = u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
                    out.extend(self.subkey_offsets(sub, depth + 1));
                }
            }
            _ => {}
        }
        out
    }

    pub fn subkeys(&self, key: &KeyNode) -> Vec<KeyNode> {
        self.subkey_offsets(key.subkey_list_offset, 0)
            .into_iter()
            .filter_map(|o| self.key_at(o as usize))
            .collect()
    }

    pub fn values(&self, key: &KeyNode) -> Vec<HiveValue> {
        let mut out = Vec::new();
        if key.value_count == 0 || key.value_list_offset == 0 {
            return out;
        }
        let Some(list) = self.cell(key.value_list_offset as usize) else {
            return out;
        };
        let count = (key.value_count as usize).min(list.len() / 4).min(100_000);
        for i in 0..count {
            let off = i * 4;
            let v_offset =
                u32::from_le_bytes([list[off], list[off + 1], list[off + 2], list[off + 3]]);
            if let Some(v) = self.value_at(v_offset as usize) {
                out.push(v);
            }
        }
        out
    }

    fn value_at(&self, rel_offset: usize) -> Option<HiveValue> {
        let p = self.cell(rel_offset)?;
        if p.len() < 0x14 || &p[0..2] != b"vk" {
            return None;
        }
        let name_len = u16::from_le_bytes([p[2], p[3]]) as usize;
        let data_size_raw = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        let data_offset = u32::from_le_bytes([p[8], p[9], p[10], p[11]]);
        let data_type = u32::from_le_bytes([p[12], p[13], p[14], p[15]]);
        let flags = u16::from_le_bytes([p[16], p[17]]);
        if 0x14 + name_len > p.len() {
            return None;
        }
        let name = if flags & VALUE_ASCII_FLAG != 0 {
            String::from_utf8_lossy(&p[0x14..0x14 + name_len]).to_string()
        } else {
            String::from_utf16_lossy(
                &p[0x14..0x14 + name_len]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<u16>>(),
            )
        };
        let data = if data_size_raw & INLINE_DATA_FLAG != 0 {
            let len = (data_size_raw & !INLINE_DATA_FLAG) as usize;
            if len > 4 {
                return None;
            }
            p[8..8 + len].to_vec()
        } else {
            let len = data_size_raw as usize;
            if len == 0 || len > 16 * 1024 * 1024 {
                Vec::new()
            } else {
                match self.cell(data_offset as usize) {
                    Some(d) if d.len() >= len => d[..len].to_vec(),
                    _ => Vec::new(),
                }
            }
        };
        Some(HiveValue {
            name,
            data_type,
            data,
        })
    }

    /// Resolve a backslash-separated key path starting at the root key.
    pub fn open_path(&self, path: &str) -> Option<KeyNode> {
        let mut current = self.root()?;
        for segment in path.split('\\').filter(|s| !s.is_empty()) {
            if segment.eq_ignore_ascii_case(&current.name) && current.rel_offset == self.root_offset
            {
                continue;
            }
            let next = self
                .subkeys(&current)
                .into_iter()
                .find(|k| k.name.eq_ignore_ascii_case(segment))?;
            current = next;
        }
        Some(current)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AmcacheFileEntry {
    pub key_name: String,
    pub path: Option<String>,
    pub file_id: Option<String>,
    /// SHA-1 derived from the Amcache `FileId` value, when present.
    pub sha1: Option<String>,
    pub size: Option<u64>,
    pub product_name: Option<String>,
    pub publisher: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmcacheInventory {
    pub file_entries: Vec<AmcacheFileEntry>,
    pub application_names: Vec<String>,
    pub note: String,
}

fn value_string(values: &[HiveValue], name: &str) -> Option<String> {
    values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(name))
        .and_then(|v| v.as_string())
}
fn value_u32(values: &[HiveValue], name: &str) -> Option<u32> {
    values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(name))
        .and_then(|v| v.as_u32())
}

/// Extract file inventory entries (with SHA-1 ids) from an Amcache hive.
pub fn parse_amcache(hive: &Hive) -> AmcacheInventory {
    let mut inv = AmcacheInventory::default();
    let Some(root) = hive.open_path("Root") else {
        inv.note = "Amcache hive does not contain the Root key.".into();
        return inv;
    };

    if let Some(apps_key) = hive
        .subkeys(&root)
        .into_iter()
        .find(|k| k.name.eq_ignore_ascii_case("InventoryApplication"))
    {
        for app in hive.subkeys(&apps_key) {
            inv.application_names.push(app.name.clone());
            if inv.application_names.len() >= 5000 {
                break;
            }
        }
    }

    let Some(files_key) = hive
        .subkeys(&root)
        .into_iter()
        .find(|k| k.name.eq_ignore_ascii_case("InventoryApplicationFile"))
    else {
        inv.note = "Amcache hive has no InventoryApplicationFile key.".into();
        return inv;
    };

    for entry in hive.subkeys(&files_key) {
        if inv.file_entries.len() >= 20_000 {
            inv.note = "Amcache inventory truncated at 20000 entries.".into();
            break;
        }
        let values = hive.values(&entry);
        let file_id = value_string(&values, "FileId");
        let sha1 = file_id.as_deref().and_then(|id| {
            let hex: String = id
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if hex.len() >= 40 {
                Some(hex[hex.len() - 40..].to_string())
            } else {
                None
            }
        });
        inv.file_entries.push(AmcacheFileEntry {
            key_name: entry.name.clone(),
            path: value_string(&values, "LowerCaseLongPath"),
            size: value_u32(&values, "Size").map(|v| v as u64),
            product_name: value_string(&values, "ProductName"),
            publisher: value_string(&values, "Publisher"),
            name: value_string(&values, "Name"),
            version: value_string(&values, "Version"),
            file_id,
            sha1,
        });
    }
    if inv.note.is_empty() {
        inv.note = format!(
            "Read {} file inventory entries from Amcache.",
            inv.file_entries.len()
        );
    }
    inv
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tiny regf builder used only by tests to create synthetic hives.
    struct Builder {
        data: Vec<u8>,
    }
    impl Builder {
        fn new() -> Self {
            let mut data = vec![0u8; BASE_BLOCK_SIZE];
            data[0..4].copy_from_slice(b"regf");
            Self { data }
        }
        fn add_cell(&mut self, payload: &[u8]) -> u32 {
            let rel = (self.data.len() - BASE_BLOCK_SIZE) as u32;
            let size = (payload.len() + 4).div_ceil(8) * 8;
            self.data.extend_from_slice(&(-(size as i32)).to_le_bytes());
            self.data.extend_from_slice(payload);
            self.data
                .resize(self.data.len() + (size - 4 - payload.len()), 0);
            rel
        }
        fn finish(mut self, root_rel: u32) -> Vec<u8> {
            self.data[0x24..0x28].copy_from_slice(&root_rel.to_le_bytes());
            self.data
        }
    }
    fn nk(
        name: &str,
        subkey_list: Option<u32>,
        subkey_count: u32,
        value_list: Option<u32>,
        value_count: u32,
    ) -> Vec<u8> {
        let mut p = vec![0u8; 0x4c];
        p[0..2].copy_from_slice(b"nk");
        p[2..4].copy_from_slice(&KEY_ASCII_FLAG.to_le_bytes());
        p[0x14..0x18].copy_from_slice(&subkey_count.to_le_bytes());
        if let Some(o) = subkey_list {
            p[0x1c..0x20].copy_from_slice(&o.to_le_bytes());
        }
        p[0x24..0x28].copy_from_slice(&value_count.to_le_bytes());
        if let Some(o) = value_list {
            p[0x28..0x2c].copy_from_slice(&o.to_le_bytes());
        }
        p[0x48..0x4a].copy_from_slice(&(name.len() as u16).to_le_bytes());
        p.extend_from_slice(name.as_bytes());
        p
    }
    fn vk(name: &str, data_type: u32, data_cell: u32, data_len: u32) -> Vec<u8> {
        let mut p = vec![0u8; 0x14];
        p[0..2].copy_from_slice(b"vk");
        p[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        p[4..8].copy_from_slice(&data_len.to_le_bytes());
        p[8..12].copy_from_slice(&data_cell.to_le_bytes());
        p[12..16].copy_from_slice(&data_type.to_le_bytes());
        p[16..18].copy_from_slice(&VALUE_ASCII_FLAG.to_le_bytes());
        p.extend_from_slice(name.as_bytes());
        p
    }

    fn synthetic_hive() -> Vec<u8> {
        let mut b = Builder::new();
        // File entry values
        let path_utf16: Vec<u8> = "c:\\users\\tester\\downloads\\tool.exe\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let path_cell = b.add_cell(&path_utf16);
        let fileid: Vec<u8> = "0000aabbccddeeff00112233445566778899aabbccdd\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let fileid_cell = b.add_cell(&fileid);
        let vk_path = b.add_cell(&vk(
            "LowerCaseLongPath",
            1,
            path_cell,
            path_utf16.len() as u32,
        ));
        let vk_id = b.add_cell(&vk("FileId", 1, fileid_cell, fileid.len() as u32));
        let mut vlist = Vec::new();
        vlist.extend_from_slice(&vk_path.to_le_bytes());
        vlist.extend_from_slice(&vk_id.to_le_bytes());
        let vlist_cell = b.add_cell(&vlist);
        let entry = b.add_cell(&nk("0000aabbccddeeff", None, 0, Some(vlist_cell), 2));
        let mut lf = Vec::new();
        lf.extend_from_slice(b"lf");
        lf.extend_from_slice(&1u16.to_le_bytes());
        lf.extend_from_slice(&entry.to_le_bytes());
        lf.extend_from_slice(&0u32.to_le_bytes());
        let lf_cell = b.add_cell(&lf);
        let inv_files = b.add_cell(&nk("InventoryApplicationFile", Some(lf_cell), 1, None, 0));
        let mut lf2 = Vec::new();
        lf2.extend_from_slice(b"lh");
        lf2.extend_from_slice(&1u16.to_le_bytes());
        lf2.extend_from_slice(&inv_files.to_le_bytes());
        lf2.extend_from_slice(&0u32.to_le_bytes());
        let lf2_cell = b.add_cell(&lf2);
        let root = b.add_cell(&nk("Root", Some(lf2_cell), 1, None, 0));
        b.finish(root)
    }

    #[test]
    fn parses_synthetic_amcache_hive() {
        let hive = Hive::parse(synthetic_hive()).unwrap();
        let inv = parse_amcache(&hive);
        assert_eq!(inv.file_entries.len(), 1);
        let e = &inv.file_entries[0];
        assert_eq!(
            e.path.as_deref(),
            Some("c:\\users\\tester\\downloads\\tool.exe")
        );
        assert_eq!(
            e.sha1.as_deref(),
            Some("aabbccddeeff00112233445566778899aabbccdd")
        );
    }

    #[test]
    fn rejects_non_hive_data() {
        assert!(Hive::parse(vec![0u8; 8192]).is_err());
        assert!(Hive::parse(b"regf".to_vec()).is_err());
    }

    #[test]
    fn parses_live_amcache_when_available() {
        // Smoke test against the local hive. Skips silently when it is absent or locked.
        let p = std::path::Path::new("C:\\Windows\\AppCompat\\Programs\\Amcache.hve");
        if !p.exists() {
            return;
        }
        let Ok(hive) = Hive::read_file(p, 512 * 1024 * 1024) else {
            return;
        };
        let inv = parse_amcache(&hive);
        assert!(!inv.note.is_empty());
    }
}
