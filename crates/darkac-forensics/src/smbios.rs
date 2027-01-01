//! SMBIOS (RawSMBIOSData) parser for firmware and system identity information.

use darkac_core::SmbiosInfo;

fn strings_at(_formatted: &[u8], rest: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    for i in 0..rest.len() {
        if rest[i] == 0 {
            out.push(String::from_utf8_lossy(&rest[start..i]).to_string());
            start = i + 1;
        }
    }
    if start < rest.len() {
        out.push(String::from_utf8_lossy(&rest[start..]).to_string());
    }
    out
}

fn pick(strings: &[String], idx: u8) -> Option<String> {
    if idx == 0 {
        return None;
    }
    strings
        .get(idx as usize - 1)
        .cloned()
        .filter(|s| !s.is_empty())
}

fn clean(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| {
        !v.is_empty()
            && !v.eq_ignore_ascii_case("To be filled by O.E.M.")
            && v != "Default string"
            && v != "None"
    })
}

/// Parse `RawSMBIOSData` returned by `GetSystemFirmwareTable('RSMB', 0, ...)`.
pub fn parse_raw_smbios(data: &[u8]) -> Option<SmbiosInfo> {
    if data.len() < 8 {
        return None;
    }
    let table_len = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let end = (8 + table_len).min(data.len());
    let table = &data[8..end];
    let mut info = SmbiosInfo {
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
    };
    let mut i = 0usize;
    while i + 4 <= table.len() {
        let stype = table[i];
        let slen = table[i + 1] as usize;
        if slen < 4 || i + slen > table.len() {
            break;
        }
        let formatted = &table[i..i + slen];
        // Strings region starts after the formatted area and ends with two NUL bytes.
        let mut j = i + slen;
        let str_start = j;
        while j + 1 < table.len() && !(table[j] == 0 && table[j + 1] == 0) {
            j += 1;
        }
        let strings = strings_at(formatted, &table[str_start..j.min(table.len())]);
        if stype == 0 {
            info.bios_vendor = clean(pick(&strings, *formatted.get(4)?));
            info.bios_version = clean(pick(&strings, *formatted.get(5)?));
            info.bios_date = clean(formatted.get(8).and_then(|&ix| pick(&strings, ix)));
        } else if stype == 1 {
            info.system_vendor = clean(formatted.get(4).and_then(|&ix| pick(&strings, ix)));
            info.system_product = clean(formatted.get(5).and_then(|&ix| pick(&strings, ix)));
            info.system_serial = clean(formatted.get(7).and_then(|&ix| pick(&strings, ix)));
            if formatted.len() >= 24 {
                let u = &formatted[8..24];
                if u.iter().any(|&b| b != 0 && b != 0xff) {
                    // SMBIOS UUID: first three fields are little-endian.
                    info.system_uuid = Some(format!(
                        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                        u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                    ));
                }
            }
        } else if stype == 2 {
            info.board_vendor = clean(formatted.get(4).and_then(|&ix| pick(&strings, ix)));
            info.board_product = clean(formatted.get(5).and_then(|&ix| pick(&strings, ix)));
            info.board_serial = clean(formatted.get(7).and_then(|&ix| pick(&strings, ix)));
        } else if stype == 127 {
            break;
        }
        i = (j + 2).min(table.len());
        if i <= str_start && slen == 0 {
            break;
        }
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn structure(stype: u8, formatted: &[u8], strings: &[&str]) -> Vec<u8> {
        let mut out = vec![stype, (formatted.len() + 4) as u8, 0, 0];
        out.extend_from_slice(formatted);
        for s in strings {
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
        out.push(0);
        out
    }

    #[test]
    fn parses_bios_system_and_board() {
        let mut table = Vec::new();
        let mut bios = vec![0u8; 0x12];
        bios[0] = 1;
        bios[1] = 2;
        bios[4] = 3;
        table.extend(structure(0, &bios, &["VendorBIOS", "1.2.3", "01/02/2026"]));
        // Offsets inside `formatted` are relative to the formatted area (after the 4-byte header).
        let mut sys_fmt = vec![0u8; 0x1b];
        sys_fmt[0] = 1; // manufacturer -> string 1
        sys_fmt[1] = 2; // product -> string 2
        sys_fmt[3] = 4; // serial -> string 4 ("v1" is string 3 = version)
        sys_fmt[4..20].copy_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ]);
        table.extend(structure(
            1,
            &sys_fmt,
            &["SysVendor", "Model X", "v1", "SER123"],
        ));
        let mut board = vec![0u8; 0x0a];
        board[0] = 1;
        board[1] = 2;
        board[3] = 4;
        table.extend(structure(
            2,
            &board,
            &["BoardVendor", "BoardModel", "rev", "BSER"],
        ));
        table.extend(structure(127, &[0u8; 4], &[]));

        let mut raw = Vec::new();
        raw.extend_from_slice(&[0, 3, 2, 0]);
        raw.extend_from_slice(&(table.len() as u32).to_le_bytes());
        raw.extend_from_slice(&table);

        let info = parse_raw_smbios(&raw).unwrap();
        assert_eq!(info.bios_vendor.as_deref(), Some("VendorBIOS"));
        assert_eq!(info.bios_version.as_deref(), Some("1.2.3"));
        assert_eq!(info.bios_date.as_deref(), Some("01/02/2026"));
        assert_eq!(info.system_vendor.as_deref(), Some("SysVendor"));
        assert_eq!(info.system_product.as_deref(), Some("Model X"));
        assert_eq!(info.system_serial.as_deref(), Some("SER123"));
        assert_eq!(
            info.system_uuid.as_deref(),
            Some("44332211-6655-8877-99aa-bbccddeeff00")
        );
        assert_eq!(info.board_serial.as_deref(), Some("BSER"));
    }

    #[test]
    fn rejects_truncated_data() {
        assert!(parse_raw_smbios(&[0u8; 4]).is_none());
    }
}
