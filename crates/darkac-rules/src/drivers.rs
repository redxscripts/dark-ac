//! Publicly documented vulnerable / abusable Windows drivers.
//!
//! Source: Microsoft's recommended driver blocklist and the public LOLDrivers
//! project. These drivers are not malware by themselves; many ship with legitimate
//! hardware and tuning tools. A match is therefore a WARNING with an explanation,
//! never an automatic cheat detection.

/// (lower-case file name, vendor / product, explanation)
pub const KNOWN_VULNERABLE_DRIVERS: &[(&str, &str, &str)] = &[
    ("rtcore64.sys", "MSI Afterburner", "Legitimate overclocking tool driver; also abused by cheats for kernel read/write."),
    ("cpuz141.sys", "CPUID CPU-Z", "CPU-Z hardware information driver; publicly documented as abusable for kernel access."),
    ("cpuz149.sys", "CPUID CPU-Z", "CPU-Z hardware information driver; publicly documented as abusable for kernel access."),
    ("msio64.sys", "MSI", "MSI hardware tool driver (MSI Center / Dragon Center); publicly documented as abusable."),
    ("gdrv.sys", "Gigabyte", "Gigabyte firmware tool driver (APP Center / Xtreme Engine); publicly documented as abusable."),
    ("gdrv2.sys", "Gigabyte", "Gigabyte firmware tool driver; publicly documented as abusable."),
    ("ene.sys", "ENE Technology", "RGB/lighting controller driver shipped with some motherboard software; publicly documented as abusable."),
    ("iqvw64e.sys", "Intel", "Intel network diagnostics driver; publicly documented as abusable for kernel access."),
    ("winio64.sys", "OSR Open Systems", "WinIO hardware I/O driver used by legacy tools; publicly documented as abusable."),
    ("winring0x64.sys", "OpenLibSys", "WinRing0 hardware access driver used by many monitoring tools; publicly documented as abusable."),
    ("winring0.sys", "OpenLibSys", "WinRing0 hardware access driver used by many monitoring tools; publicly documented as abusable."),
    ("dbk64.sys", "Cheat Engine", "Cheat Engine kernel driver; legitimate memory-scanning tool driver, and a known abusable driver."),
    ("gmer64.sys", "GMER", "GMER anti-rootkit driver; publicly documented as abusable."),
    ("iomap64.sys", "ASUS", "ASUS hardware control driver (AI Suite / GPU Tweak); publicly documented as abusable."),
    ("piddrv.sys", "TechPowerUp GPU-Z", "GPU-Z driver; publicly documented as abusable."),
    ("atillk64.sys", "AMD", "Legacy AMD hardware diagnostics driver; publicly documented as abusable."),
    ("dbutil_2_3.sys", "Dell", "Dell firmware update utility driver; publicly documented privilege-escalation driver."),
    ("speedfan.sys", "SpeedFan", "SpeedFan hardware monitoring driver; publicly documented as abusable."),
    ("lha.sys", "ASUS", "ASUS hardware driver; publicly documented as abusable."),
    ("asusgio.sys", "ASUS", "ASUS input/output driver; publicly documented as abusable."),
    ("asio3.sys", "ASUS", "ASUS hardware monitor driver; publicly documented as abusable."),
    ("ntiolib_x64.sys", "Nti", "Legacy low-level hardware access driver; publicly documented as abusable."),
    ("kprocesshacker.sys", "System Informer", "System Informer kernel driver for advanced process inspection; can be abused."),
    ("gpcidrv64.sys", "Gigabyte", "Gigabyte hardware driver; publicly documented as abusable."),
];

pub fn lookup_driver(file_name: &str) -> Option<(&'static str, &'static str)> {
    let lower = file_name.to_ascii_lowercase();
    KNOWN_VULNERABLE_DRIVERS
        .iter()
        .find(|(name, _, _)| *name == lower)
        .map(|(_, vendor, note)| (*vendor, *note))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_is_case_insensitive() {
        let (vendor, note) = lookup_driver("RTCore64.sys").unwrap();
        assert!(vendor.contains("MSI"));
        assert!(note.contains("Legitimate"));
        assert!(lookup_driver("disk.sys").is_none());
    }

    #[test]
    fn no_duplicate_entries() {
        let mut names: Vec<&str> = KNOWN_VULNERABLE_DRIVERS
            .iter()
            .map(|(n, _, _)| *n)
            .collect();
        let total = names.len();
        names.sort();
        names.dedup();
        assert_eq!(total, names.len());
    }
}
