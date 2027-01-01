//! Detection rules, heuristics, legitimate-software catalog, allowlisting and IOC packs.

pub mod allowlist;
pub mod catalogue;
pub mod drivers;
pub mod heuristics;
pub mod ioc;
pub mod legitimate;
pub mod ruleset;
pub mod yara;

pub use allowlist::{match_allowlist, validate_entry};
pub use catalogue::{
    catalogue, CatalogueFamily, CatalogueItem, CatalogueSource, CoverageCounts, CoverageStatus,
    DetectionCatalogue,
};
pub use ioc::{validate_pack, IocPack, IocRule, LoadedPack};
pub use ruleset::{
    builtin_finding, builtin_finding_with, builtin_rule_infos, IocMatch, RuleSet, YaraMatch,
};

/// Lower-case hex SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    darkac_forensics_hex(&hasher.finalize())
}

/// Small local hex encoder so this crate does not need another dependency.
fn darkac_forensics_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_reference() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(sha256_hex(b"abc").len(), 64);
    }
}
