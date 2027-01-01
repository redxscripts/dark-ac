//! Game adapter framework and per-game adapters.
//!
//! Each supported game has its own adapter that declares installation locations,
//! launchers, process names, capabilities and limitations, and runs game-specific
//! checks. Capabilities differ per game: anti-cheat architecture is not identical.

use darkac_core::{CollectionIssue, Finding, GameCapability, ProcessInfo, SupportLevel};
use std::path::{Path, PathBuf};

pub mod adapters;
pub mod scan;

/// Read-only helpers an adapter can use. The scanner fills this in from live data.
pub struct GameContext<'a> {
    pub processes: &'a [ProcessInfo],
    pub exclusions: &'a [String],
    pub hash_candidates: bool,
    pub max_hash_bytes: u64,
    /// Optional trusted baseline directory: `<app_data>/baselines`.
    pub baseline_dir: Option<PathBuf>,
    /// When false (Quick Scan) only process-level game checks run; game folders are not walked.
    pub scan_files: bool,
    pub issues: &'a mut Vec<CollectionIssue>,
}

impl<'a> GameContext<'a> {
    pub fn is_excluded(&self, path: &str) -> bool {
        let lower = path.replace('/', "\\").to_ascii_lowercase();
        self.exclusions.iter().any(|e| {
            let e = e.replace('/', "\\").to_ascii_lowercase();
            let e = e.trim_end_matches('\\');
            !e.is_empty() && (lower == e || lower.starts_with(&format!("{}\\", e)))
        })
    }
}

/// Static description and behavior of one game adapter.
pub struct GameSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub publisher: &'static str,
    pub anti_cheat: &'static [&'static str],
    pub process_names: &'static [&'static str],
    pub launchers: &'static [&'static str],
    pub limitations: &'static [&'static str],
    pub detection_notes: &'static str,
    pub support_level: SupportLevel,
}

/// A discovered installation location.
#[derive(Debug, Clone)]
pub struct InstallLocation {
    pub path: PathBuf,
    pub launcher: String,
    /// Sub-directory where game data lives (relative to path), "." when the path itself is the root.
    pub data_subdirs: Vec<String>,
}

pub trait GameAdapter: Send + Sync {
    fn spec(&self) -> &'static GameSpec;

    /// Candidate installation directories. The default implementation checks Steam libraries,
    /// Epic manifests and common folders using the adapter's known folder names.
    fn install_locations(&self) -> Vec<InstallLocation> {
        let mut out = Vec::new();
        for (steam_root, library) in steam_libraries() {
            for folder in steam_game_folders(self.spec().id) {
                let candidate = library.join("steamapps").join("common").join(folder);
                if candidate.is_dir() {
                    out.push(InstallLocation {
                        path: candidate,
                        launcher: format!("Steam ({})", steam_root.display()),
                        data_subdirs: vec![".".into()],
                    });
                }
            }
        }
        for (manifest_name, location) in epic_manifests() {
            if epic_game_matches(self.spec().id, &manifest_name) && location.is_dir() {
                out.push(InstallLocation {
                    path: location,
                    launcher: "Epic Games Launcher".into(),
                    data_subdirs: vec![".".into()],
                });
            }
        }
        for (launcher, dir) in self.extra_locations() {
            if dir.is_dir() {
                out.push(InstallLocation {
                    path: dir,
                    launcher,
                    data_subdirs: vec![".".into()],
                });
            }
        }
        // Remove duplicates with the same path.
        let mut seen = std::collections::HashSet::new();
        out.retain(|l| seen.insert(l.path.to_string_lossy().to_ascii_lowercase()));
        out
    }

    /// Adapter-specific locations (registry, launcher config, well-known folders).
    fn extra_locations(&self) -> Vec<(String, PathBuf)> {
        Vec::new()
    }

    /// Adapter-specific checks beyond the shared game-directory heuristics.
    fn custom_checks(
        &self,
        _installs: &[InstallLocation],
        _ctx: &mut GameContext,
        _findings: &mut Vec<Finding>,
    ) {
    }

    /// A directory containing mods/plugins that the game legitimately supports, if any.
    fn mod_directories(&self, _installs: &[InstallLocation]) -> Vec<PathBuf> {
        Vec::new()
    }
}

pub fn all_adapters() -> Vec<Box<dyn GameAdapter>> {
    adapters::all()
}

pub fn adapter_by_id(id: &str) -> Option<Box<dyn GameAdapter>> {
    all_adapters()
        .into_iter()
        .find(|a| a.spec().id.eq_ignore_ascii_case(id))
}

pub fn capability(key: &str, label: &str, level: SupportLevel, note: &str) -> GameCapability {
    GameCapability {
        key: key.into(),
        label: label.into(),
        level,
        note: note.into(),
    }
}

/// Common capability matrix builder. Adapters override individual rows when their
/// architecture differs.
pub fn base_capabilities(spec: &GameSpec) -> Vec<GameCapability> {
    use SupportLevel::*;
    let limited_by_ac = spec.anti_cheat.iter().any(|ac| {
        [
            "Vanguard",
            "Easy Anti-Cheat",
            "BattlEye",
            "Ricochet",
            "Hyperion",
        ]
        .iter()
        .any(|x| ac.contains(x))
    });
    vec![
        capability("install_detection", "Installation & launcher detection", Supported, "Uses known folders, Steam library files and launcher metadata."),
        capability("running_process", "Running process & module check", if limited_by_ac { Partial } else { Supported }, if limited_by_ac { "Kernel anti-cheat may block module enumeration; access failures are recorded." } else { "Processes are enumerated with the documented toolhelp API." }),
        capability("file_scan", "Game directory file inspection", Supported, "Read-only listing of game files; no game files are modified."),
        capability("execution_trace", "Prefetch / BAM execution correlation", Supported, "Shared Windows execution artifacts are correlated with game file names."),
        capability("ioc_match", "Imported hash / name / YARA-subset rule matching", Supported, "Only against rule packs the user imports with recorded provenance."),
        capability("baseline", "Trusted-baseline file integrity", Supported, "Requires a baseline JSON the user created from a known-clean install."),
        capability("memory_scan", "Live game memory inspection", Limited, "Deep Scan inspects memory-region metadata (VirtualQueryEx) for running game processes and reads at most the first 64 bytes of private executable region headers. No code-page hashing, thread inspection, memory writes or injection; protected processes may be unreadable."),
        capability("overlay_detection", "Cheat overlay / stream-proof detection", Limited, "Only heuristic process-name indicators are checked; external overlays are not fully detectable from user mode."),
        capability("mods", "Mod / plugin awareness", if spec.id == "minecraft" || spec.id == "fivem" { Supported } else { Limited }, if spec.id == "minecraft" || spec.id == "fivem" { "Mods and plugins are expected here and are reviewed by name and rule matches." } else { "No mod framework is assumed for this game." }),
        capability("kernel_driver", "Kernel anti-cheat status check", if limited_by_ac { Partial } else { Limited }, "Anti-cheat service/driver presence is noted where readable; DARK AC does not inspect protected anti-cheat internals."),
    ]
}

// ---------------------------------------------------------------------------
// Launcher metadata discovery (read-only)
// ---------------------------------------------------------------------------

/// Return (steam_root, library_dir) pairs from the Steam config.
pub fn steam_libraries() -> Vec<(PathBuf, PathBuf)> {
    use darkac_windows::helpers::{hkcu, hklm, reg_get_string};
    let mut roots: Vec<PathBuf> = Vec::new();
    for (root, path, value) in [
        (hkcu(), "Software\\Valve\\Steam", "SteamPath"),
        (hklm(), "SOFTWARE\\WOW6432Node\\Valve\\Steam", "InstallPath"),
    ] {
        if let Some(p) = reg_get_string(root, path, value) {
            let pb = PathBuf::from(p.replace('/', "\\"));
            if pb.is_dir() {
                roots.push(pb);
            }
        }
    }
    let mut out = Vec::new();
    for root in roots {
        out.push((root.clone(), root.clone()));
        let vdf = root.join("steamapps").join("libraryfolders.vdf");
        if let Ok(text) = std::fs::read_to_string(&vdf) {
            for line in text.lines() {
                let t = line.trim();
                if !t.to_ascii_lowercase().starts_with("\"path\"") {
                    continue;
                }
                // "path"    "D:\\SteamLibrary"
                let parts: Vec<&str> = t.split('"').filter(|s| !s.is_empty()).collect();
                if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("path") {
                    let lib = PathBuf::from(parts[1].replace("\\\\", "\\"));
                    if lib.is_dir() {
                        out.push((root.clone(), lib));
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out.dedup_by(|a, b| a.1 == b.1);
    out
}

/// Return (display name, install location) from Epic Games Launcher manifests.
pub fn epic_manifests() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(pd) = std::env::var("PROGRAMDATA") else {
        return out;
    };
    let dir = Path::new(&pd).join("Epic\\EpicGamesLauncher\\Data\\Manifests");
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("item"))
            != Some(true)
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let name = v
            .get("DisplayName")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let loc = v
            .get("InstallLocation")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        if !loc.is_empty() {
            out.push((name, PathBuf::from(loc.replace('/', "\\"))));
        }
    }
    out
}

fn epic_game_matches(game_id: &str, manifest_name: &str) -> bool {
    let n = manifest_name.to_ascii_lowercase();
    match game_id {
        "fortnite" => n.contains("fortnite"),
        "r6siege" => n.contains("rainbow six") || n.contains("rainbow6"),
        "rust" => n == "rust",
        "dayz" => n.contains("dayz"),
        "cod" => {
            n.contains("call of duty") || n.contains("modern warfare") || n.contains("black ops")
        }
        "apex" => n.contains("apex legends"),
        "pubg" => n.contains("pubg"),
        "palworld" => n.contains("palworld"),
        _ => false,
    }
}

fn steam_game_folders(game_id: &str) -> &'static [&'static str] {
    match game_id {
        "cs2" => &["Counter-Strike Global Offensive"],
        "rust" => &["Rust"],
        "r6siege" => &["Tom Clancy's Rainbow Six Siege"],
        "pubg" => &["PUBG", "PUBG TEST"],
        "apex" => &["Apex Legends"],
        "dayz" => &["DayZ", "DayZ Experimental"],
        "palworld" => &["Palworld"],
        "cod" => &["Call of Duty", "Call of Duty HQ"],
        "fivem" => &[],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_thirteen_adapters_are_registered_with_unique_ids() {
        let adapters = all_adapters();
        assert_eq!(adapters.len(), 13);
        let mut ids: Vec<&str> = adapters.iter().map(|a| a.spec().id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 13);
    }

    #[test]
    fn every_adapter_has_capabilities_and_limitations() {
        for a in all_adapters() {
            let spec = a.spec();
            assert!(!spec.name.is_empty());
            assert!(!spec.process_names.is_empty());
            assert!(
                !spec.limitations.is_empty(),
                "{} needs documented limitations",
                spec.id
            );
            let caps = base_capabilities(spec);
            assert!(caps.len() >= 8);
            // Memory scanning must never claim full support.
            let mem = caps.iter().find(|c| c.key == "memory_scan").unwrap();
            assert_eq!(mem.level, SupportLevel::Limited);
        }
    }

    #[test]
    fn steam_library_parser_is_safe() {
        let _ = steam_libraries();
        let _ = epic_manifests();
    }
}
