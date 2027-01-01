//! The thirteen initial game adapters. Each adapter is an independent type with its own
//! metadata, locations, capabilities and (where relevant) game-specific checks.

use crate::{capability, GameAdapter, GameContext, GameSpec, InstallLocation};
use darkac_core::{Evidence, Finding, SupportLevel};
use darkac_rules::builtin_finding;
use darkac_rules::heuristics::name_hits;
use std::path::{Path, PathBuf};

macro_rules! simple_adapter {
    ($ty:ident, $id:expr, $name:expr, $publisher:expr, $ac:expr, $procs:expr, $launchers:expr, $limits:expr, $notes:expr, $level:expr) => {
        pub struct $ty;
        impl GameAdapter for $ty {
            fn spec(&self) -> &'static GameSpec {
                static SPEC: GameSpec = GameSpec {
                    id: $id,
                    name: $name,
                    publisher: $publisher,
                    anti_cheat: $ac,
                    process_names: $procs,
                    launchers: $launchers,
                    limitations: $limits,
                    detection_notes: $notes,
                    support_level: $level,
                };
                &SPEC
            }
        }
    };
}

fn env_dir(var: &str, rest: &str) -> Option<PathBuf> {
    let base = std::env::var(var).ok()?;
    Some(Path::new(&base).join(rest))
}

// ---------------------------------------------------------------------------
// 1. Counter-Strike 2
// ---------------------------------------------------------------------------
simple_adapter!(
    Cs2Adapter,
    "cs2",
    "Counter-Strike 2",
    "Valve",
    &["VAC", "VAC Live", "Trusted Mode"],
    &["cs2.exe"],
    &["Steam"],
    &["VAC-protected servers block some inspection; module lists may be unavailable while connected to a secure server.", "DARK AC does not read game memory or interact with VAC."],
    "Game files under the Steam installation are checked for suspicious names, imported IOC matches and baseline differences. VAC status is not queried.",
    SupportLevel::Partial
);

// ---------------------------------------------------------------------------
// 2. Valorant
// ---------------------------------------------------------------------------
pub struct ValorantAdapter;
static VALORANT_SPEC: GameSpec = GameSpec {
    id: "valorant",
    name: "Valorant",
    publisher: "Riot Games",
    anti_cheat: &["Riot Vanguard"],
    process_names: &["VALORANT-Win64-Shipping.exe", "RiotClientServices.exe"],
    launchers: &["Riot Client"],
    limitations: &[
        "Riot Vanguard is a kernel anti-cheat that restricts inspection of the game process; module enumeration will often fail and is recorded as a limitation.",
        "DARK AC does not query Vanguard state, bypass it or interact with the game process.",
    ],
    detection_notes: "Only read-only file checks in the installation folder and shared Windows artifacts are available. Riot Client must be installed for launch.",
    support_level: SupportLevel::Limited,
};
impl GameAdapter for ValorantAdapter {
    fn spec(&self) -> &'static GameSpec {
        &VALORANT_SPEC
    }
    fn extra_locations(&self) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        let p = PathBuf::from("C:\\Riot Games\\VALORANT");
        if p.is_dir() {
            out.push(("Riot Client (default folder)".into(), p));
        }
        out
    }
    fn custom_checks(
        &self,
        _installs: &[InstallLocation],
        ctx: &mut GameContext,
        findings: &mut Vec<Finding>,
    ) {
        // Record Vanguard driver/service presence as context (never as a detection).
        let vgc = darkac_windows::drivers::service_state("vgc");
        let vgk = darkac_windows::drivers::service_state("vgk");
        if let Some(mut f) = builtin_finding("INFO-SECURITY-POSTURE") {
            f.name = "Riot Vanguard Service State".into();
            f.category = darkac_core::Category::DriverAnalysis;
            f.why_flagged =
                "Vanguard kernel service state is recorded as context for Valorant investigations."
                    .into();
            f.explanation = "Information finding: Vanguard runs as a kernel service while installed. Its presence is expected on PCs that play Valorant and is not evidence of cheating.".into();
            f.game = Some("Valorant".into());
            f.evidence.push(Evidence::new(
                "service",
                "vgc (Vanguard user-mode service)",
                format!("{:?}", vgc),
                "OpenService / QueryServiceStatusEx",
            ));
            f.evidence.push(Evidence::new(
                "service",
                "vgk (Vanguard kernel driver)",
                format!("{:?}", vgk),
                "OpenService / QueryServiceStatusEx",
            ));
            findings.push(f);
        }
        let _ = ctx;
    }
}

// ---------------------------------------------------------------------------
// 3. Fortnite
// ---------------------------------------------------------------------------
pub struct FortniteAdapter;
static FORTNITE_SPEC: GameSpec = GameSpec {
    id: "fortnite",
    name: "Fortnite",
    publisher: "Epic Games",
    anti_cheat: &["Easy Anti-Cheat"],
    process_names: &["FortniteClient-Win64-Shipping.exe", "FortniteClient-Win64-Shipping_EAC.exe", "FortniteLauncher.exe"],
    launchers: &["Epic Games Launcher"],
    limitations: &["Easy Anti-Cheat can restrict module inspection of the protected game process.", "Installations are detected through Epic launcher manifests and default folders."],
    detection_notes: "Installation folders are inspected read-only. EAC-protected process modules may be inaccessible and are reported as a limitation.",
    support_level: SupportLevel::Partial,
};
impl GameAdapter for FortniteAdapter {
    fn spec(&self) -> &'static GameSpec {
        &FORTNITE_SPEC
    }
    fn extra_locations(&self) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        for base in [
            "C:\\Program Files\\Epic Games\\Fortnite",
            "D:\\Epic Games\\Fortnite",
        ] {
            let p = PathBuf::from(base);
            if p.is_dir() {
                out.push(("Epic Games (default folder)".into(), p));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 4. Minecraft (mod-aware)
// ---------------------------------------------------------------------------
pub struct MinecraftAdapter;
static MINECRAFT_SPEC: GameSpec = GameSpec {
    id: "minecraft",
    name: "Minecraft",
    publisher: "Mojang Studios / Microsoft",
    anti_cheat: &["None by default (server-side moderation and third-party plugins)"],
    process_names: &["Minecraft.Windows.exe", "Minecraft.exe", "javaw.exe"],
    launchers: &["Official Launcher", "Prism Launcher", "Modrinth App", "CurseForge", "Third-party launchers"],
    limitations: &[
        "java(w).exe is a generic Java process name; it is only linked to Minecraft when the game folder is installed, and it is not used for process-level detection.",
        "Mods are reviewed by file name and imported rules only; DARK AC does not execute or decompile mods.",
        "Microsoft Store (Bedrock) editions use packaged paths that are not scanned by default.",
    ],
    detection_notes: "The mods folder is treated as an expected mod framework. Mod files are reviewed for cheat-related names and imported IOC/YARA-subset matches.",
    support_level: SupportLevel::Partial,
};
impl GameAdapter for MinecraftAdapter {
    fn spec(&self) -> &'static GameSpec {
        &MINECRAFT_SPEC
    }
    fn extra_locations(&self) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        for (var, rest, label) in [
            ("APPDATA", ".minecraft", "Official Minecraft launcher"),
            ("APPDATA", ".tlauncher", "TLauncher"),
            ("APPDATA", ".feather", "Feather client"),
            ("APPDATA", ".lunarclient", "Lunar Client"),
        ] {
            if let Some(p) = env_dir(var, rest) {
                if p.is_dir() {
                    out.push((label.to_string(), p));
                }
            }
        }
        out
    }
    fn mod_directories(&self, installs: &[InstallLocation]) -> Vec<PathBuf> {
        installs
            .iter()
            .map(|i| i.path.join("mods"))
            .filter(|p| p.is_dir())
            .collect()
    }
    fn custom_checks(
        &self,
        installs: &[InstallLocation],
        _ctx: &mut GameContext,
        findings: &mut Vec<Finding>,
    ) {
        for install in installs {
            let mods = install.path.join("mods");
            if mods.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&mods) {
                    let jars = rd
                        .flatten()
                        .filter(|e| {
                            e.path()
                                .extension()
                                .and_then(|x| x.to_str())
                                .map(|x| x.eq_ignore_ascii_case("jar"))
                                == Some(true)
                        })
                        .count();
                    if let Some(mut f) = builtin_finding("INFO-GAME-DETECTED") {
                        f.name = "Minecraft Mods Reviewed".into();
                        f.why_flagged =
                            format!("{} mod file(s) found in {}.", jars, mods.display());
                        f.explanation = "Information finding: Minecraft mods are an expected modification type. Mods with nothing notable are counted, not listed as findings.".into();
                        f.game = Some("Minecraft".into());
                        f.evidence.push(Evidence::new(
                            "path",
                            "Mods directory",
                            mods.to_string_lossy().to_string(),
                            install.path.to_string_lossy().to_string(),
                        ));
                        f.evidence.push(Evidence::new(
                            "count",
                            "JAR files",
                            jars.to_string(),
                            mods.to_string_lossy().to_string(),
                        ));
                        findings.push(f);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. FiveM (mod/plugin aware)
// ---------------------------------------------------------------------------
pub struct FiveMAdapter;
static FIVEM_SPEC: GameSpec = GameSpec {
    id: "fivem",
    name: "FiveM",
    publisher: "Cfx.re",
    anti_cheat: &["Cfx.re anti-cheat", "Server-side moderation"],
    process_names: &["FiveM.exe", "FiveM_GameProcess.exe", "FiveM_b3095_GameProcess.exe"],
    launchers: &["FiveM"],
    limitations: &[
        "FiveM servers allow client-side resources and plugins; legitimate servers commonly require custom content, so plugin findings are indicators only.",
        "DARK AC only inspects local files; server-side resources are not visible.",
    ],
    detection_notes: "The FiveM.app plugins folder is an expected plugin location. Plugin files (.asi/.dll) are reviewed for suspicious names and imported rules; the presence of plugins alone is not flagged.",
    support_level: SupportLevel::Partial,
};
impl GameAdapter for FiveMAdapter {
    fn spec(&self) -> &'static GameSpec {
        &FIVEM_SPEC
    }
    fn extra_locations(&self) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        if let Some(p) = env_dir("LOCALAPPDATA", "FiveM") {
            if p.is_dir() {
                out.push(("FiveM (default folder)".into(), p));
            }
        }
        out
    }
    fn mod_directories(&self, installs: &[InstallLocation]) -> Vec<PathBuf> {
        installs
            .iter()
            .map(|i| i.path.join("FiveM.app").join("plugins"))
            .filter(|p| p.is_dir())
            .collect()
    }
    fn custom_checks(
        &self,
        _installs: &[InstallLocation],
        _ctx: &mut GameContext,
        findings: &mut Vec<Finding>,
    ) {
        // Record FiveM citizen-data marker as context only.
        if let Some(p) = env_dir("LOCALAPPDATA", "FiveM\\FiveM.app\\citizen") {
            if p.is_dir() {
                if let Some(mut f) = builtin_finding("INFO-GAME-DETECTED") {
                    f.name = "FiveM Client Data Found".into();
                    f.why_flagged = "The FiveM.app client directory exists.".into();
                    f.explanation = "Information finding: FiveM stores server resources and plugins under FiveM.app. This is expected for FiveM players.".into();
                    f.game = Some("FiveM".into());
                    f.evidence.push(Evidence::new(
                        "path",
                        "Client directory",
                        p.to_string_lossy().to_string(),
                        "fiveM adapter",
                    ));
                    findings.push(f);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6-13. Remaining adapters
// ---------------------------------------------------------------------------
simple_adapter!(
    RustAdapter,
    "rust",
    "Rust",
    "Facepunch Studios",
    &["Easy Anti-Cheat"],
    &["RustClient.exe"],
    &["Steam"],
    &["Easy Anti-Cheat can restrict module inspection of the protected game process."],
    "Steam installation folder is inspected read-only; EAC-protected process modules may be inaccessible.",
    SupportLevel::Partial
);

simple_adapter!(
    R6SiegeAdapter,
    "r6siege",
    "Rainbow Six Siege",
    "Ubisoft",
    &["BattlEye"],
    &["RainbowSix.exe", "RainbowSix_BE.exe", "RainbowSix_DX11.exe", "RainbowSix_Vulkan.exe"],
    &["Steam", "Ubisoft Connect"],
    &["BattlEye can restrict module inspection of the protected game process.", "Ubisoft Connect installations are detected through default folders."],
    "Installation folders are inspected read-only; BattlEye-protected process modules may be inaccessible.",
    SupportLevel::Partial
);

pub struct RobloxAdapter;
static ROBLOX_SPEC: GameSpec = GameSpec {
    id: "roblox",
    name: "Roblox",
    publisher: "Roblox Corporation",
    anti_cheat: &["Hyperion (Byfron)"],
    process_names: &["RobloxPlayerBeta.exe", "RobloxStudioBeta.exe"],
    launchers: &["Roblox Player"],
    limitations: &[
        "Roblox uses per-version folders under %LOCALAPPDATA%\\Roblox\\Versions; only the files present there are inspected.",
        "Hyperion protects the player process; module enumeration may fail and is recorded.",
    ],
    detection_notes: "Version folders are inspected for files with executor/exploit names and imported rule matches. No process memory is read.",
    support_level: SupportLevel::Partial,
};
impl GameAdapter for RobloxAdapter {
    fn spec(&self) -> &'static GameSpec {
        &ROBLOX_SPEC
    }
    fn extra_locations(&self) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        if let Some(p) = env_dir("LOCALAPPDATA", "Roblox\\Versions") {
            if p.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&p) {
                    for e in rd.flatten() {
                        let v = e.path();
                        if v.is_dir() && v.join("RobloxPlayerBeta.exe").is_file() {
                            out.push(("Roblox Player (version folder)".into(), v));
                        }
                    }
                }
            }
        }
        out
    }
    fn custom_checks(
        &self,
        installs: &[InstallLocation],
        _ctx: &mut GameContext,
        findings: &mut Vec<Finding>,
    ) {
        const EXECUTOR_WORDS: &[&str] = &[
            "krnl", "fluxus", "synapse", "exploit", "executor", "solara", "jjsploit", "trigon",
            "argon", "electron", "wave", "delta", "hydrogen", "isaeva", "cheats",
        ];
        if let Some(base) = env_dir("LOCALAPPDATA", "Roblox") {
            if base.is_dir() && !installs.is_empty() {
                if let Ok(rd) = std::fs::read_dir(&base) {
                    for e in rd.flatten() {
                        let path = e.path();
                        if e.file_name()
                            .to_string_lossy()
                            .eq_ignore_ascii_case("Versions")
                        {
                            continue;
                        }
                        let name = e.file_name().to_string_lossy().to_string();
                        let lower = name.to_ascii_lowercase();
                        if EXECUTOR_WORDS.iter().any(|w| lower.contains(w))
                            || !name_hits(&name).is_empty()
                        {
                            if let Some(mut f) = builtin_finding("W-GAME-SUSPICIOUS-FILE") {
                                f.why_flagged = format!("Roblox data folder contains '{}', which matches an executor/exploit keyword.", name);
                                f.explanation = "Warning with medium confidence: third-party Roblox executors commonly create folders with these names next to the Roblox data folder. The folder name alone is not proof of cheating.".into();
                                f.file_path = Some(path.to_string_lossy().to_string());
                                f.game = Some("Roblox".into());
                                f.evidence.push(Evidence::new(
                                    "path",
                                    "Folder",
                                    path.to_string_lossy().to_string(),
                                    base.to_string_lossy().to_string(),
                                ));
                                findings.push(f);
                            }
                        }
                    }
                }
            }
        }
    }
}

simple_adapter!(
    PubgAdapter,
    "pubg",
    "PUBG: Battlegrounds",
    "KRAFTON",
    &["BattlEye", "ACE"],
    &["TslGame.exe", "TslGame_BE.exe"],
    &["Steam", "Kakao"],
    &["BattlEye/ACE can restrict module inspection of the protected game process."],
    "Installation folders are inspected read-only; protected process modules may be inaccessible.",
    SupportLevel::Partial
);

simple_adapter!(
    ApexAdapter,
    "apex",
    "Apex Legends",
    "Respawn Entertainment / EA",
    &["Easy Anti-Cheat"],
    &["r5apex.exe", "r5apex_dx12.exe"],
    &["Steam", "EA App"],
    &["Easy Anti-Cheat can restrict module inspection of the protected game process."],
    "Installation folders are inspected read-only; EAC-protected process modules may be inaccessible.",
    SupportLevel::Partial
);

simple_adapter!(
    CodAdapter,
    "cod",
    "Call of Duty",
    &"Activision",
    &["Ricochet", "Easy Anti-Cheat"],
    &["cod.exe", "ModernWarfare.exe", "BlackOps6.exe", "MW2.exe"],
    &["Steam", "Battle.net", "Xbox App"],
    &["Call of Duty installs vary by launcher and title; only Steam and Epic folders and common default paths are checked.", "Ricochet and EAC restrict inspection of protected processes."],
    "Installation folders are detected through Steam, Epic manifests and common default folders. Protected process modules may be inaccessible.",
    SupportLevel::Partial
);

simple_adapter!(
    DayZAdapter,
    "dayz",
    "DayZ",
    "Bohemia Interactive",
    &["BattlEye"],
    &["DayZ_x64.exe", "DayZ_BE.exe"],
    &["Steam"],
    &["BattlEye can restrict module inspection of the protected game process."],
    "Steam installation folders are inspected read-only; BattlEye-protected process modules may be inaccessible.",
    SupportLevel::Partial
);

simple_adapter!(
    PalworldAdapter,
    "palworld",
    "Palworld",
    "Pocketpair",
    &["None by default (community servers)"],
    &["Palworld-Win64-Shipping.exe", "PalServer-Win64-Shipping.exe"],
    &["Steam", "Xbox App"],
    &["Xbox App / Microsoft Store installations use packaged paths that may deny read access; failures are recorded."],
    "Installation folders are inspected read-only. Palworld has no kernel anti-cheat by default, so module lists are usually readable.",
    SupportLevel::Supported
);

// ---------------------------------------------------------------------------
pub fn all() -> Vec<Box<dyn GameAdapter>> {
    vec![
        Box::new(Cs2Adapter),
        Box::new(ValorantAdapter),
        Box::new(FortniteAdapter),
        Box::new(MinecraftAdapter),
        Box::new(FiveMAdapter),
        Box::new(RustAdapter),
        Box::new(R6SiegeAdapter),
        Box::new(RobloxAdapter),
        Box::new(PubgAdapter),
        Box::new(ApexAdapter),
        Box::new(CodAdapter),
        Box::new(DayZAdapter),
        Box::new(PalworldAdapter),
    ]
}

/// Exposed for tests: capability rows that differ from the shared defaults.
pub fn special_capabilities(adapter: &dyn GameAdapter) -> Vec<darkac_core::GameCapability> {
    let spec = adapter.spec();
    let mut caps = crate::base_capabilities(spec);
    let is_kernel_ac = spec
        .anti_cheat
        .iter()
        .any(|ac| ac.starts_with("Riot Vanguard") || ac == &"Hyperion (Byfron)");
    if is_kernel_ac {
        for c in caps.iter_mut() {
            if c.key == "running_process" {
                c.level = SupportLevel::Limited;
                c.note =
                    "Kernel anti-cheat is expected to block inspection of the protected process."
                        .into();
            }
        }
    }
    if adapter.spec().id == "valorant" {
        caps.push(capability("vanguard_state", "Vanguard kernel service state", SupportLevel::Partial, "Service state is recorded as context; DARK AC does not inspect or interact with Vanguard."));
    }
    if adapter.spec().id == "minecraft" {
        caps.push(capability(
            "mod_inventory",
            "Mods folder review",
            SupportLevel::Supported,
            "Mod JAR files are listed and reviewed by name and imported rules.",
        ));
    }
    if adapter.spec().id == "fivem" {
        caps.push(capability(
            "plugin_inventory",
            "Plugins folder review",
            SupportLevel::Supported,
            "FiveM.app plugins are listed and reviewed by name and imported rules.",
        ));
    }
    caps
}
