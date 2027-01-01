//! Catalog of legitimate software that commonly triggers security heuristics.
//! Used to attach a plain-language legitimate explanation to warnings.

pub struct LegitSoftware {
    /// Lower-case executable or process name.
    pub process: &'static str,
    pub vendor: &'static str,
    pub category: &'static str,
    pub explanation: &'static str,
}

pub const LEGITIMATE_SOFTWARE: &[LegitSoftware] = &[
    LegitSoftware { process: "obs64.exe", vendor: "OBS Project", category: "Screen recording", explanation: "OBS Studio captures the screen and loads graphics-hook DLLs into games. This is normal for recording and streaming." },
    LegitSoftware { process: "obs32.exe", vendor: "OBS Project", category: "Screen recording", explanation: "OBS Studio captures the screen and loads graphics-hook DLLs into games. This is normal for recording and streaming." },
    LegitSoftware { process: "obs-browser-page.exe", vendor: "OBS Project", category: "Screen recording", explanation: "OBS browser source helper process." },
    LegitSoftware { process: "discord.exe", vendor: "Discord Inc.", category: "Communication", explanation: "Discord loads an overlay (DiscordHook) into games when the in-game overlay is enabled." },
    LegitSoftware { process: "steam.exe", vendor: "Valve", category: "Game launcher", explanation: "Steam loads the Steam overlay and game-shader caches into games." },
    LegitSoftware { process: "steamwebhelper.exe", vendor: "Valve", category: "Game launcher", explanation: "Steam's embedded browser helper." },
    LegitSoftware { process: "gameoverlayui.exe", vendor: "Valve", category: "Game overlay", explanation: "Steam in-game overlay process." },
    LegitSoftware { process: "overwolf.exe", vendor: "Overwolf", category: "Game overlay", explanation: "Overwolf is an in-game overlay and mod platform used by many legitimate game tools." },
    LegitSoftware { process: "overwolfbrowser.exe", vendor: "Overwolf", category: "Game overlay", explanation: "Overwolf overlay browser helper." },
    LegitSoftware { process: "msiafterburner.exe", vendor: "MSI", category: "Hardware tuning", explanation: "MSI Afterburner is a graphics-card tuning and monitoring tool and loads its monitoring driver." },
    LegitSoftware { process: "rtss.exe", vendor: "Guru3D", category: "Frame-rate limiter", explanation: "RivaTuner Statistics Server draws the on-screen performance overlay and limits frame rate." },
    LegitSoftware { process: "rtsshooksloader64.exe", vendor: "Guru3D", category: "Frame-rate limiter", explanation: "RivaTuner Statistics Server helper that injects the overlay hook into games." },
    LegitSoftware { process: "openhardwaremonitor.exe", vendor: "Open Hardware Monitor", category: "Hardware monitoring", explanation: "Hardware monitoring tool that reads sensors through a kernel driver." },
    LegitSoftware { process: "hwinfo64.exe", vendor: "REALiX", category: "Hardware monitoring", explanation: "Hardware information and sensor monitoring tool." },
    LegitSoftware { process: "cpuz.exe", vendor: "CPUID", category: "Hardware information", explanation: "CPU-Z reads low-level hardware information through CPUID's driver." },
    LegitSoftware { process: "gpuz.exe", vendor: "TechPowerUp", category: "Hardware information", explanation: "GPU-Z reads graphics-card registers through its driver." },
    LegitSoftware { process: "armourycrate.exe", vendor: "ASUS", category: "RGB and fan control", explanation: "ASUS Armoury Crate controls fans, lighting and laptop performance modes." },
    LegitSoftware { process: "icue.exe", vendor: "Corsair", category: "RGB and fan control", explanation: "Corsair iCUE controls peripherals, lighting and cooling." },
    LegitSoftware { process: "synapse3.exe", vendor: "Razer", category: "Peripheral software", explanation: "Razer Synapse controls mouse and keyboard settings, including macro support." },
    LegitSoftware { process: "synapse.exe", vendor: "Razer", category: "Peripheral software", explanation: "Razer Synapse peripheral configuration software." },
    LegitSoftware { process: "lghub.exe", vendor: "Logitech", category: "Peripheral software", explanation: "Logitech G HUB configures mice and keyboards, including macro support." },
    LegitSoftware { process: "logioptionsplus.exe", vendor: "Logitech", category: "Peripheral software", explanation: "Logitech Options+ configures Logitech peripherals." },
    LegitSoftware { process: "wallpaper32.exe", vendor: "Wallpaper Engine", category: "Desktop customization", explanation: "Wallpaper Engine renders animated desktop wallpapers and hooks the desktop." },
    LegitSoftware { process: "vmware-vmx.exe", vendor: "VMware", category: "Virtual machine", explanation: "VMware Workstation virtual machine process." },
    LegitSoftware { process: "virtualboxvm.exe", vendor: "Oracle", category: "Virtual machine", explanation: "Oracle VirtualBox virtual machine process." },
    LegitSoftware { process: "vmmem.exe", vendor: "Microsoft", category: "Virtual machine", explanation: "Hyper-V / Windows Subsystem for Linux virtual machine memory process." },
    LegitSoftware { process: "qemu-system-x86_64.exe", vendor: "QEMU", category: "Virtual machine", explanation: "QEMU emulator process." },
    LegitSoftware { process: "devenv.exe", vendor: "Microsoft", category: "Development tool", explanation: "Visual Studio development environment." },
    LegitSoftware { process: "code.exe", vendor: "Microsoft", category: "Development tool", explanation: "Visual Studio Code editor." },
    LegitSoftware { process: "x64dbg.exe", vendor: "x64dbg", category: "Debugger", explanation: "Open-source debugger. Debuggers can inspect other processes and are legitimate development and research tools; presence alone is not evidence of cheating." },
    LegitSoftware { process: "windbg.exe", vendor: "Microsoft", category: "Debugger", explanation: "Microsoft kernel and user-mode debugger (Windows SDK)." },
    LegitSoftware { process: "ollydbg.exe", vendor: "OllyDbg", category: "Debugger", explanation: "Legacy user-mode debugger used for reverse engineering and malware analysis." },
    LegitSoftware { process: "cheatengine-x86_64.exe", vendor: "Cheat Engine", category: "Memory scanner", explanation: "Cheat Engine is a legitimate game-modding and memory-scanning tool (and the source of dbk64.sys). It is not proof of cheating by itself." },
    LegitSoftware { process: "cheatengine-x86_64-standalonepackage.exe", vendor: "Cheat Engine", category: "Memory scanner", explanation: "Cheat Engine standalone package." },
    LegitSoftware { process: "processhacker.exe", vendor: "System Informer", category: "System inspection", explanation: "System Informer (Process Hacker) is an advanced process and system inspection tool." },
    LegitSoftware { process: "systeminformer.exe", vendor: "System Informer", category: "System inspection", explanation: "System Informer (Process Hacker) is an advanced process and system inspection tool." },
    LegitSoftware { process: "procexp64.exe", vendor: "Microsoft Sysinternals", category: "System inspection", explanation: "Process Explorer from Sysinternals." },
    LegitSoftware { process: "procmon64.exe", vendor: "Microsoft Sysinternals", category: "System inspection", explanation: "Process Monitor from Sysinternals." },
    LegitSoftware { process: "autoruns64.exe", vendor: "Microsoft Sysinternals", category: "System inspection", explanation: "Autoruns from Sysinternals." },
    LegitSoftware { process: "everything.exe", vendor: "voidtools", category: "File search", explanation: "Everything is a fast file-search tool." },
    LegitSoftware { process: "sharex.exe", vendor: "ShareX", category: "Screen capture", explanation: "ShareX records screens and uploads screenshots by request." },
    LegitSoftware { process: "streamlabs.exe", vendor: "Streamlabs", category: "Streaming", explanation: "Streamlabs Desktop streaming software (based on OBS)." },
    LegitSoftware { process: "nvcamera.exe", vendor: "NVIDIA", category: "Graphics", explanation: "NVIDIA overlay component." },
    LegitSoftware { process: "nvidia share.exe", vendor: "NVIDIA", category: "Graphics", explanation: "NVIDIA GeForce Experience overlay (ShadowPlay)." },
    LegitSoftware { process: "nvcontainer.exe", vendor: "NVIDIA", category: "Graphics", explanation: "NVIDIA container service." },
    LegitSoftware { process: "voicemeeter.exe", vendor: "VB-Audio", category: "Audio", explanation: "Voicemeeter virtual audio mixer (loads an audio driver)." },
    LegitSoftware { process: "voicemeeterpro.exe", vendor: "VB-Audio", category: "Audio", explanation: "Voicemeeter virtual audio mixer (loads an audio driver)." },
    LegitSoftware { process: "modrinth app.exe", vendor: "Modrinth", category: "Minecraft launcher", explanation: "Modrinth App manages Minecraft mods and instances." },
    LegitSoftware { process: "curseforge.exe", vendor: "Overwolf", category: "Minecraft launcher", explanation: "CurseForge manages Minecraft modpacks." },
    LegitSoftware { process: "prismlauncher.exe", vendor: "Prism Launcher", category: "Minecraft launcher", explanation: "Prism Launcher is an open-source Minecraft launcher." },
];

/// Find a legitimate-software entry by executable/process/file name.
pub fn lookup_name(name: &str) -> Option<&'static LegitSoftware> {
    let lower = name.to_ascii_lowercase();
    LEGITIMATE_SOFTWARE.iter().find(|e| e.process == lower)
}

/// Find by full path (uses the file name component).
pub fn lookup_path(path: &str) -> Option<&'static LegitSoftware> {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    let name = lower.rsplit('\\').next().unwrap_or(&lower);
    LEGITIMATE_SOFTWARE.iter().find(|e| e.process == name)
}

/// Explanatory sentence for findings about software that has a legitimate reason to
/// load overlays, drivers or hooks.
pub fn explanation_for(name: &str) -> Option<String> {
    lookup_name(name).map(|e| {
        format!(
            "{}. Legitimate use: {} ({}). This indicator alone is not evidence of cheating.",
            e.explanation, e.vendor, e.category
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups_are_case_insensitive() {
        assert!(lookup_name("OBS64.EXE").is_some());
        assert!(lookup_path("C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe").is_some());
        assert!(lookup_name("totally_unknown_tool.exe").is_none());
    }

    #[test]
    fn explanations_mention_legitimate_use() {
        let e = explanation_for("rtss.exe").unwrap();
        assert!(e.contains("Legitimate use"));
        assert!(e.contains("not evidence of cheating"));
    }

    #[test]
    fn catalog_has_no_duplicate_process_names() {
        let mut names: Vec<&str> = LEGITIMATE_SOFTWARE.iter().map(|e| e.process).collect();
        let total = names.len();
        names.sort();
        names.dedup();
        assert_eq!(total, names.len());
    }
}
