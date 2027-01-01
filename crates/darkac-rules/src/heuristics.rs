//! Name, extension and keyword heuristics. These only produce Warnings and are always
//! paired with a legitimate-use explanation so a single indicator is never treated as proof.

/// File-name labels commonly used by cheat software, loaders and bypass tools.
/// Matched as whole tokens or known phrases, never as substrings of ordinary words.
pub const SUSPICIOUS_TOKENS: &[&str] = &[
    "aimbot",
    "aimbotting",
    "wallhack",
    "wallhacks",
    "triggerbot",
    "silentaim",
    "noclip",
    "godmode",
    "speedhack",
    "speedhacks",
    "spoofer",
    "hwidspoofer",
    "injector",
    "cheat",
    "cheats",
    "cheater",
    "hack",
    "hacks",
    "hacked",
    "bypass",
    "bypasser",
    "undetected",
    "ragebot",
    "legitbot",
    "antiaim",
    "exploit",
    "exploits",
    "xray",
    "killaura",
    "autoclicker",
    "esp",
    "aimware",
    "gamesense",
    "skeet",
    "fatality",
    "neverlose",
    "onetap",
    "iniuria",
    "chams",
    "bhop",
    "spinbot",
    "skinchanger",
    "resolverfn",
    "inject",
    "dllinject",
    "dma",
];

/// Multi-word phrases that are rarely part of legitimate file names.
pub const SUSPICIOUS_PHRASES: &[&str] = &[
    "silent aim",
    "silentaim",
    "aim assist",
    "aimbot",
    "wall hack",
    "wallhack",
    "trigger bot",
    "memory editor",
    "stream proof",
    "streamproof",
    "fake lag",
    "anti aim",
    "antiaim",
    "skin changer",
    "inventory changer",
    "hwid spoofer",
    "efi spoofer",
    "dma cheat",
    "kernel cheat",
    "cheat menu",
    "radar hack",
    "speed hack",
    "no recoil",
    "recoil script",
    "aim script",
    "auto shoot",
    "auto clicker",
    "trigger bot",
    "spin bot",
    "bunny hop",
    "smooth aim",
    "magic bullet",
    "damage hack",
    "ammo hack",
];

/// Medical/legitimate confusable tokens that are excluded from the generic "hack" match
/// when they appear as part of a longer token (token matching already prevents this).
pub fn tokenize_lower(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

/// Return suspicious tokens/phrases found in a file name, process name or registry name.
pub fn name_hits(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut hits: Vec<String> = Vec::new();
    for token in tokenize_lower(text) {
        if SUSPICIOUS_TOKENS.contains(&token.as_str()) && !hits.contains(&token) {
            hits.push(token);
        }
    }
    // Also inspect the stem without dots/dashes so "wall-hack" and "aim bot" match phrases.
    let normalized = lower.replace(['-', '_', '.', ' '], " ");
    for phrase in SUSPICIOUS_PHRASES {
        if (lower.contains(phrase) || normalized.contains(phrase))
            && !hits.iter().any(|h| h == phrase)
        {
            hits.push((*phrase).to_string());
        }
    }
    // "hack" also appears inside "hacktool"; treat tokens with a suspicious prefix.
    for token in tokenize_lower(text) {
        for prefix in [
            "aimbot",
            "wallhack",
            "triggerbot",
            "speedhack",
            "spoofer",
            "injector",
            "cheat",
        ] {
            if token.starts_with(prefix)
                && token.len() > prefix.len()
                && token.len() <= prefix.len() + 6
                && !hits.contains(&token)
            {
                hits.push(token.clone());
            }
        }
    }
    hits
}

pub const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "cpl", "msi", "sys", "drv", "ocx", "efi",
];
pub const SCRIPT_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "reg", "inf", "py",
    "sh",
];
pub const DOCUMENT_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "gif", "mp3", "mp4", "zip",
    "rar", "7z", "rtf", "csv", "ppt", "pptx", "log", "json", "xml", "html",
];

pub fn extension_of(name: &str) -> String {
    std::path::Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn is_executable_ext(ext: &str) -> bool {
    EXECUTABLE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}
pub fn is_script_ext(ext: &str) -> bool {
    SCRIPT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}

/// Detect names like `invoice.pdf.exe` where an executable hides behind a document extension.
pub fn double_extension(name: &str) -> Option<String> {
    let parts: Vec<String> = name.split('.').map(|s| s.to_ascii_lowercase()).collect();
    if parts.len() < 3 {
        return None;
    }
    let last = parts.last()?;
    let prev = parts.get(parts.len() - 2)?;
    if DOCUMENT_EXTENSIONS.contains(&last.as_str())
        && (is_executable_ext(prev) || is_script_ext(prev))
    {
        return Some(format!(".{}.{}", prev, last));
    }
    if EXECUTABLE_EXTENSIONS.contains(&last.as_str())
        && DOCUMENT_EXTENSIONS.contains(&prev.as_str())
    {
        return Some(format!(".{}.{}", prev, last));
    }
    None
}

/// Obvious obfuscation patterns used in Run dialog and task command strings.
pub fn obfuscation_reason(command: &str) -> Option<&'static str> {
    let lower = command.to_ascii_lowercase();
    if lower.contains("^")
        && (lower.contains("cmd") || lower.contains("powershell") || lower.contains("rundll"))
    {
        return Some("caret-escaped command line");
    }
    if lower.contains("${") || lower.contains("`") {
        return Some("backtick or variable-obfuscated command line");
    }
    if lower.contains("frombase64string") || lower.contains("-enc") || lower.contains("-ec ") {
        return Some("encoded command payload");
    }
    if lower.contains("invoke-expression") || lower.contains("iex(") {
        return Some("dynamic expression execution");
    }
    if (lower.contains("http://") || lower.contains("https://"))
        && (lower.contains("powershell")
            || lower.contains("mshta")
            || lower.contains("certutil")
            || lower.contains("bitsadmin")
            || lower.contains("curl")
            || lower.contains("wget"))
    {
        return Some("command downloads content from the internet");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_matched_on_boundaries() {
        assert!(name_hits("aimbot.exe").contains(&"aimbot".to_string()));
        assert!(name_hits("my_wallhack_v2.dll").contains(&"wallhack".to_string()));
        assert!(
            name_hits("espresso_machine.exe").is_empty(),
            "esp must not match inside espresso"
        );
        assert!(name_hits("game_launcher.exe").is_empty());
    }

    #[test]
    fn phrases_are_matched() {
        let hits = name_hits("Silent Aim Helper");
        assert!(hits.iter().any(|h| h == "silent aim"));
        assert!(name_hits("no recoil script.ahk")
            .iter()
            .any(|h| h == "no recoil"));
    }

    #[test]
    fn double_extensions() {
        assert_eq!(
            double_extension("invoice.pdf.exe").as_deref(),
            Some(".pdf.exe")
        );
        assert_eq!(
            double_extension("notes.txt.scr").as_deref(),
            Some(".txt.scr")
        );
        assert!(double_extension("normal.exe").is_none());
        assert!(double_extension("archive.zip").is_none());
    }

    #[test]
    fn extension_classes() {
        assert!(is_executable_ext("EXE"));
        assert!(is_script_ext("ps1"));
        assert!(!is_executable_ext("txt"));
        assert_eq!(extension_of("C:\\a\\b.DLL"), "dll");
    }

    #[test]
    fn obfuscation_patterns() {
        assert!(obfuscation_reason("powershell -w hidden -enc AAA").is_some());
        assert!(obfuscation_reason("cmd /c p^o^w^e^r^s^h^e^l^l").is_some());
        assert!(obfuscation_reason("notepad.exe readme.txt").is_none());
    }
}
