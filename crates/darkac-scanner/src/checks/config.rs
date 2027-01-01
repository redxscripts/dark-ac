//! Read-only configuration checks: hosts file, system proxy/PAC, static DNS,
//! Windows Firewall profiles, PATH anomalies and Defender exclusions.
//!
//! Everything in this module only reads files and registry values. Nothing is
//! modified, and each finding is a heuristic Warning with the legitimate-use
//! context recorded by its rule.

use crate::ctx::{FindingSink, ScanCtx};
use crate::util::{ev, mk};
use darkac_core::{CollectionIssue, Confidence, Severity};
use darkac_windows::helpers::{
    expand_env, hkcu, hklm, is_user_writable_path, reg_enum_subkeys, reg_enum_values,
    reg_get_string, reg_get_u32, reg_key_exists, VIEW_32, VIEW_64,
};
use std::net::IpAddr;
use std::path::PathBuf;

const MAX_EVIDENCE: usize = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsEntry {
    pub ip: String,
    pub hostnames: Vec<String>,
}

/// Parse active hosts-file mappings. Comments (`#`) and blank lines are ignored.
pub fn parse_hosts(content: &str) -> Vec<HostsEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        if ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let hostnames: Vec<String> = parts.map(|h| h.to_ascii_lowercase()).collect();
        if hostnames.is_empty() {
            continue;
        }
        out.push(HostsEntry {
            ip: ip.to_string(),
            hostnames,
        });
    }
    out
}

const LOCALHOST_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "local",
];

/// The default Windows hosts file only maps localhost to a loopback address
/// (and normally does so only in comments). Anything else is non-default.
pub fn is_default_hosts_entry(entry: &HostsEntry) -> bool {
    let ip = entry.ip.trim_matches(|c| c == '[' || c == ']');
    let loopback = matches!(ip, "127.0.0.1" | "::1");
    loopback
        && entry
            .hostnames
            .iter()
            .all(|h| LOCALHOST_NAMES.contains(&h.as_str()))
}

/// Domain labels (single labels) that indicate game, anti-cheat, security or
/// update infrastructure when redirected through a hosts entry.
const SENSITIVE_HOST_LABELS: &[&str] = &[
    // Games and launchers
    "steampowered",
    "steamcommunity",
    "steamstatic",
    "steamcontent",
    "steamgames",
    "valvesoftware",
    "valve",
    "epicgames",
    "unrealengine",
    "easyanticheat",
    "battleye",
    "riotgames",
    "riotclient",
    "vanguard",
    "faceit",
    "esea",
    "blizzard",
    "battlenet",
    "battle",
    "ubisoft",
    "ubisoftconnect",
    "ea",
    "origin",
    "easports",
    "activision",
    "callofduty",
    "bungie",
    "roblox",
    "mojang",
    "minecraft",
    "rockstargames",
    "take2games",
    "nexon",
    "ncsoft",
    "wargaming",
    "escapefromtarkov",
    "battlestategames",
    "pubg",
    "krafton",
    "jagex",
    "facepunch",
    "hoyoverse",
    "mihoyo",
    "genshin",
    "hoyolab",
    "supercell",
    "tencent",
    // Security and update infrastructure
    "windowsupdate",
    "wustat",
    "wdcp",
    "smartscreen",
    "msftconnecttest",
    "msftncsi",
    "defender",
    "definitionupdates",
    "crl",
    "ocsp",
    "digicert",
    "verisign",
    "symantec",
    "globalsign",
    "sectigo",
    "comodoca",
    "letsencrypt",
];

/// Multi-label domains for security/update endpoints whose labels are generic.
const SENSITIVE_HOST_DOMAINS: &[&str] = &[
    "update.microsoft.com",
    "download.microsoft.com",
    "definitionupdates.microsoft.com",
    "smartscreen.microsoft.com",
    "wdcp.microsoft.com",
    "wdcpalt.microsoft.com",
    "windowsupdate.microsoft.com",
];

fn host_matches_keyword(host: &str, keyword: &str) -> bool {
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if keyword.contains('.') {
        let key_labels: Vec<&str> = keyword.split('.').collect();
        labels.len() >= key_labels.len()
            && labels[labels.len() - key_labels.len()..] == key_labels[..]
    } else {
        labels.contains(&keyword)
    }
}

pub fn is_sensitive_hostname(hostname: &str) -> bool {
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    SENSITIVE_HOST_LABELS
        .iter()
        .any(|label| host_matches_keyword(&host, label))
        || SENSITIVE_HOST_DOMAINS
            .iter()
            .any(|domain| host_matches_keyword(&host, domain))
}

pub fn hosts_confidence(entries: &[HostsEntry]) -> Confidence {
    if entries
        .iter()
        .any(|e| e.hostnames.iter().any(|h| is_sensitive_hostname(h)))
    {
        Confidence::High
    } else {
        Confidence::Medium
    }
}

fn run_hosts(ctx: &mut ScanCtx) {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let path = PathBuf::from(root).join("System32\\drivers\\etc\\hosts");
    let ps = path.to_string_lossy().to_string();
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ctx.issue(CollectionIssue::unavailable(
                "config",
                &ps,
                "The hosts file was not found, so hosts-file mappings could not be checked.",
            ));
            return;
        }
        Err(e) => {
            ctx.issue(CollectionIssue::degraded(
                "config",
                &ps,
                format!("The hosts file could not be read: {}", e),
                false,
            ));
            return;
        }
    };
    let content = String::from_utf8_lossy(&bytes);
    let entries: Vec<HostsEntry> = parse_hosts(&content)
        .into_iter()
        .filter(|e| !is_default_hosts_entry(e))
        .collect();
    if entries.is_empty() {
        return;
    }
    let confidence = hosts_confidence(&entries);
    let mut f = mk("W-HOSTS-FILE-ENTRY", Severity::Warning, confidence);
    f.file_path = Some(ps.clone());
    f.why_flagged = format!(
        "The hosts file contains {} active mapping(s) other than the default localhost entries{}.",
        entries.len(),
        if confidence == Confidence::High {
            ", including a game, anti-cheat, security or update domain"
        } else {
            ""
        }
    );
    if confidence == Confidence::High {
        f.explanation = "Warning with high confidence: a game, anti-cheat, security or update domain is redirected through the hosts file. This can block updates or route traffic, but hosts files can also be managed by ad-blockers or IT policy.".into();
    }
    for e in entries.iter().take(MAX_EVIDENCE) {
        f.evidence.push(ev(
            "hosts",
            "Hosts mapping",
            format!("{} -> {}", e.hostnames.join(" "), e.ip),
            ps.clone(),
        ));
    }
    if entries.len() > MAX_EVIDENCE {
        f.evidence.push(ev(
            "note",
            "Additional mappings",
            format!(
                "{} more mapping(s) not listed.",
                entries.len() - MAX_EVIDENCE
            ),
            ps.clone(),
        ));
    }
    f.limitations = format!(
        "{} Only static hosts-file text is read; DNS cache, resolver policy and who edited the file are not inspected.",
        f.limitations.trim()
    );
    ctx.push(f);
}

const INTERNET_SETTINGS: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxySettings {
    pub enabled: bool,
    pub server: Option<String>,
    pub auto_config_url: Option<String>,
}

impl ProxySettings {
    pub fn is_configured(&self) -> bool {
        let server_set = self.enabled
            && self
                .server
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
        let pac_set = self
            .auto_config_url
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        server_set || pac_set
    }
}

fn host_is_local(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback() || ip.is_unspecified(),
        Err(_) => false,
    }
}

fn proxy_host(value: &str) -> String {
    let v = value.trim();
    let v = match v.rsplit_once("://") {
        Some((_, rest)) => rest,
        None => v,
    };
    let authority = v.split(['/', '?', '#']).next().unwrap_or(v);
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if let Some(rest) = hostport.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_ascii_lowercase();
    }
    match hostport.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => {
            host.to_ascii_lowercase()
        }
        _ => hostport.to_ascii_lowercase(),
    }
}

/// True when any entry in `ProxyServer` points at loopback or the wildcard address.
pub fn proxy_is_loopback(server: &str) -> bool {
    server.split(';').any(|part| {
        let value = part.split_once('=').map(|(_, v)| v).unwrap_or(part);
        host_is_local(&proxy_host(value))
    })
}

/// True when an AutoConfigURL points at loopback, the wildcard address or a local file.
pub fn pac_url_is_local(url: &str) -> bool {
    let u = url.trim().to_ascii_lowercase();
    if u.starts_with("file:") {
        return true;
    }
    let Some((scheme, rest)) = u.split_once("://") else {
        return false;
    };
    if scheme == "file" {
        return true;
    }
    host_is_local(&proxy_host(rest))
}

fn run_proxy(ctx: &mut ScanCtx) {
    let settings = ProxySettings {
        enabled: reg_get_u32(hkcu(), INTERNET_SETTINGS, "ProxyEnable").unwrap_or(0) != 0,
        server: reg_get_string(hkcu(), INTERNET_SETTINGS, "ProxyServer"),
        auto_config_url: reg_get_string(hkcu(), INTERNET_SETTINGS, "AutoConfigURL"),
    };
    if !settings.is_configured() {
        return;
    }
    let proxy_active = settings.enabled
        && settings
            .server
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
    let loopback_proxy = proxy_active
        && settings
            .server
            .as_deref()
            .map(proxy_is_loopback)
            .unwrap_or(false);
    let local_pac = settings
        .auto_config_url
        .as_deref()
        .map(pac_url_is_local)
        .unwrap_or(false);
    let confidence = if loopback_proxy || local_pac {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    let mut f = mk("W-PROXY-CONFIGURED", Severity::Warning, confidence);
    let mut reasons = Vec::new();
    if proxy_active {
        reasons.push(format!(
            "an enabled proxy server ({})",
            settings.server.as_deref().unwrap_or("").trim()
        ));
    }
    if let Some(pac) = settings
        .auto_config_url
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        reasons.push(format!("a PAC script ({})", pac.trim()));
    }
    f.why_flagged = format!(
        "Windows Internet Settings configure {}{}.",
        reasons.join(" and "),
        if loopback_proxy || local_pac {
            "; a loopback or local address can intercept traffic on this PC"
        } else {
            ""
        }
    );
    if proxy_active {
        f.evidence.push(ev(
            "registry",
            "ProxyEnable / ProxyServer",
            format!(
                "ProxyEnable={}, ProxyServer={}",
                if settings.enabled { 1 } else { 0 },
                settings.server.as_deref().unwrap_or("").trim()
            ),
            format!("HKCU\\{}\\ (WinINET)", INTERNET_SETTINGS),
        ));
    }
    if let Some(pac) = &settings.auto_config_url {
        f.evidence.push(ev(
            "registry",
            "AutoConfigURL",
            pac.trim().to_string(),
            format!("HKCU\\{}\\ (WinINET)", INTERNET_SETTINGS),
        ));
    }
    f.limitations = format!(
        "{} WinHTTP, WinINET per-connection flags, VPN clients and per-application proxy settings are not inspected.",
        f.limitations.trim()
    );
    ctx.push(f);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsClass {
    /// Ordinary public DNS server (for example 8.8.8.8 or 1.1.1.1).
    Public,
    /// Private-range, link-local or unique-local address.
    Private,
    /// Loopback or wildcard address.
    Local,
}

/// Classify a single DNS server address. Returns `None` for unparseable tokens.
pub fn classify_dns_server(raw: &str) -> Option<DnsClass> {
    let mut s = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if let Some((addr, _zone)) = s.split_once('%') {
        s = addr;
    }
    let ip: IpAddr = s.parse().ok()?;
    Some(match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_unspecified() {
                DnsClass::Local
            } else if v4.is_private() || v4.is_link_local() {
                DnsClass::Private
            } else {
                DnsClass::Public
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                DnsClass::Local
            } else if v6.is_unique_local() || v6.is_unicast_link_local() {
                DnsClass::Private
            } else {
                DnsClass::Public
            }
        }
    })
}

/// Split a `NameServer` value (comma/space separated list) into server tokens.
pub fn split_dns_servers(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

struct DnsSource {
    path: String,
    raw: String,
}

fn collect_dns_sources() -> (Vec<DnsSource>, bool) {
    let bases = [
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters",
    ];
    let mut out = Vec::new();
    let mut saw_interface_key = false;
    for base in bases {
        if let Some(raw) = reg_get_string(hklm(), base, "NameServer") {
            out.push(DnsSource {
                path: base.to_string(),
                raw,
            });
        }
        let interfaces = format!("{}\\Interfaces", base);
        if reg_key_exists(hklm(), &interfaces) {
            saw_interface_key = true;
        }
        for sub in reg_enum_subkeys(hklm(), &interfaces) {
            let path = format!("{}\\{}", interfaces, sub);
            if let Some(raw) = reg_get_string(hklm(), &path, "NameServer") {
                out.push(DnsSource { path, raw });
            }
        }
    }
    (out, saw_interface_key)
}

fn run_dns(ctx: &mut ScanCtx) {
    let (sources, saw_interfaces) = collect_dns_sources();
    if !saw_interfaces {
        ctx.issue(CollectionIssue::degraded(
            "config",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
            "The TCP/IP interface key could not be read, so per-interface static DNS settings may be missing.",
            false,
        ));
    }
    let mut hits: Vec<(String, String, DnsClass)> = Vec::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    for source in &sources {
        for server in split_dns_servers(&source.raw) {
            let key = (source.path.clone(), server.clone());
            if seen.contains(&key) {
                continue;
            }
            if let Some(class @ (DnsClass::Local | DnsClass::Private)) =
                classify_dns_server(&server)
            {
                seen.push(key);
                hits.push((source.path.clone(), server, class));
            }
        }
    }
    if hits.is_empty() {
        return;
    }
    let any_local = hits.iter().any(|(_, _, c)| *c == DnsClass::Local);
    let confidence = if any_local {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    let mut f = mk("W-DNS-CONFIG", Severity::Warning, confidence);
    f.why_flagged = format!(
        "{} static DNS server(s) are configured with loopback, wildcard or private-range addresses, which can override normal name resolution.",
        hits.len()
    );
    for (path, server, class) in hits.iter().take(MAX_EVIDENCE) {
        let kind = match class {
            DnsClass::Local => "loopback/wildcard",
            DnsClass::Private => "private-range",
            DnsClass::Public => "public",
        };
        f.evidence.push(ev(
            "registry",
            "Static NameServer",
            format!("{} ({})", server, kind),
            format!("HKLM\\{}\\NameServer", path),
        ));
    }
    if hits.len() > MAX_EVIDENCE {
        f.evidence.push(ev(
            "note",
            "Additional servers",
            format!("{} more server(s) not listed.", hits.len() - MAX_EVIDENCE),
            "TCP/IP NameServer registry values",
        ));
    }
    f.explanation = format!(
        "Warning with {} confidence: static DNS overrides can redirect or block domains, but local resolvers (for example Pi-hole) and corporate DNS legitimately use private or loopback addresses, and DHCP-provided DNS is not flagged. {}",
        confidence.as_str(),
        if confidence == Confidence::Low {
            "Confidence is low because only private-range addresses were found."
        } else {
            "Confidence is raised because a loopback or wildcard resolver is configured."
        }
    );
    ctx.push(f);
}

const FIREWALL_POLICY: &str =
    "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy";
const FIREWALL_PROFILES: &[(&str, &str)] = &[
    ("DomainProfile", "Domain"),
    ("StandardProfile", "Private (Standard)"),
    ("PublicProfile", "Public"),
];

fn run_firewall(ctx: &mut ScanCtx) {
    let mut disabled: Vec<(&str, String)> = Vec::new();
    for (subkey, label) in FIREWALL_PROFILES {
        let path = format!("{}\\{}", FIREWALL_POLICY, subkey);
        if reg_get_u32(hklm(), &path, "EnableFirewall") == Some(0) {
            disabled.push((*label, path));
        }
    }
    if disabled.is_empty() {
        return;
    }
    let confidence = if disabled.len() == FIREWALL_PROFILES.len() {
        Confidence::High
    } else {
        Confidence::Medium
    };
    let mut f = mk("W-FIREWALL-DISABLED", Severity::Warning, confidence);
    f.tags.push("legit-explanation".into());
    f.why_flagged = format!(
        "Windows Firewall is disabled for {} profile(s): {}.",
        disabled.len(),
        disabled
            .iter()
            .map(|(label, _)| *label)
            .collect::<Vec<_>>()
            .join(", ")
    );
    f.explanation = format!(
        "Warning with {} confidence: EnableFirewall is explicitly 0. {}",
        confidence.as_str(),
        if confidence == Confidence::High {
            "All three Windows Firewall profiles are disabled."
        } else {
            "At least one profile still has Windows Firewall enabled."
        }
    );
    for (label, path) in &disabled {
        f.evidence.push(ev(
            "registry",
            format!("{} profile", label),
            "EnableFirewall = 0",
            format!("HKLM\\{}\\EnableFirewall", path),
        ));
    }
    f.limitations = format!(
        "{} Third-party firewalls and managed policies commonly disable Windows Firewall.",
        f.limitations.trim()
    );
    ctx.push(f);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathAnomaly {
    pub scope: &'static str,
    pub index: usize,
    pub entry: String,
    pub reason: String,
}

fn is_absolute_windows_path(s: &str) -> bool {
    let b = s.as_bytes();
    s.starts_with("\\\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
}

fn normalize_dir(path: &str) -> String {
    path.replace('/', "\\")
        .trim()
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn risky_path_location(normalized: &str) -> Option<&'static str> {
    let parts: Vec<&str> = normalized.split('\\').collect();
    if parts.contains(&"temp") || parts.contains(&"tmp") {
        return Some("Temp directory");
    }
    if parts.contains(&"downloads") {
        return Some("Downloads directory");
    }
    if parts
        .windows(2)
        .any(|w| w[0] == "users" && w[1] == "public")
        || normalized == "c:\\users\\public"
    {
        return Some("Public directory");
    }
    None
}

/// Analyze machine and user PATH strings. `system32` is the normalized
/// System32 directory (passed explicitly so the logic is testable).
pub fn analyze_path_with(
    machine: Option<&str>,
    user: Option<&str>,
    system32: &str,
) -> Vec<PathAnomaly> {
    let system32 = normalize_dir(system32);
    let mut out: Vec<PathAnomaly> = Vec::new();

    for (scope, raw) in [("machine", machine), ("user", user)] {
        let Some(raw) = raw else { continue };
        if raw.trim().is_empty() {
            continue;
        }
        let entries: Vec<&str> = raw.split(';').collect();
        let mut expanded: Vec<Option<String>> = Vec::with_capacity(entries.len());
        for e in &entries {
            let trimmed = e.trim();
            if trimmed.is_empty() {
                expanded.push(None);
            } else {
                expanded.push(Some(expand_env(trimmed)));
            }
        }
        let system32_index = if scope == "machine" {
            expanded.iter().position(|e| {
                e.as_deref()
                    .map(|s| normalize_dir(s) == system32)
                    .unwrap_or(false)
            })
        } else {
            None
        };

        for (index, raw_entry) in entries.iter().enumerate() {
            let trimmed = raw_entry.trim();
            let value = expanded[index].clone().unwrap_or_default();
            let mut reasons: Vec<String> = Vec::new();
            if trimmed.is_empty() {
                reasons.push("empty entry resolves to the current directory".into());
                out.push(PathAnomaly {
                    scope,
                    index,
                    entry: "(empty)".into(),
                    reason: reasons.join("; "),
                });
                continue;
            }
            // Leave unexpanded variables alone instead of misclassifying them as relative.
            if value.contains('%') {
                continue;
            }
            if !is_absolute_windows_path(&value) {
                reasons.push("relative path resolves against the current directory".into());
            } else {
                let normalized = normalize_dir(&value);
                if let Some(where_) = risky_path_location(&normalized) {
                    reasons.push(format!("points into the user-writable {}", where_));
                }
                if scope == "machine"
                    && system32_index.map(|s| index < s).unwrap_or(false)
                    && is_user_writable_path(&value)
                {
                    reasons.push("user-writable entry appears before System32".into());
                }
            }
            if !reasons.is_empty() {
                out.push(PathAnomaly {
                    scope,
                    index,
                    entry: trimmed.to_string(),
                    reason: reasons.join("; "),
                });
            }
        }
    }
    out
}

fn run_path(ctx: &mut ScanCtx) {
    let machine_key = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";
    let user_key = "Environment";
    let machine = reg_get_string(hklm(), machine_key, "Path");
    let user = reg_get_string(hkcu(), user_key, "Path");
    if machine.is_none() {
        ctx.issue(CollectionIssue::degraded(
            "config",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\\Path",
            "The machine PATH value could not be read, so machine PATH anomalies could not be evaluated.",
            false,
        ));
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let system32 = PathBuf::from(root)
        .join("System32")
        .to_string_lossy()
        .to_string();
    let anomalies = analyze_path_with(machine.as_deref(), user.as_deref(), &system32);
    if anomalies.is_empty() {
        return;
    }
    let mut f = mk("W-PATH-ANOMALY", Severity::Warning, Confidence::Medium);
    let before_system32 = anomalies
        .iter()
        .any(|a| a.reason.contains("before System32"));
    f.why_flagged = format!(
        "{} PATH anomal{} found{}.",
        anomalies.len(),
        if anomalies.len() == 1 { "y" } else { "ies" },
        if before_system32 {
            ", including a user-writable machine PATH entry before System32"
        } else {
            ""
        }
    );
    for a in anomalies.iter().take(MAX_EVIDENCE) {
        let source = if a.scope == "machine" {
            format!("HKLM\\{}\\Path (entry #{})", machine_key, a.index + 1)
        } else {
            format!("HKCU\\{}\\Path (entry #{})", user_key, a.index + 1)
        };
        f.evidence.push(ev(
            "registry",
            format!("{} PATH entry", a.scope),
            format!("{}: {}", a.entry, a.reason),
            source,
        ));
    }
    if anomalies.len() > MAX_EVIDENCE {
        f.evidence.push(ev(
            "note",
            "Additional anomalies",
            format!(
                "{} more entry anomaly(ies) not listed.",
                anomalies.len() - MAX_EVIDENCE
            ),
            "PATH registry values",
        ));
    }
    f.limitations = format!(
        "{} The registry PATH values are inspected; the current process environment block may differ until sign-out, and file permissions are not evaluated (user-writable is a location heuristic).",
        f.limitations.trim()
    );
    ctx.push(f);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionKind {
    Path,
    Extension,
    Process,
}

impl ExclusionKind {
    fn label(self) -> &'static str {
        match self {
            ExclusionKind::Path => "Path",
            ExclusionKind::Extension => "Extension",
            ExclusionKind::Process => "Process",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExclusionKey {
    pub key: &'static str,
    pub kind: ExclusionKind,
    pub policy: bool,
}

/// Microsoft Defender exclusion containers under the policy and local hives.
pub const DEFENDER_EXCLUSION_KEYS: &[ExclusionKey] = &[
    ExclusionKey {
        key: "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths",
        kind: ExclusionKind::Path,
        policy: true,
    },
    ExclusionKey {
        key: "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Extensions",
        kind: ExclusionKind::Extension,
        policy: true,
    },
    ExclusionKey {
        key: "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Processes",
        kind: ExclusionKind::Process,
        policy: true,
    },
    ExclusionKey {
        key: "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
        kind: ExclusionKind::Path,
        policy: false,
    },
    ExclusionKey {
        key: "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions",
        kind: ExclusionKind::Extension,
        policy: false,
    },
    ExclusionKey {
        key: "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes",
        kind: ExclusionKind::Process,
        policy: false,
    },
];

/// Risk classification for one Defender exclusion value. Ordering matters:
/// `Broad > UserWritable > Normal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExclusionRisk {
    Normal,
    UserWritable,
    Broad,
}

const BROAD_EXTENSIONS: &[&str] = &[
    "*", "exe", "dll", "sys", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "bat", "cmd",
    "scr", "com", "msi", "msp", "hta", "cpl", "reg", "lnk", "jar",
];

const BROAD_PROCESSES: &[&str] = &[
    "*",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "explorer.exe",
    "lsass.exe",
    "svchost.exe",
    "services.exe",
    "winlogon.exe",
    "wininit.exe",
    "taskhostw.exe",
];

fn strip_wildcard_prefix(s: &str) -> &str {
    s.strip_prefix("*.")
        .or_else(|| s.strip_prefix('.'))
        .unwrap_or(s)
}

fn narrow_path_matches_sensitive_root(normalized: &str) -> bool {
    const SENSITIVE_ROOTS: &[&str] = &[
        "c:\\users",
        "c:\\windows",
        "c:\\windows\\system32",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
    ];
    SENSITIVE_ROOTS
        .iter()
        .any(|root| normalized == *root || normalized.ends_with(&format!("\\{}", root)))
        || normalized.ends_with("\\users")
}

/// True for a whole user profile root such as `c:\users\alice`.
fn is_user_profile_root(normalized: &str) -> bool {
    let parts: Vec<&str> = normalized.split('\\').collect();
    parts.len() == 3 && parts[0].len() == 2 && parts[0].ends_with(':') && parts[1] == "users"
}

/// Classify a Defender exclusion. Broad or user-writable exclusions are more
/// suspicious than a specific trusted folder or extension.
pub fn classify_exclusion(kind: ExclusionKind, value: &str) -> ExclusionRisk {
    let raw = value.trim().trim_matches('"');
    if raw.is_empty() {
        return ExclusionRisk::Broad;
    }
    let expanded = expand_env(raw);
    match kind {
        ExclusionKind::Path => {
            let lower = expanded.replace('/', "\\").to_ascii_lowercase();
            let normalized = lower.trim_end_matches('\\');
            let drive_root = normalized.len() == 2
                && normalized.as_bytes()[0].is_ascii_alphabetic()
                && normalized.as_bytes()[1] == b':';
            let wildcard = raw.contains('*') || raw.contains('?');
            if raw == "*" || raw == "?" || drive_root || normalized.is_empty() {
                return ExclusionRisk::Broad;
            }
            if !is_absolute_windows_path(&expanded) {
                return ExclusionRisk::Broad;
            }
            if narrow_path_matches_sensitive_root(normalized)
                || is_user_profile_root(normalized)
                || expanded_profiles()
                    .iter()
                    .any(|p| !p.trim().is_empty() && normalize_dir(p) == normalized)
            {
                return ExclusionRisk::Broad;
            }
            if wildcard {
                let prefix = lower.split('*').next().unwrap_or("");
                let prefix_norm = prefix.trim_end_matches('\\');
                if prefix_norm.is_empty()
                    || narrow_path_matches_sensitive_root(prefix_norm)
                    || expanded_profiles().iter().any(|p| {
                        let p = normalize_dir(p);
                        !p.is_empty()
                            && (prefix_norm == p || prefix_norm.starts_with(&format!("{}\\", p)))
                    })
                {
                    return ExclusionRisk::Broad;
                }
            }
            if is_user_writable_path(&expanded) {
                ExclusionRisk::UserWritable
            } else {
                ExclusionRisk::Normal
            }
        }
        ExclusionKind::Extension => {
            let ext = strip_wildcard_prefix(&raw.to_ascii_lowercase())
                .trim_start_matches('.')
                .to_string();
            if BROAD_EXTENSIONS.contains(&ext.as_str()) {
                ExclusionRisk::Broad
            } else {
                ExclusionRisk::Normal
            }
        }
        ExclusionKind::Process => {
            let lower = raw.replace('/', "\\").to_ascii_lowercase();
            let name = lower.rsplit('\\').next().unwrap_or(&lower);
            if BROAD_PROCESSES.contains(&name) {
                return ExclusionRisk::Broad;
            }
            if raw.contains('*') || raw.contains('?') {
                return ExclusionRisk::Broad;
            }
            if lower.contains('\\') && is_user_writable_path(&expanded) {
                return ExclusionRisk::UserWritable;
            }
            ExclusionRisk::Normal
        }
    }
}

fn expanded_profiles() -> Vec<String> {
    let mut out = Vec::new();
    for var in [
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
        "PROGRAMDATA",
    ] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                out.push(v);
            }
        }
    }
    out
}

fn exclusion_confidence(risk: ExclusionRisk) -> Confidence {
    match risk {
        ExclusionRisk::Normal => Confidence::Low,
        ExclusionRisk::UserWritable => Confidence::Medium,
        ExclusionRisk::Broad => Confidence::High,
    }
}

struct DefenderExclusion {
    kind: ExclusionKind,
    value: String,
    policy: bool,
    key: &'static str,
    risk: ExclusionRisk,
}

fn collect_defender_exclusions() -> Vec<DefenderExclusion> {
    let mut out: Vec<DefenderExclusion> = Vec::new();
    let mut seen: Vec<(ExclusionKind, bool, String)> = Vec::new();
    for spec in DEFENDER_EXCLUSION_KEYS {
        for view in [VIEW_64, VIEW_32] {
            for (name, _ty, _data) in reg_enum_values(hklm(), spec.key, view) {
                let value = name.trim().trim_matches('"').to_string();
                if value.is_empty() {
                    continue;
                }
                let dedupe = (spec.kind, spec.policy, value.to_ascii_lowercase());
                if seen.contains(&dedupe) {
                    continue;
                }
                seen.push(dedupe);
                let risk = classify_exclusion(spec.kind, &value);
                out.push(DefenderExclusion {
                    kind: spec.kind,
                    value,
                    policy: spec.policy,
                    key: spec.key,
                    risk,
                });
            }
        }
    }
    out
}

fn run_defender_exclusions(ctx: &mut ScanCtx) {
    let exclusions = collect_defender_exclusions();
    if exclusions.is_empty() {
        return;
    }
    let max_risk = exclusions
        .iter()
        .map(|e| e.risk)
        .max()
        .unwrap_or(ExclusionRisk::Normal);
    let confidence = exclusion_confidence(max_risk);
    let mut f = mk("W-DEFENDER-EXCLUSION", Severity::Warning, confidence);
    f.tags.push("legit-explanation".into());
    f.why_flagged = format!(
        "Microsoft Defender has {} configured exclusion(s){}.",
        exclusions.len(),
        match max_risk {
            ExclusionRisk::Broad => ", including a broad or executable-type exclusion",
            ExclusionRisk::UserWritable => " in a user-writable location",
            ExclusionRisk::Normal => "",
        }
    );
    f.explanation = format!(
        "Warning with {} confidence: Defender exclusions tell antivirus scanning to skip the listed paths, extensions or processes. Specific exclusions for a trusted game or development folder are usually intentional; broad wildcards, script hosts or user-writable folders are more concerning.",
        confidence.as_str()
    );
    for e in exclusions.iter().take(MAX_EVIDENCE) {
        let risk = match e.risk {
            ExclusionRisk::Normal => "specific",
            ExclusionRisk::UserWritable => "user-writable",
            ExclusionRisk::Broad => "broad",
        };
        f.evidence.push(ev(
            "registry",
            format!(
                "{} exclusion ({}, {})",
                e.kind.label(),
                if e.policy { "policy" } else { "local" },
                risk
            ),
            e.value.clone(),
            format!("HKLM\\{}\\{}", e.key, e.value),
        ));
    }
    if exclusions.len() > MAX_EVIDENCE {
        f.evidence.push(ev(
            "note",
            "Additional exclusions",
            format!(
                "{} more exclusion(s) not listed.",
                exclusions.len() - MAX_EVIDENCE
            ),
            "Windows Defender Exclusions registry keys",
        ));
    }
    f.limitations = format!(
        "{} Exclusions are read from current registry state; historical exclusion changes and tamper-protection status are not inspected.",
        f.limitations.trim()
    );
    ctx.push(f);
}

/// Run all configuration checks. Called from the system stage.
pub(crate) fn run(ctx: &mut ScanCtx) {
    run_hosts(ctx);
    run_proxy(ctx);
    run_dns(ctx);
    run_firewall(ctx);
    run_path(ctx);
    run_defender_exclusions(ctx);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_and_detects_defaults() {
        let content = "\
# comment line
127.0.0.1 localhost
::1 localhost
  127.0.0.1   LocalHost.LocalDomain # inline comment
0.0.0.0 ads.example.com tracker.example.net
10.0.0.5 store.steampowered.com
bad line
";
        let entries = parse_hosts(content);
        assert_eq!(entries.len(), 5);
        assert!(is_default_hosts_entry(&entries[0]));
        assert!(is_default_hosts_entry(&entries[1]));
        assert!(is_default_hosts_entry(&entries[2]));
        assert!(!is_default_hosts_entry(&entries[3]));
        assert_eq!(entries[3].hostnames.len(), 2);
        assert!(!is_default_hosts_entry(&entries[4]));
    }

    #[test]
    fn hosts_confidence_raises_only_for_sensitive_domains() {
        let ad_entries = vec![HostsEntry {
            ip: "0.0.0.0".into(),
            hostnames: vec!["ads.example.com".into(), "tracker.example.net".into()],
        }];
        assert_eq!(hosts_confidence(&ad_entries), Confidence::Medium);

        for domain in [
            "store.steampowered.com",
            "service.easyanticheat.net",
            "battleye.com",
            "windowsupdate.com",
            "download.microsoft.com",
            "crl.digicert.com",
        ] {
            assert!(
                is_sensitive_hostname(domain),
                "{} should be sensitive",
                domain
            );
        }
        for domain in [
            "notsteampowered.example.com",
            "trust.example.com",
            "myeasyanticheatclonemuseum.example",
            "ads.example.com",
        ] {
            assert!(
                !is_sensitive_hostname(domain),
                "{} should not be sensitive",
                domain
            );
        }
        let game_entry = vec![HostsEntry {
            ip: "127.0.0.1".into(),
            hostnames: vec!["store.steampowered.com".into()],
        }];
        assert_eq!(hosts_confidence(&game_entry), Confidence::High);
    }

    #[test]
    fn classifies_proxy_and_pac_loopback() {
        assert!(proxy_is_loopback("127.0.0.1:8888"));
        assert!(proxy_is_loopback(
            "http=localhost:8080;https=127.0.0.1:8443"
        ));
        assert!(proxy_is_loopback("socks=[::1]:1080"));
        assert!(proxy_is_loopback("http://127.0.0.1:3128"));
        assert!(!proxy_is_loopback("10.0.0.5:8080"));
        assert!(!proxy_is_loopback("proxy.corp.example:8080"));

        assert!(pac_url_is_local("http://127.0.0.1:8080/proxy.pac"));
        assert!(pac_url_is_local("http://localhost/proxy.pac"));
        assert!(pac_url_is_local("file:///C:/proxy.pac"));
        assert!(!pac_url_is_local("https://wpad.corp.example/proxy.pac"));

        let unset = ProxySettings::default();
        assert!(!unset.is_configured());
        let disabled_with_server = ProxySettings {
            enabled: false,
            server: Some("127.0.0.1:8080".into()),
            auto_config_url: None,
        };
        assert!(!disabled_with_server.is_configured());
        let pac_only = ProxySettings {
            enabled: false,
            server: None,
            auto_config_url: Some("http://127.0.0.1/p.pac".into()),
        };
        assert!(pac_only.is_configured());
    }

    #[test]
    fn classifies_dns_servers_and_ignores_public() {
        assert_eq!(classify_dns_server("127.0.0.1"), Some(DnsClass::Local));
        assert_eq!(classify_dns_server("127.0.0.53"), Some(DnsClass::Local));
        assert_eq!(classify_dns_server("0.0.0.0"), Some(DnsClass::Local));
        assert_eq!(classify_dns_server("::1"), Some(DnsClass::Local));
        assert_eq!(classify_dns_server("[::1]"), Some(DnsClass::Local));
        assert_eq!(classify_dns_server("fe80::1%12"), Some(DnsClass::Private));
        assert_eq!(classify_dns_server("10.0.0.53"), Some(DnsClass::Private));
        assert_eq!(classify_dns_server("172.16.5.1"), Some(DnsClass::Private));
        assert_eq!(
            classify_dns_server("172.31.255.254"),
            Some(DnsClass::Private)
        );
        assert_eq!(classify_dns_server("192.168.1.1"), Some(DnsClass::Private));
        assert_eq!(classify_dns_server("169.254.1.1"), Some(DnsClass::Private));
        assert_eq!(classify_dns_server("fd00::53"), Some(DnsClass::Private));
        assert_eq!(classify_dns_server("8.8.8.8"), Some(DnsClass::Public));
        assert_eq!(classify_dns_server("1.1.1.1"), Some(DnsClass::Public));
        assert_eq!(classify_dns_server("172.32.0.1"), Some(DnsClass::Public));
        assert_eq!(
            classify_dns_server("2606:4700:4700::1111"),
            Some(DnsClass::Public)
        );
        assert_eq!(classify_dns_server("not-an-ip"), None);

        assert_eq!(
            split_dns_servers("8.8.8.8, 1.1.1.1  127.0.0.1"),
            vec!["8.8.8.8", "1.1.1.1", "127.0.0.1"]
        );
        assert!(split_dns_servers("  , ; ").is_empty());
    }

    #[test]
    fn flags_path_anomalies() {
        let anomalies = analyze_path_with(
            Some("C:\\Tools;C:\\Windows\\System32;C:\\Windows\\System32\\wbem"),
            Some("C:\\Windows\\System32;.\\bin;;C:\\Users\\a\\Downloads;C:\\Users\\Public"),
            "C:\\Windows\\System32",
        );
        assert!(anomalies.iter().any(|a| a.scope == "machine"
            && a.entry == "C:\\Tools"
            && a.reason.contains("before System32")));
        assert!(anomalies
            .iter()
            .any(|a| a.scope == "user" && a.entry == ".\\bin" && a.reason.contains("relative")));
        assert!(anomalies
            .iter()
            .any(|a| a.scope == "user" && a.entry == "(empty)"));
        assert!(anomalies
            .iter()
            .any(|a| a.entry.contains("Downloads") && a.reason.contains("Downloads")));
        assert!(anomalies.iter().any(|a| a.entry.contains("Public")));
        assert!(!anomalies.iter().any(|a| a.entry.contains("System32")));

        // The same user-writable entry after System32 is not the path-hijack pattern.
        let after = analyze_path_with(
            Some("C:\\Windows\\System32;C:\\Tools"),
            None,
            "C:\\Windows\\System32",
        );
        assert!(after.is_empty(), "unexpected anomalies: {:?}", after);

        // User PATH entries are allowed to be user-writable when they are not Temp/Downloads/Public.
        let user_ok = analyze_path_with(
            Some("C:\\Windows\\System32"),
            Some("C:\\Users\\a\\.cargo\\bin;C:\\Program Files\\Git\\cmd"),
            "C:\\Windows\\System32",
        );
        assert!(user_ok.is_empty(), "unexpected anomalies: {:?}", user_ok);

        let env_entry = analyze_path_with(
            Some("%SystemRoot%\\System32;%SystemRoot%"),
            None,
            "C:\\Windows\\System32",
        );
        assert!(
            env_entry.is_empty(),
            "unexpected anomalies: {:?}",
            env_entry
        );
    }

    #[test]
    fn classifies_defender_exclusions() {
        use ExclusionKind::*;
        assert_eq!(
            classify_exclusion(Path, "C:\\Program Files\\Steam\\steamapps\\common\\Game"),
            ExclusionRisk::Normal
        );
        assert_eq!(
            classify_exclusion(Path, "C:\\Users\\Alice\\AppData\\Local\\Temp"),
            ExclusionRisk::UserWritable
        );
        assert_eq!(
            classify_exclusion(Path, "C:\\Games\\MyGame"),
            ExclusionRisk::UserWritable
        );
        assert_eq!(classify_exclusion(Path, "C:\\"), ExclusionRisk::Broad);
        assert_eq!(classify_exclusion(Path, "C:"), ExclusionRisk::Broad);
        assert_eq!(classify_exclusion(Path, "*"), ExclusionRisk::Broad);
        assert_eq!(
            classify_exclusion(Path, "C:\\Users\\Alice"),
            ExclusionRisk::Broad
        );
        assert_eq!(
            classify_exclusion(Path, "C:\\Users\\*"),
            ExclusionRisk::Broad
        );
        assert_eq!(
            classify_exclusion(Path, "C:\\Windows\\System32"),
            ExclusionRisk::Broad
        );
        assert_eq!(
            classify_exclusion(Path, "relative\\folder"),
            ExclusionRisk::Broad
        );

        assert_eq!(classify_exclusion(Extension, "txt"), ExclusionRisk::Normal);
        assert_eq!(classify_exclusion(Extension, "exe"), ExclusionRisk::Broad);
        assert_eq!(classify_exclusion(Extension, "*.ps1"), ExclusionRisk::Broad);
        assert_eq!(classify_exclusion(Extension, "*"), ExclusionRisk::Broad);

        assert_eq!(
            classify_exclusion(Process, "game.exe"),
            ExclusionRisk::Normal
        );
        assert_eq!(
            classify_exclusion(Process, "powershell.exe"),
            ExclusionRisk::Broad
        );
        assert_eq!(classify_exclusion(Process, "*"), ExclusionRisk::Broad);
        assert_eq!(
            classify_exclusion(Process, "C:\\Users\\a\\tool.exe"),
            ExclusionRisk::UserWritable
        );
    }
}
