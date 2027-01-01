//! Additional read-only Windows collectors used by the extended detection rules.
//!
//! Every function here only reads registry keys, files, and documented user32
//! window metadata. Nothing is modified, loaded, injected or opened for memory.

use crate::helpers::{
    expand_env, hkcr, hkcu, hklm, is_user_writable_path, reg_enum_subkeys, reg_enum_subkeys_view,
    reg_enum_values, reg_get_string, reg_get_u32, reg_value_to_string, VIEW_64,
};
use crate::signature;
use darkac_core::SignatureInfo;
use std::path::{Path, PathBuf};

fn system_root() -> PathBuf {
    PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()))
}

fn system32() -> PathBuf {
    system_root().join("System32")
}

fn system_root_lower() -> String {
    system_root()
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
        .trim_end_matches('\\')
        .to_string()
}

/// True when a path is inside System32/SysWOW64 (or is one of those directories).
pub fn is_under_system_dirs(path: &str) -> bool {
    let norm = path.replace('/', "\\").to_ascii_lowercase();
    let norm = norm.trim_end_matches('\\');
    let root = system_root_lower();
    let sys32 = format!("{}\\system32", root);
    let syswow = format!("{}\\syswow64", root);
    norm == sys32
        || norm == syswow
        || norm.starts_with(&format!("{}\\", sys32))
        || norm.starts_with(&format!("{}\\", syswow))
}

/// True only when the file's direct parent directory is System32 or SysWOW64.
/// Used for KnownDLLs, where a DLL in an arbitrary subdirectory is not standard.
pub fn is_in_system_directory(path: &str) -> bool {
    let Some(parent) = Path::new(path).parent() else {
        return false;
    };
    let parent = parent
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let parent = parent.trim_end_matches('\\');
    let root = system_root_lower();
    parent == format!("{}\\system32", root) || parent == format!("{}\\syswow64", root)
}

/// Extract the executable/DLL path from a COM InprocServer32 value or a command
/// line, expanding environment variables and dropping arguments.
pub fn normalize_command_path(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').to_string();
    if let Some(rest) = s.strip_prefix("\\??\\") {
        s = rest.to_string();
    }
    let expanded = expand_env(&s);
    // If a command line carries arguments, keep the leading file path. Match
    // case-insensitively so `.DLL`/`.EXE` are handled like their lowercase forms.
    let lower = expanded.to_ascii_lowercase();
    let cut = [".exe", ".dll", ".ocx", ".cpl"]
        .iter()
        .filter_map(|ext| lower.find(ext).map(|idx| idx + ext.len()))
        .min();
    if let Some(end) = cut {
        if end <= expanded.len() {
            return expanded[..end].trim().to_string();
        }
    }
    expanded.trim().to_string()
}

fn reg_multi_sz(path: &str, value: &str) -> Vec<String> {
    for (name, ty, data) in reg_enum_values(hklm(), path, VIEW_64) {
        if name.eq_ignore_ascii_case(value) && ty == 7 {
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let mut out = Vec::new();
            let mut cur = Vec::new();
            for u in units {
                if u == 0 {
                    if !cur.is_empty() {
                        out.push(String::from_utf16_lossy(&cur));
                        cur.clear();
                    }
                } else {
                    cur.push(u);
                }
            }
            if !cur.is_empty() {
                out.push(String::from_utf16_lossy(&cur));
            }
            return out;
        }
    }
    Vec::new()
}

#[derive(Debug, Clone)]
pub struct CoreBinaryCheck {
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub signature: Option<SignatureInfo>,
}

const CORE_BINARIES: &[&str] = &[
    "ntdll.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "advapi32.dll",
    "user32.dll",
    "gdi32.dll",
    "shell32.dll",
    "ole32.dll",
    "combase.dll",
    "rpcrt4.dll",
    "lsass.exe",
    "services.exe",
    "winlogon.exe",
    "svchost.exe",
    "csrss.exe",
    "smss.exe",
];

/// Verify embedded signatures of a fixed list of core Windows binaries.
pub fn collect_core_binary_checks() -> Vec<CoreBinaryCheck> {
    let dir = system32();
    CORE_BINARIES
        .iter()
        .map(|name| {
            let p = dir.join(name);
            let path = p.to_string_lossy().to_string();
            let exists = p.is_file();
            let sig = if exists {
                Some(signature::verify_cached(&path))
            } else {
                None
            };
            CoreBinaryCheck {
                name: (*name).to_string(),
                path,
                exists,
                signature: sig,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct TimeSyncState {
    pub w32time_start: Option<u32>,
    pub w32time_type: Option<String>,
    pub enabled: Option<u32>,
}

pub fn collect_time_sync_state() -> TimeSyncState {
    TimeSyncState {
        w32time_start: reg_get_u32(
            hklm(),
            "SYSTEM\\CurrentControlSet\\Services\\W32Time",
            "Start",
        ),
        w32time_type: reg_get_string(
            hklm(),
            "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
            "Type",
        ),
        enabled: reg_get_u32(
            hklm(),
            "SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpClient",
            "Enabled",
        ),
    }
}

#[derive(Debug, Clone, Default)]
pub struct AppControlPolicy {
    pub applocker_present: bool,
    pub applocker_details: Vec<String>,
    pub wdac_values: Vec<(String, String)>,
    pub smart_app_control: Option<u32>,
    pub device_guard_present: bool,
}

fn value_to_display(ty: u32, data: &[u8]) -> Option<String> {
    if let Some(s) = reg_value_to_string(ty, data) {
        return Some(s);
    }
    if data.len() == 4 {
        return Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string());
    }
    if data.len() == 8 {
        return Some(
            u64::from_le_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ])
            .to_string(),
        );
    }
    None
}

pub fn collect_app_control_policy() -> AppControlPolicy {
    let mut out = AppControlPolicy::default();
    let srp = "SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2";
    out.applocker_present = crate::helpers::reg_key_exists(hklm(), srp);
    if out.applocker_present {
        for sub in reg_enum_subkeys(hklm(), srp) {
            let path = format!("{}\\{}", srp, sub);
            for (name, ty, data) in reg_enum_values(hklm(), &path, VIEW_64) {
                if let Some(v) = value_to_display(ty, &data) {
                    out.applocker_details
                        .push(format!("{}\\{} = {}", sub, name, v));
                }
            }
            if out.applocker_details.len() >= 30 {
                break;
            }
        }
    }
    let ci = "SYSTEM\\CurrentControlSet\\Control\\CI\\Policy";
    for (name, ty, data) in reg_enum_values(hklm(), ci, VIEW_64) {
        if matches!(
            name.as_str(),
            "VerifiedAndReputablePolicyState" | "UnsignedSystemIntegrityPolicy" | "PolicyState"
        ) {
            if let Some(v) = value_to_display(ty, &data) {
                out.wdac_values.push((name, v));
            }
        }
    }
    out.smart_app_control =
        reg_get_u32(hklm(), ci, "VerifiedAndReputablePolicyState").or_else(|| {
            reg_get_u32(
                hklm(),
                "SYSTEM\\CurrentControlSet\\Control\\CI\\Policy",
                "VerifiedAndReputablePolicyState",
            )
        });
    out.device_guard_present =
        crate::helpers::reg_key_exists(hklm(), "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard");
    out
}

#[derive(Debug, Clone)]
pub struct KnownDllEntry {
    pub name: String,
    pub value: String,
    pub resolved: String,
    pub exists: bool,
    pub in_system_dir: bool,
}

pub fn collect_known_dlls() -> Vec<KnownDllEntry> {
    let key = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs";
    let known_path = reg_get_string(hklm(), key, "KnownDLLPath")
        .map(|p| expand_env(&p))
        .filter(|p| !p.trim().is_empty());
    let base = known_path
        .clone()
        .unwrap_or_else(|| system32().to_string_lossy().to_string());
    let base = base.trim_end_matches('\\').to_string();
    let mut out = Vec::new();
    for (name, ty, data) in reg_enum_values(hklm(), key, VIEW_64) {
        if name.is_empty() || name == "KnownDLLPath" || name == "DllDirectory" {
            continue;
        }
        let Some(value) = reg_value_to_string(ty, &data) else {
            continue;
        };
        let resolved = if value.contains('\\') || value.contains('/') {
            expand_env(&value)
        } else {
            format!("{}\\{}", base, value)
        };
        let exists = Path::new(&resolved).is_file();
        // KnownDLLs are expected directly in System32/SysWOW64, not in a
        // subdirectory and not in an alternate KnownDLLPath.
        let in_system_dir = is_in_system_directory(&resolved);
        out.push(KnownDllEntry {
            name,
            value,
            resolved,
            exists,
            in_system_dir,
        });
    }
    // KnownDLLPath, if present, changes the directory used to resolve names.
    if let Some(p) = known_path {
        out.push(KnownDllEntry {
            name: "KnownDLLPath".into(),
            value: reg_get_string(hklm(), key, "KnownDLLPath").unwrap_or_else(|| p.clone()),
            exists: Path::new(&p).is_dir(),
            in_system_dir: is_under_system_dirs(&p),
            resolved: p,
        });
    }
    out
}

#[derive(Debug, Clone)]
pub struct LsaPackage {
    pub list: String,
    pub value: String,
    pub resolved: String,
    pub exists: bool,
    pub in_system_dir: bool,
    pub user_writable: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LsaConfig {
    pub packages: Vec<LsaPackage>,
    pub security_providers: Vec<String>,
}

fn resolve_lsa_package(value: &str) -> String {
    let expanded = expand_env(value.trim().trim_matches('"'));
    // LSA entries occasionally use a native path prefix such as "\SystemRoot\...".
    let expanded = if let Some(rest) = expanded.strip_prefix("\\??\\") {
        rest.to_string()
    } else if let Some(rest) = expanded
        .strip_prefix("\\SystemRoot\\")
        .or_else(|| expanded.strip_prefix("SystemRoot\\"))
    {
        system_root().join(rest).to_string_lossy().to_string()
    } else {
        expanded
    };
    if expanded.contains('\\') || expanded.contains('/') {
        return expanded;
    }
    let file = if expanded.to_ascii_lowercase().ends_with(".dll") {
        expanded
    } else {
        format!("{}.dll", expanded)
    };
    system32().join(file).to_string_lossy().to_string()
}

pub fn collect_lsa_config() -> LsaConfig {
    let lsa = "SYSTEM\\CurrentControlSet\\Control\\Lsa";
    let mut out = LsaConfig::default();
    let mut lists: Vec<(String, String)> = vec![
        ("Security Packages".into(), lsa.into()),
        ("Authentication Packages".into(), lsa.into()),
        ("Notification Packages".into(), lsa.into()),
    ];
    let osconfig = format!("{}\\OSConfig", lsa);
    if crate::helpers::reg_key_exists(hklm(), &osconfig) {
        lists.push(("Security Packages".into(), osconfig.clone()));
        lists.push(("Authentication Packages".into(), osconfig));
    }
    for (list, key) in lists {
        for entry in reg_multi_sz(&key, &list) {
            let entry = entry.trim().to_string();
            if entry.is_empty() {
                continue;
            }
            let resolved = resolve_lsa_package(&entry);
            let exists = Path::new(&resolved).is_file();
            out.packages.push(LsaPackage {
                list: format!("{}\\{}", key, list),
                value: entry,
                exists,
                in_system_dir: is_under_system_dirs(&resolved),
                user_writable: is_user_writable_path(&resolved),
                resolved,
            });
        }
    }
    if let Some(providers) = reg_get_string(
        hklm(),
        "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders",
        "SecurityProviders",
    ) {
        for p in providers
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            out.security_providers.push(p.to_string());
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct SilentProcessExitEntry {
    pub image: String,
    pub monitor_process: String,
    pub reporting_mode: Option<u32>,
}

pub fn collect_silent_process_exit() -> Vec<SilentProcessExitEntry> {
    let base = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit";
    let mut out = Vec::new();
    for image in reg_enum_subkeys(hklm(), base) {
        let key = format!("{}\\{}", base, image);
        if let Some(monitor) = reg_get_string(hklm(), &key, "MonitorProcess") {
            if !monitor.trim().is_empty() {
                out.push(SilentProcessExitEntry {
                    image,
                    monitor_process: monitor,
                    reporting_mode: reg_get_u32(hklm(), &key, "ReportingMode"),
                });
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct ComHookEntry {
    pub kind: String,
    pub clsid: String,
    pub server_path: Option<String>,
    pub exists: bool,
    pub user_writable: bool,
}

fn resolve_clsid_server(clsid: &str) -> Option<String> {
    let clsid = clsid.trim();
    if clsid.is_empty() {
        return None;
    }
    let path = format!("CLSID\\{}\\InprocServer32", clsid);
    let raw = reg_get_string(hkcr(), &path, "")
        .or_else(|| reg_get_string(hkcr(), &path, "InprocServer32"))?;
    let resolved = normalize_command_path(&raw);
    if resolved.is_empty() {
        None
    } else {
        Some(resolved)
    }
}

pub fn collect_com_hooks() -> Vec<ComHookEntry> {
    let mut out = Vec::new();
    let mut push_entry = |kind: &str, clsid: &str| {
        let server = resolve_clsid_server(clsid);
        let exists = server
            .as_deref()
            .map(|p| Path::new(p).is_file())
            .unwrap_or(false);
        let user_writable = server
            .as_deref()
            .map(is_user_writable_path)
            .unwrap_or(false);
        out.push(ComHookEntry {
            kind: kind.to_string(),
            clsid: clsid.to_string(),
            server_path: server,
            exists,
            user_writable,
        });
    };
    for root in [hklm(), hkcu()] {
        for (name, _ty, _data) in reg_enum_values(
            root,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellExecuteHooks",
            VIEW_64,
        ) {
            if name.starts_with('{') {
                push_entry("ShellExecuteHooks", &name);
            }
        }
        for sub in reg_enum_subkeys(
            root,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects",
        ) {
            if sub.starts_with('{') {
                push_entry("Browser Helper Object", &sub);
            }
        }
        for sub in reg_enum_subkeys(
            root,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers",
        ) {
            let key = format!(
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers\\{}",
                sub
            );
            if let Some(clsid) = reg_get_string(root, &key, "") {
                if clsid.trim().starts_with('{') {
                    push_entry("ShellIconOverlay", clsid.trim());
                }
            }
        }
    }
    dedup_com_hooks(&mut out);
    out.truncate(64);
    out
}

/// Deduplicate by kind + CLSID. Prefer entries that resolve to a user-writable
/// or missing server so a healthy duplicate registration (for example an HKLM
/// copy of an HKCU hook) can never mask a risky one.
fn dedup_com_hooks(out: &mut Vec<ComHookEntry>) {
    out.sort_by_key(|e| (!e.user_writable, e.exists));
    let mut seen = std::collections::HashSet::new();
    out.retain(|e| seen.insert(format!("{}|{}", e.kind, e.clsid.to_ascii_lowercase())));
}

pub fn collect_user_root_certificates() -> Vec<String> {
    let key = "Software\\Microsoft\\SystemCertificates\\Root\\Certificates";
    reg_enum_subkeys(hkcu(), key)
        .into_iter()
        .filter(|s| !s.trim().is_empty())
        .take(64)
        .collect()
}

#[derive(Debug, Clone)]
pub struct NetworkAdapter {
    pub name: String,
    pub description: String,
    pub provider: String,
    pub kind: String,
}

pub fn classify_adapter(text: &str) -> &'static str {
    let t = text.to_ascii_lowercase();
    const VPN: &[&str] = &[
        "wireguard",
        "openvpn",
        "tap-windows",
        "tap-win32",
        "wintun",
        "tailscale",
        "zerotier",
        "vpn",
        "anyconnect",
        "globalprotect",
        "fortinet",
        "fortissl",
        "pulse secure",
        "nordlynx",
        "protonvpn",
        "mullvad",
        "cloudflare warp",
    ];
    const VIRTUAL: &[&str] = &[
        "hyper-v",
        "vmware",
        "virtualbox",
        "vbox",
        "virtio",
        "qemu",
        "npcap",
        "loopback",
        "kernel debug network",
        "wan miniport",
        "teredo",
        "isatap",
        "6to4",
        "wsl",
        "microsoft virtual",
        "virtual ethernet",
        "virtual network",
        "pseudo-interface",
    ];
    if VPN.iter().any(|k| t.contains(k)) {
        "vpn"
    } else if VIRTUAL.iter().any(|k| t.contains(k)) || t.contains("virtual") {
        "virtual"
    } else {
        "physical"
    }
}

pub fn collect_network_adapters() -> Vec<NetworkAdapter> {
    let class = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    let mut out = Vec::new();
    for sub in reg_enum_subkeys_view(hklm(), class, VIEW_64) {
        if !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let key = format!("{}\\{}", class, sub);
        let description = reg_get_string(hklm(), &key, "DriverDesc").unwrap_or_default();
        if description.trim().is_empty() {
            continue;
        }
        let provider = reg_get_string(hklm(), &key, "ProviderName").unwrap_or_default();
        let name = reg_get_string(hklm(), &key, "NetCfgInstanceId").unwrap_or_default();
        let kind = classify_adapter(&format!("{} {}", description, provider)).to_string();
        out.push(NetworkAdapter {
            name: if name.is_empty() { sub } else { name },
            description,
            provider,
            kind,
        });
    }
    out.sort_by(|a, b| {
        a.description
            .to_lowercase()
            .cmp(&b.description.to_lowercase())
    });
    out
}

#[derive(Debug, Clone)]
pub struct PciDevice {
    pub instance_id: String,
    pub vendor_id: String,
    pub vendor_name: String,
    pub device_id: String,
    pub subsystem_id: String,
    pub class_guid: String,
    pub description: String,
    pub service: String,
    pub virtual_machine: Option<String>,
}

pub fn pci_vendor_name(vendor_id: &str) -> &'static str {
    match vendor_id.to_ascii_uppercase().as_str() {
        "VEN_8086" => "Intel",
        "VEN_1022" => "AMD",
        "VEN_10DE" => "NVIDIA",
        "VEN_1002" => "AMD/ATI",
        "VEN_1B21" => "ASMedia",
        "VEN_10EC" => "Realtek",
        "VEN_14C3" => "MediaTek",
        "VEN_8087" => "Intel",
        "VEN_15AD" => "VMware",
        "VEN_80EE" => "VirtualBox",
        "VEN_1AF4" => "Virtio (Red Hat)",
        "VEN_1B36" => "QEMU",
        "VEN_1234" => "QEMU/Bochs",
        "VEN_1414" => "Microsoft Hyper-V",
        _ => "Unknown/other",
    }
}

fn vm_vendor_for_vendor_id(vendor_id: &str) -> Option<&'static str> {
    match vendor_id.to_ascii_uppercase().as_str() {
        "VEN_15AD" => Some("VMware"),
        "VEN_80EE" => Some("VirtualBox"),
        "VEN_1AF4" => Some("Virtio/QEMU"),
        "VEN_1B36" | "VEN_1234" => Some("QEMU/Bochs"),
        "VEN_1414" => Some("Microsoft Hyper-V"),
        _ => None,
    }
}

fn resolve_inf_string(raw: &str) -> String {
    let s = raw.trim();
    if s.starts_with('@') {
        s.rsplit(';').next().unwrap_or(s).trim().to_string()
    } else {
        s.to_string()
    }
}

#[derive(Debug, Clone)]
pub struct InputDevice {
    pub instance_id: String,
    pub description: String,
    pub category: String,
    pub virtualized: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceInventory {
    pub pci: Vec<PciDevice>,
    pub display_adapters: Vec<String>,
    pub monitors: Vec<String>,
    pub input_devices: Vec<InputDevice>,
    pub virtual_machine_devices: Vec<String>,
    pub thunderbolt_services: Vec<String>,
}

/// Device inventory using display adapters already collected by the caller.
/// This avoids a second hardware query during a scan.
pub fn collect_device_inventory_with_gpus(gpus: Vec<String>) -> DeviceInventory {
    let mut out = DeviceInventory {
        display_adapters: gpus,
        ..Default::default()
    };
    let base = "SYSTEM\\CurrentControlSet\\Enum";

    // PCI devices.
    for (top, sub) in reg_enum_subkeys(hklm(), &format!("{}\\PCI", base))
        .into_iter()
        .take(128)
        .map(|s| (base.to_string(), s))
    {
        let dev_key = format!("{}\\PCI\\{}", top, sub);
        let upper = sub.to_ascii_uppercase();
        let field = |prefix: &str| -> String {
            upper
                .split('&')
                .find_map(|p| p.strip_prefix(prefix))
                .and_then(|rest| rest.split('_').next())
                .filter(|v| !v.is_empty())
                .map(|v| format!("{}{}", prefix, v))
                .unwrap_or_default()
        };
        let vendor_id = field("VEN_");
        let device_id = field("DEV_");
        let subsystem_id = field("SUBSYS_");
        let instances = reg_enum_subkeys(hklm(), &dev_key);
        let inst = instances.first().cloned().unwrap_or_default();
        let inst_key = if inst.is_empty() {
            dev_key.clone()
        } else {
            format!("{}\\{}", dev_key, inst)
        };
        let description = resolve_inf_string(
            &reg_get_string(hklm(), &inst_key, "DeviceDesc").unwrap_or_default(),
        );
        let class_guid = reg_get_string(hklm(), &inst_key, "ClassGUID").unwrap_or_default();
        let service = reg_get_string(hklm(), &inst_key, "Service").unwrap_or_default();
        let vm = vm_vendor_for_vendor_id(&vendor_id).map(|s| s.to_string());
        if let Some(vm_name) = &vm {
            let label = format!("{} ({})", description, vm_name);
            if !out.virtual_machine_devices.contains(&label) {
                out.virtual_machine_devices.push(label);
            }
        }
        out.pci.push(PciDevice {
            instance_id: sub,
            vendor_name: pci_vendor_name(&vendor_id).to_string(),
            vendor_id,
            device_id,
            subsystem_id,
            class_guid,
            description,
            service,
            virtual_machine: vm,
        });
    }

    // Thunderbolt / USB4 service presence.
    for s in reg_enum_subkeys(hklm(), "SYSTEM\\CurrentControlSet\\Services") {
        let l = s.to_ascii_lowercase();
        if l.contains("thunderbolt") || l.contains("usb4") || l == "tbtp2pndis" || l == "nhi" {
            out.thunderbolt_services.push(s);
        }
    }
    for p in &out.pci {
        let hay = format!("{} {}", p.description, p.service).to_ascii_lowercase();
        if (hay.contains("thunderbolt") || hay.contains("usb4 host"))
            && !out.thunderbolt_services.contains(&p.description)
        {
            out.thunderbolt_services.push(p.description.clone());
        }
    }

    // Monitors / display devices.
    for sub in reg_enum_subkeys(hklm(), &format!("{}\\DISPLAY", base)) {
        let key = format!("{}\\DISPLAY\\{}", base, sub);
        let instances = reg_enum_subkeys(hklm(), &key);
        let desc = instances
            .first()
            .and_then(|i| reg_get_string(hklm(), &format!("{}\\{}", key, i), "DeviceDesc"))
            .map(|s| resolve_inf_string(&s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "display device".into());
        out.monitors.push(format!("{} ({})", sub, desc));
        if out.monitors.len() >= 32 {
            break;
        }
    }

    // Input devices from HID and USB enumerators, plus ROOT virtual input devices.
    let mut input_candidates: Vec<(String, String, String, String)> = Vec::new();
    for bus in ["HID", "USB", "ROOT"] {
        for sub in reg_enum_subkeys(hklm(), &format!("{}\\{}", base, bus)) {
            let key = format!("{}\\{}\\{}", base, bus, sub);
            let instances = reg_enum_subkeys(hklm(), &key);
            let inst = instances.first().cloned().unwrap_or_default();
            let inst_key = if inst.is_empty() {
                key.clone()
            } else {
                format!("{}\\{}", key, inst)
            };
            let desc_raw = reg_get_string(hklm(), &inst_key, "DeviceDesc").unwrap_or_default();
            let friendly = reg_get_string(hklm(), &inst_key, "FriendlyName").unwrap_or_default();
            let desc = resolve_inf_string(&if friendly.trim().is_empty() {
                desc_raw.clone()
            } else {
                friendly.clone()
            });
            let full_text =
                format!("{} {} {} {}", bus, sub, desc_raw, friendly).to_ascii_lowercase();
            let lower_desc = desc.to_ascii_lowercase();
            let category = if lower_desc.contains("keyboard") || full_text.contains("kbd") {
                "keyboard"
            } else if lower_desc.contains("mouse")
                || lower_desc.contains("pointing")
                || full_text.contains("mou")
            {
                "mouse"
            } else if lower_desc.contains("hid") || bus == "HID" {
                "hid"
            } else {
                continue;
            };
            if bus == "USB" && category == "hid" && !lower_desc.contains("input") {
                // Skip USB hubs/storage/controllers; only input-related USB devices matter.
                if !full_text.contains("hid")
                    && !full_text.contains("keyboard")
                    && !full_text.contains("mouse")
                {
                    continue;
                }
            }
            if bus == "ROOT"
                && !full_text.contains("rdp")
                && !full_text.contains("virtual")
                && !full_text.contains("vhid")
                && !full_text.contains("input")
            {
                continue;
            }
            input_candidates.push((
                format!("{}\\{}", bus, sub),
                desc,
                category.to_string(),
                full_text,
            ));
        }
    }
    let mut seen_inputs = std::collections::HashSet::new();
    for (instance_id, description, category, text) in input_candidates {
        if !seen_inputs.insert(instance_id.to_ascii_lowercase()) {
            continue;
        }
        let mut reasons = Vec::new();
        for token in [
            "virtual",
            "remote",
            "rdp",
            "emulat",
            "synthetic",
            "vhid",
            "vmware",
            "virtualbox",
            "vbox",
            "hyper-v",
        ] {
            if text.contains(token) {
                reasons.push(token.to_string());
            }
        }
        let instance_lower = instance_id.to_ascii_lowercase();
        if instance_lower.starts_with("root\\rdp") {
            reasons.push("RDP virtual device".into());
        }
        let virtualized = !reasons.is_empty();
        out.input_devices.push(InputDevice {
            instance_id,
            description,
            category,
            virtualized,
            reason: reasons.join(", "),
        });
        if out.input_devices.len() >= 96 {
            break;
        }
    }
    out
}

/// Device inventory collecting display adapters itself.
pub fn collect_device_inventory() -> DeviceInventory {
    collect_device_inventory_with_gpus(crate::system::collect_hardware_info().gpus)
}

#[derive(Debug, Clone)]
pub struct CaptureExcludedWindow {
    pub pid: u32,
    pub title: String,
    pub class_name: String,
    pub affinity: u32,
    pub layered: bool,
    pub topmost: bool,
    pub transparent: bool,
}

#[cfg(windows)]
pub fn collect_capture_excluded_windows() -> Vec<CaptureExcludedWindow> {
    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowDisplayAffinity, GetWindowLongW, GetWindowTextW,
        GetWindowThreadProcessId, IsWindowVisible, GWL_EXSTYLE, WS_EX_LAYERED, WS_EX_TOPMOST,
        WS_EX_TRANSPARENT,
    };
    const WDA_MONITOR: u32 = 1;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x11;

    struct State {
        out: Vec<CaptureExcludedWindow>,
    }
    unsafe extern "system" fn callback(
        hwnd: HWND,
        lparam: LPARAM,
    ) -> windows::Win32::Foundation::BOOL {
        let state = &mut *(lparam.0 as *mut State);
        if state.out.len() >= 64 {
            return windows::Win32::Foundation::BOOL(1);
        }
        if !IsWindowVisible(hwnd).as_bool() {
            return windows::Win32::Foundation::BOOL(1);
        }
        let mut affinity = 0u32;
        if GetWindowDisplayAffinity(hwnd, &mut affinity).is_err() {
            return windows::Win32::Foundation::BOOL(1);
        }
        if affinity & (WDA_MONITOR | WDA_EXCLUDEFROMCAPTURE) == 0 {
            return windows::Win32::Foundation::BOOL(1);
        }
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let mut title_buf = [0u16; 256];
        let title_len = GetWindowTextW(hwnd, &mut title_buf);
        let title = if title_len > 0 {
            String::from_utf16_lossy(&title_buf[..title_len as usize])
        } else {
            String::new()
        };
        let mut class_buf = [0u16; 256];
        let class_len = GetClassNameW(hwnd, &mut class_buf);
        let class_name = if class_len > 0 {
            String::from_utf16_lossy(&class_buf[..class_len as usize])
        } else {
            String::new()
        };
        let ex = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        state.out.push(CaptureExcludedWindow {
            pid,
            title,
            class_name,
            affinity,
            layered: ex & WS_EX_LAYERED.0 != 0,
            topmost: ex & WS_EX_TOPMOST.0 != 0,
            transparent: ex & WS_EX_TRANSPARENT.0 != 0,
        });
        windows::Win32::Foundation::BOOL(1)
    }

    let mut state = State { out: Vec::new() };
    unsafe {
        let _ = EnumWindows(Some(callback), LPARAM(&mut state as *mut State as isize));
    }
    state.out
}

#[cfg(not(windows))]
pub fn collect_capture_excluded_windows() -> Vec<CaptureExcludedWindow> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_adapters_and_lsa_resolution() {
        assert_eq!(classify_adapter("WireGuard Tunnel"), "vpn");
        assert_eq!(
            classify_adapter("Hyper-V Virtual Ethernet Adapter"),
            "virtual"
        );
        assert_eq!(
            classify_adapter("Realtek PCIe GbE Family Controller"),
            "physical"
        );
        assert_eq!(classify_adapter("Cloudflare WARP"), "vpn");
        // "warp" alone is no longer a VPN keyword (it matches unrelated names).
        assert_eq!(classify_adapter("WarpDrive Storage Adapter"), "physical");
        assert_eq!(classify_adapter("TAP-Windows Adapter V9"), "vpn");
        let p = resolve_lsa_package("msv1_0");
        assert!(p.to_ascii_lowercase().ends_with("\\system32\\msv1_0.dll"));
        let quoted = resolve_lsa_package("\"C:\\Windows\\System32\\foo.dll\"");
        assert_eq!(quoted, "C:\\Windows\\System32\\foo.dll");
        let native = resolve_lsa_package("\\SystemRoot\\System32\\bar.dll");
        assert!(native.to_ascii_lowercase().ends_with("\\system32\\bar.dll"));
        assert!(!native.starts_with("\\SystemRoot"));
        let root = system_root().to_string_lossy().to_string();
        assert!(is_under_system_dirs("C:\\Windows\\System32\\kernel32.dll"));
        assert!(is_under_system_dirs(&format!("{}\\System32", root)));
        assert!(is_under_system_dirs(&format!("{}\\SysWOW64\\", root)));
        assert!(!is_under_system_dirs(&format!(
            "{}\\System32Evil\\x.dll",
            root
        )));
        assert!(!is_under_system_dirs("C:\\Users\\Public\\evil.dll"));
    }

    #[test]
    fn system_directory_helpers_distinguish_direct_children() {
        let root = system_root();
        let sys32 = root.join("System32");
        let syswow = root.join("SysWOW64");
        assert!(is_in_system_directory(
            &sys32.join("kernel32.dll").to_string_lossy()
        ));
        assert!(is_in_system_directory(
            &syswow.join("kernel32.dll").to_string_lossy()
        ));
        assert!(!is_in_system_directory(
            &sys32.join("sub").join("evil.dll").to_string_lossy()
        ));
        assert!(!is_in_system_directory("C:\\Users\\Public\\evil.dll"));
    }

    #[test]
    fn normalize_command_path_is_case_insensitive_and_bounded() {
        let a = normalize_command_path("\"C:\\Program Files\\App\\HOOK.DLL\" -run");
        assert!(a.to_ascii_lowercase().ends_with("\\hook.dll"), "{a}");
        let b = normalize_command_path("%SystemRoot%\\System32\\version.dll,Extra");
        assert!(
            b.to_ascii_lowercase().ends_with("\\system32\\version.dll"),
            "{b}"
        );
        let c = normalize_command_path("\\??\\C:\\Windows\\System32\\foo.exe -x");
        assert!(!c.starts_with("\\??\\"), "{c}");
        assert!(
            c.to_ascii_lowercase().ends_with("\\system32\\foo.exe"),
            "{c}"
        );
    }

    #[test]
    fn pci_vendor_vm_and_inf_helpers() {
        assert_eq!(pci_vendor_name("VEN_8086"), "Intel");
        assert_eq!(pci_vendor_name("ven_10de"), "NVIDIA");
        assert_eq!(pci_vendor_name("VEN_FFFF"), "Unknown/other");
        assert_eq!(vm_vendor_for_vendor_id("VEN_15AD"), Some("VMware"));
        assert_eq!(vm_vendor_for_vendor_id("VEN_80EE"), Some("VirtualBox"));
        assert_eq!(vm_vendor_for_vendor_id("VEN_8086"), None);
        assert_eq!(
            resolve_inf_string("@oem12.inf,%pci\\ven;Intel Ethernet"),
            "Intel Ethernet"
        );
        assert_eq!(resolve_inf_string("Plain Device Name"), "Plain Device Name");
    }

    #[test]
    fn com_hook_dedup_prefers_risky_registration() {
        let entry = |clsid: &str, user_writable: bool, exists: bool| ComHookEntry {
            kind: "Browser Helper Object".into(),
            clsid: clsid.into(),
            server_path: Some("x.dll".into()),
            exists,
            user_writable,
        };
        // Healthy HKLM copy listed first must not mask the user-writable HKCU copy.
        let mut hooks = vec![entry("{AAA}", false, true), entry("{aaa}", true, true)];
        dedup_com_hooks(&mut hooks);
        assert_eq!(hooks.len(), 1);
        assert!(hooks[0].user_writable);
        // A missing target is preferred over a healthy one with the same CLSID.
        let mut hooks = vec![entry("{BBB}", false, true), entry("{BBB}", false, false)];
        dedup_com_hooks(&mut hooks);
        assert_eq!(hooks.len(), 1);
        assert!(!hooks[0].exists);
    }

    #[test]
    fn collectors_are_bounded_and_do_not_panic() {
        let _ = collect_core_binary_checks();
        let _ = collect_time_sync_state();
        let _ = collect_app_control_policy();
        let _ = collect_known_dlls();
        let _ = collect_lsa_config();
        let _ = collect_silent_process_exit();
        let _ = collect_com_hooks();
        let _ = collect_user_root_certificates();
        let _ = collect_network_adapters();
        let _ = collect_device_inventory();
        let _ = collect_capture_excluded_windows();
    }
}
