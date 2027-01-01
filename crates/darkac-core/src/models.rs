use serde::{Deserialize, Serialize};
use std::fmt;

/// Three-level classification used by DARK AC.
///
/// * `Information` — benign context.
/// * `Warning` — a suspicious indicator that needs investigation.
/// * `Detection` — high-confidence, independently verified evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Information,
    Warning,
    Detection,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Information => "information",
            Severity::Warning => "warning",
            Severity::Detection => "detection",
        }
    }

    /// Weight used by the system-integrity score. This is not a cheat probability.
    pub fn weight(&self) -> u32 {
        match self {
            Severity::Information => 0,
            Severity::Warning => 5,
            Severity::Detection => 18,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "information" | "info" => Some(Severity::Information),
            "warning" => Some(Severity::Warning),
            "detection" => Some(Severity::Detection),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How strongly the collected evidence supports a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
    Confirmed,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
            Confidence::Confirmed => "confirmed",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detection categories. Mirrors the research taxonomy in docs/DETECT_AC_RESEARCH.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    SystemIntegrity,
    ProcessExecution,
    FileSystem,
    Prefetch,
    AmcacheBam,
    EventLogs,
    UsnJournal,
    Registry,
    PowerShell,
    ScheduledTasks,
    Services,
    DriverAnalysis,
    KernelIntegrity,
    DllInjection,
    HardwareFirmware,
    DmaIommu,
    UsbHistory,
    SuspiciousFiles,
    CheatLoader,
    GameArtifacts,
    AntiForensics,
    Persistence,
    OverlayMemory,
    NetworkActivity,
    SystemInfo,
    Allowlist,
}

impl Category {
    pub const ALL: &'static [Category] = &[
        Category::SystemIntegrity,
        Category::ProcessExecution,
        Category::FileSystem,
        Category::Prefetch,
        Category::AmcacheBam,
        Category::EventLogs,
        Category::UsnJournal,
        Category::Registry,
        Category::PowerShell,
        Category::ScheduledTasks,
        Category::Services,
        Category::DriverAnalysis,
        Category::KernelIntegrity,
        Category::DllInjection,
        Category::HardwareFirmware,
        Category::DmaIommu,
        Category::UsbHistory,
        Category::SuspiciousFiles,
        Category::CheatLoader,
        Category::GameArtifacts,
        Category::AntiForensics,
        Category::Persistence,
        Category::OverlayMemory,
        Category::NetworkActivity,
    ];

    pub fn id(&self) -> &'static str {
        match self {
            Category::SystemIntegrity => "system_integrity",
            Category::ProcessExecution => "process_execution",
            Category::FileSystem => "file_system",
            Category::Prefetch => "prefetch",
            Category::AmcacheBam => "amcache_bam",
            Category::EventLogs => "event_logs",
            Category::UsnJournal => "usn_journal",
            Category::Registry => "registry",
            Category::PowerShell => "powershell",
            Category::ScheduledTasks => "scheduled_tasks",
            Category::Services => "services",
            Category::DriverAnalysis => "driver_analysis",
            Category::KernelIntegrity => "kernel_integrity",
            Category::DllInjection => "dll_injection",
            Category::HardwareFirmware => "hardware_firmware",
            Category::DmaIommu => "dma_iommu",
            Category::UsbHistory => "usb_history",
            Category::SuspiciousFiles => "suspicious_files",
            Category::CheatLoader => "cheat_loader",
            Category::GameArtifacts => "game_artifacts",
            Category::AntiForensics => "anti_forensics",
            Category::Persistence => "persistence",
            Category::OverlayMemory => "overlay_memory",
            Category::NetworkActivity => "network_activity",
            Category::SystemInfo => "system_info",
            Category::Allowlist => "allowlist",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Category::SystemIntegrity => "System Integrity",
            Category::ProcessExecution => "Process & Execution History",
            Category::FileSystem => "File System Forensics",
            Category::Prefetch => "Prefetch Analysis",
            Category::AmcacheBam => "Amcache & BAM",
            Category::EventLogs => "Windows Event Logs",
            Category::UsnJournal => "USN Journal",
            Category::Registry => "Registry Forensics",
            Category::PowerShell => "PowerShell History",
            Category::ScheduledTasks => "Scheduled Tasks",
            Category::Services => "Windows Services",
            Category::DriverAnalysis => "Driver Analysis",
            Category::KernelIntegrity => "Kernel Integrity",
            Category::DllInjection => "DLL & Injection Indicators",
            Category::HardwareFirmware => "Hardware & Firmware",
            Category::DmaIommu => "DMA & IOMMU",
            Category::UsbHistory => "USB Device History",
            Category::SuspiciousFiles => "Suspicious Files",
            Category::CheatLoader => "Cheat Loader",
            Category::GameArtifacts => "Game Artifacts",
            Category::AntiForensics => "Anti-Forensic Activity",
            Category::Persistence => "Persistence",
            Category::OverlayMemory => "Overlay & Memory Access",
            Category::NetworkActivity => "Network Activity",
            Category::SystemInfo => "System Information",
            Category::Allowlist => "Allowlist",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// One verifiable piece of evidence attached to a finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    /// Evidence type: `path`, `hash`, `registry`, `signature`, `process`, `event_log`, ...
    pub kind: String,
    pub label: String,
    pub value: String,
    /// Where the evidence was collected from (for example `HKLM\\...` or `C:\\Windows\\Prefetch`).
    pub source: String,
}

impl Evidence {
    pub fn new(
        kind: &str,
        label: impl Into<String>,
        value: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.to_string(),
            label: label.into(),
            value: value.into(),
            source: source.into(),
        }
    }
}

/// A single result. Every required field from the specification is present.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub rule_id: Option<String>,
    pub name: String,
    pub severity: Severity,
    pub category: Category,
    pub description: String,
    /// Plain-language reason the item was flagged.
    pub why_flagged: String,
    /// Explanation of the severity and confidence assignment.
    pub explanation: String,
    pub evidence: Vec<Evidence>,
    pub evidence_source: String,
    pub file_path: Option<String>,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub sha256: Option<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub confidence: Confidence,
    pub related_findings: Vec<String>,
    pub recommendation: String,
    pub limitations: String,
    pub game: Option<String>,
    pub tags: Vec<String>,
}

impl Finding {
    pub fn new(
        rule_id: impl Into<String>,
        name: impl Into<String>,
        severity: Severity,
        category: Category,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            rule_id: Some(rule_id.into()),
            name: name.into(),
            severity,
            category,
            description: String::new(),
            why_flagged: String::new(),
            explanation: String::new(),
            evidence: Vec::new(),
            evidence_source: String::new(),
            file_path: None,
            process_id: None,
            process_name: None,
            sha256: None,
            first_seen: None,
            last_seen: None,
            confidence: Confidence::Low,
            related_findings: Vec::new(),
            recommendation: String::new(),
            limitations: String::new(),
            game: None,
            tags: Vec::new(),
        }
    }

    /// Stable key used for correlation across modules and scans.
    pub fn correlation_key(&self) -> String {
        if let Some(rule) = &self.rule_id {
            if let Some(path) = &self.file_path {
                return format!("rule:{}|path:{}", rule, path.to_ascii_lowercase());
            }
            if let Some(pid) = self.process_id {
                return format!("rule:{}|pid:{}", rule, pid);
            }
            return format!("rule:{}", rule);
        }
        format!("name:{}", self.name)
    }
}

/// Collection status for a forensic source. Missing evidence is never the same as negative evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CollectionIssue {
    pub module: String,
    pub source: String,
    pub reason: String,
    /// `unavailable` (artifact absent or OS does not support it) or `degraded` (partial collection).
    pub impact: String,
    pub requires_admin: bool,
}

impl CollectionIssue {
    pub fn unavailable(module: &str, source: &str, reason: impl Into<String>) -> Self {
        Self {
            module: module.into(),
            source: source.into(),
            reason: reason.into(),
            impact: "unavailable".into(),
            requires_admin: false,
        }
    }
    pub fn degraded(
        module: &str,
        source: &str,
        reason: impl Into<String>,
        requires_admin: bool,
    ) -> Self {
        Self {
            module: module.into(),
            source: source.into(),
            reason: reason.into(),
            impact: "degraded".into(),
            requires_admin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLevel {
    Supported,
    Partial,
    Limited,
}

impl SupportLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            SupportLevel::Supported => "supported",
            SupportLevel::Partial => "partial",
            SupportLevel::Limited => "limited",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameCapability {
    pub key: String,
    pub label: String,
    pub level: SupportLevel,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameAdapterInfo {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub anti_cheat: Vec<String>,
    pub launchers: Vec<String>,
    pub process_names: Vec<String>,
    pub install_dirs: Vec<String>,
    pub installed: bool,
    pub install_paths: Vec<String>,
    pub running: bool,
    pub running_pids: Vec<u32>,
    pub support_level: SupportLevel,
    pub capabilities: Vec<GameCapability>,
    pub limitations: Vec<String>,
    pub detection_notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameScanSummary {
    pub game_id: String,
    pub name: String,
    pub ran: bool,
    pub findings: usize,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleInfo {
    pub id: String,
    pub name: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    /// `heuristic`, `tampering`, `yara_subset`, `ioc_hash`, `ioc_filename`.
    pub kind: String,
    pub pack: String,
    pub pack_version: String,
    pub provenance: String,
    pub description: String,
    pub recommendation: String,
    pub limitations: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePackInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    /// `builtin` or `community` (community packs need a recorded source and are validated on import).
    pub provenance: String,
    pub sha256: String,
    pub rule_count: usize,
    pub built_in: bool,
    pub path: Option<String>,
    pub loaded_at: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AllowlistEntry {
    pub id: String,
    /// `sha256`, `path` or `name`.
    pub kind: String,
    pub value: String,
    pub note: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub theme: String,
    pub animations: bool,
    pub hash_candidates: bool,
    pub max_hash_size_mb: u64,
    pub deep_scan_user_dirs: bool,
    pub deep_scan_max_depth: u32,
    pub exclusions: Vec<String>,
    pub export_format: String,
    pub log_level: String,
    pub monitoring_interval_ms: u64,
    pub updated_checks: bool,
    pub telemetry: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "graphite".into(),
            animations: true,
            hash_candidates: true,
            max_hash_size_mb: 128,
            deep_scan_user_dirs: true,
            deep_scan_max_depth: 6,
            exclusions: Vec::new(),
            export_format: "html".into(),
            log_level: "info".into(),
            monitoring_interval_ms: 1500,
            updated_checks: false,
            telemetry: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub name: String,
    pub tagline: String,
    pub version: String,
    pub schema_version: String,
    pub offline: bool,
    pub requires_account: bool,
    pub requires_subscription: bool,
    pub network_used_for_scanning: bool,
    pub principles: Vec<String>,
}

impl AppInfo {
    pub fn current() -> Self {
        Self {
            name: "DARK AC".into(),
            tagline: "Advanced Game Integrity & Anti-Cheat Analysis Platform".into(),
            version: crate::TOOL_VERSION.into(),
            schema_version: crate::SCHEMA_VERSION.into(),
            offline: true,
            requires_account: false,
            requires_subscription: false,
            network_used_for_scanning: false,
            principles: vec![
                "Read-only forensic inspection".into(),
                "No kernel drivers installed".into(),
                "No account, login or subscription".into(),
                "No scan data leaves this computer".into(),
                "Suspicious indicators are never treated as proof".into(),
            ],
        }
    }
}
