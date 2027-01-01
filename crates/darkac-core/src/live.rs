//! Shared live-inspection and reporting types used by the backend and the UI.

use crate::models::*;
use crate::scan::SystemInfo;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    /// `valid`, `invalid`, `unsigned` or `unknown`.
    pub status: String,
    pub subject: Option<String>,
    pub note: String,
}

impl SignatureInfo {
    pub fn unsigned() -> Self {
        Self {
            status: "unsigned".into(),
            subject: None,
            note: "No embedded Authenticode signature found.".into(),
        }
    }
    pub fn valid() -> Self {
        Self {
            status: "valid".into(),
            subject: None,
            note: "Embedded Authenticode signature verified offline (revocation not checked)."
                .into(),
        }
    }
    pub fn invalid() -> Self {
        Self {
            status: "invalid".into(),
            subject: None,
            note: "Embedded signature is present but did not verify.".into(),
        }
    }
    pub fn unknown(code: i32) -> Self {
        Self {
            status: "unknown".into(),
            subject: None,
            note: format!("Signature verification returned 0x{:08X}.", code as u32),
        }
    }
    pub fn is_valid(&self) -> bool {
        self.status == "valid"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub signature: Option<SignatureInfo>,
    pub in_user_writable_location: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub start_time: Option<String>,
    pub signature: Option<SignatureInfo>,
    pub sha256: Option<String>,
    pub command_line: Option<String>,
    pub in_user_writable_location: bool,
    /// The process token is elevated (TokenElevation). False when the token could not be queried.
    #[serde(default)]
    pub is_elevated: bool,
    /// The process token user is LocalSystem (S-1-5-18). False when the token could not be queried.
    #[serde(default)]
    pub is_system: bool,
    pub modules: Vec<ModuleInfo>,
    pub modules_error: Option<String>,
    pub remote_endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverInfo {
    pub service_name: String,
    pub display_name: String,
    pub image_path: String,
    pub resolved_path: Option<String>,
    pub start_type: String,
    pub driver_type: String,
    pub running: bool,
    pub file_exists: bool,
    pub signature: Option<SignatureInfo>,
    pub sha256: Option<String>,
    pub vulnerable_known: bool,
    pub vulnerability_note: Option<String>,
    pub in_user_writable_location: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbDeviceInfo {
    pub id: String,
    /// `storage` or `usb`.
    pub category: String,
    pub friendly_name: String,
    pub vendor: String,
    pub product: String,
    pub serial: String,
    pub instance_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityPosture {
    pub secure_boot_enabled: Option<bool>,
    pub test_signing: Option<bool>,
    pub kernel_debugging: Option<bool>,
    pub no_integrity_checks: Option<bool>,
    pub hvci_enabled: Option<bool>,
    pub vbs_enabled: Option<bool>,
    pub vulnerable_driver_blocklist: Option<bool>,
    pub firmware_type: Option<String>,
    pub dma_dmar_table: Option<bool>,
    pub dma_ivrs_table: Option<bool>,
    pub hypervisor_present: Option<bool>,
    pub hypervisor_vendor: Option<String>,
    pub system_start_options: Option<String>,
    pub uac_enable_lua: Option<u32>,
    pub io_mmu_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmbiosInfo {
    pub bios_vendor: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<String>,
    pub system_vendor: Option<String>,
    pub system_product: Option<String>,
    pub system_serial: Option<String>,
    pub system_uuid: Option<String>,
    pub board_vendor: Option<String>,
    pub board_product: Option<String>,
    pub board_serial: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareInfo {
    pub system: SystemInfo,
    pub smbios: SmbiosInfo,
    pub smbios_note: String,
    pub cpu_brand: String,
    pub logical_cpus: u32,
    pub total_memory_mb: u64,
    pub gpus: Vec<String>,
    pub tpm_present: Option<bool>,
    pub tpm_note: String,
    pub posture: SecurityPosture,
    pub usb_devices: Vec<UsbDeviceInfo>,
    pub collection_issues: Vec<CollectionIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutorunEntry {
    /// `run`, `run_once`, `winlogon`, `appinit`, `startup_folder`, `ifeo`.
    pub kind: String,
    pub location: String,
    pub name: String,
    pub command: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryOverview {
    pub collected_at: String,
    pub autoruns: Vec<AutorunEntry>,
    pub scheduled_tasks: Vec<ScheduledTaskInfo>,
    pub com_entries: Vec<ComEntryInfo>,
    pub associations: Vec<AssociationInfo>,
    pub powershell: PowerShellInfo,
    pub eventlog_config: Vec<EventLogConfigInfo>,
    pub run_mru: Vec<String>,
    pub findings: Vec<Finding>,
    pub issues: Vec<CollectionIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduledTaskInfo {
    pub name: String,
    pub path: String,
    pub command: String,
    pub arguments: String,
    pub author: String,
    pub hidden: bool,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComEntryInfo {
    pub clsid: String,
    pub name: String,
    pub inproc_server: String,
    pub shadows_machine_key: bool,
    pub in_user_writable_location: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssociationInfo {
    pub extension: String,
    pub handler: String,
    pub command: String,
    pub is_default: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerShellInfo {
    pub history_path: String,
    pub history_exists: bool,
    pub history_entries: usize,
    pub history_suspicious: Vec<String>,
    pub history_modified: Option<String>,
    pub profiles_found: Vec<String>,
    pub suspicious_profiles: Vec<String>,
    pub script_block_logging: Option<bool>,
    pub module_logging: Option<bool>,
    pub transcription: Option<bool>,
    pub powershell_log_max_size: Option<u32>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogConfigInfo {
    pub log: String,
    pub max_size_bytes: Option<u32>,
    pub retention_days: Option<u32>,
    pub auto_backup: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileInspection {
    pub path: String,
    pub exists: bool,
    pub is_file: bool,
    pub size: Option<u64>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub attributes: Vec<String>,
    pub extension: String,
    pub sha256: Option<String>,
    pub signature: Option<SignatureInfo>,
    pub heuristic_findings: Vec<Finding>,
    pub execution_evidence: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorEvent {
    pub id: String,
    pub timestamp: String,
    /// `process_started`, `process_ended`, `file_created`, `file_changed`, `file_removed`,
    /// `driver_changed`, `service_changed`, `security_changed`, `info`.
    pub kind: String,
    pub summary: String,
    pub detail: String,
    pub severity: Option<Severity>,
    pub pid: Option<u32>,
    pub path: Option<String>,
    pub finding: Option<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorState {
    pub running: bool,
    pub paused: bool,
    pub started_at: Option<String>,
    pub watched_dirs: Vec<String>,
    pub interval_ms: u64,
    pub events_total: usize,
    pub findings_total: usize,
    pub last_error: Option<String>,
    pub process_snapshots: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorConfig {
    #[serde(default)]
    pub watched_dirs: Vec<String>,
    #[serde(default)]
    pub interval_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    pub path: String,
    pub format: String,
    pub bytes: usize,
    pub findings_exported: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportOptions {
    /// `all`, `detection`, `warning`, `detection_warning`, `information`.
    pub scope: String,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            scope: "all".into(),
        }
    }
}
