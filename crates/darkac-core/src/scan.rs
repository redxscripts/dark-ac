use crate::models::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanMode {
    Quick,
    Deep,
    Custom,
}

impl ScanMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanMode::Quick => "quick",
            ScanMode::Deep => "deep",
            ScanMode::Custom => "custom",
        }
    }
}

/// User-selectable scan configuration. Empty target lists mean "use defaults".
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRequest {
    pub mode: ScanMode,
    #[serde(default)]
    pub drives: Vec<String>,
    #[serde(default)]
    pub directories: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub games: Vec<String>,
    /// Categories selected for a Custom scan. Empty means all categories for the mode.
    #[serde(default)]
    pub categories: Vec<Category>,
    #[serde(default)]
    pub hash_candidates: Option<bool>,
}

impl ScanRequest {
    pub fn quick() -> Self {
        Self {
            mode: ScanMode::Quick,
            drives: vec![],
            directories: vec![],
            files: vec![],
            games: vec![],
            categories: vec![],
            hash_candidates: None,
        }
    }
    pub fn deep() -> Self {
        Self {
            mode: ScanMode::Deep,
            drives: vec![],
            directories: vec![],
            files: vec![],
            games: vec![],
            categories: vec![],
            hash_candidates: None,
        }
    }
    pub fn custom(mut self) -> Self {
        self.mode = ScanMode::Custom;
        self
    }
    pub fn has_category(&self, category: Category) -> bool {
        match self.mode {
            ScanMode::Custom => {
                if self.categories.is_empty() {
                    return true;
                }
                self.categories.contains(&category)
            }
            _ => true,
        }
    }
}

/// Real progress. `completed` and `total` are counts of finished work units.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgress {
    pub scan_id: String,
    pub phase: String,
    pub detail: String,
    pub current_item: String,
    pub completed: u32,
    pub total: u32,
    pub percent: f32,
    pub findings_so_far: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStats {
    pub detection: usize,
    pub warning: usize,
    pub information: usize,
    pub total: usize,
}

impl ScanStats {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut s = ScanStats::default();
        for f in findings {
            s.total += 1;
            match f.severity {
                Severity::Detection => s.detection += 1,
                Severity::Warning => s.warning += 1,
                Severity::Information => s.information += 1,
            }
        }
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityFactor {
    pub label: String,
    pub severity: Severity,
    pub impact: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityReport {
    /// 0..=100 system integrity score. This is not a probability of cheating.
    pub score: u8,
    pub grade: String,
    pub explanation: String,
    pub factors: Vec<IntegrityFactor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub os_name: String,
    pub os_edition: String,
    pub os_version: String,
    pub os_build: String,
    pub os_arch: String,
    pub computer_name: String,
    pub user_name: String,
    pub is_admin: bool,
    pub install_date: Option<String>,
    pub boot_time: Option<String>,
    pub uptime_seconds: u64,
    pub scan_time: String,
    pub secure_boot_enabled: Option<bool>,
    pub firmware_type: Option<String>,
    pub hypervisor_present: Option<bool>,
    pub collection_notes: Vec<String>,
}

/// Full result of one scan. Stored in SQLite and exported as JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub id: String,
    pub schema_version: String,
    pub tool_version: String,
    pub mode: ScanMode,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub is_admin: bool,
    pub config: ScanRequest,
    pub system: SystemInfo,
    pub stats: ScanStats,
    pub integrity: IntegrityReport,
    pub findings: Vec<Finding>,
    pub games: Vec<GameScanSummary>,
    pub collection_issues: Vec<CollectionIssue>,
    pub limitations: Vec<String>,
    pub modules_run: Vec<String>,
    pub work_units: u32,
    pub cancelled: bool,
}

/// Lightweight record for history lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub id: String,
    pub mode: ScanMode,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub detection: usize,
    pub warning: usize,
    pub information: usize,
    pub total: usize,
    pub integrity_score: u8,
    pub integrity_grade: String,
    pub cancelled: bool,
    pub games_installed: usize,
}

impl ScanSummary {
    pub fn from_result(r: &ScanResult) -> Self {
        Self {
            id: r.id.clone(),
            mode: r.mode,
            started_at: r.started_at.clone(),
            finished_at: r.finished_at.clone(),
            duration_ms: r.duration_ms,
            detection: r.stats.detection,
            warning: r.stats.warning,
            information: r.stats.information,
            total: r.stats.total,
            integrity_score: r.integrity.score,
            integrity_grade: r.integrity.grade.clone(),
            cancelled: r.cancelled,
            games_installed: r.games.iter().filter(|g| g.ran).count(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingChange {
    pub change: String,
    pub name: String,
    pub severity: Severity,
    pub category: Category,
    pub file_path: Option<String>,
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanComparison {
    pub base_id: String,
    pub compare_id: String,
    pub base_started_at: String,
    pub compare_started_at: String,
    pub new_findings: Vec<FindingChange>,
    pub resolved_findings: Vec<FindingChange>,
    pub persisting_findings: Vec<FindingChange>,
    pub base_score: u8,
    pub compare_score: u8,
    pub score_delta: i32,
    pub base_counts: ScanStats,
    pub compare_counts: ScanStats,
}

/// Summary used by the dashboard. Built from stored scans and live probes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardData {
    pub generated_at: String,
    pub app: AppInfo,
    pub system: SystemInfo,
    pub has_scans: bool,
    pub last_scan: Option<ScanSummary>,
    pub total_scans: usize,
    pub latest_counts: ScanStats,
    pub latest_integrity: Option<IntegrityReport>,
    pub recent_scans: Vec<ScanSummary>,
    pub activity: Vec<ActivityPoint>,
    pub active_suspicious_processes: usize,
    pub suspicious_drivers: usize,
    pub games_total: usize,
    pub games_installed: usize,
    pub game_overviews: Vec<GameAdapterInfo>,
    pub security_status: Vec<SecurityStatusItem>,
    pub recent_detections: Vec<FindingChange>,
    pub monitoring_active: bool,
    pub collection_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityPoint {
    pub label: String,
    pub date: String,
    pub detections: usize,
    pub warnings: usize,
    pub information: usize,
    pub scans: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityStatusItem {
    pub label: String,
    pub state: String,
    pub tone: String,
    pub detail: String,
    pub source: String,
}
