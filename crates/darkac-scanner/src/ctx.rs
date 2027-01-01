use darkac_core::*;
use darkac_rules::RuleSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

/// Anything that can receive findings and collection issues. The scan context and
/// lightweight local sinks (used by live inspection commands) both implement it.
pub trait FindingSink {
    fn push(&mut self, finding: Finding);
    fn issue(&mut self, issue: CollectionIssue);
}

/// Shared state for one scan run.
pub struct ScanCtx<'a> {
    pub scan_id: String,
    pub request: &'a ScanRequest,
    pub settings: &'a Settings,
    pub rules: &'a RuleSet,
    pub allowlist: &'a [AllowlistEntry],
    pub baseline_dir: Option<PathBuf>,
    pub findings: Vec<Finding>,
    pub issues: Vec<CollectionIssue>,
    pub limitations: Vec<String>,
    pub modules_run: Vec<String>,
    pub games: Vec<GameScanSummary>,
    pub progress: Box<dyn Fn(ScanProgress) + Send>,
    pub cancel: &'a AtomicBool,
    pub phase: String,
    pub detail: String,
    pub current_item: String,
    pub completed: u32,
    pub total: u32,
    pub cancelled: bool,
    /// Diagnostics exposed to other checks (for example the prefetch cache filled by the bam stage).
    pub prefetch_dir: PathBuf,
}

impl<'a> ScanCtx<'a> {
    fn emit(&self) {
        let percent = if self.total == 0 {
            0.0
        } else {
            ((self.completed as f32 / self.total as f32) * 100.0).clamp(0.0, 100.0)
        };
        (self.progress)(ScanProgress {
            scan_id: self.scan_id.clone(),
            phase: self.phase.clone(),
            detail: self.detail.clone(),
            current_item: self.current_item.clone(),
            completed: self.completed,
            total: self.total,
            percent,
            findings_so_far: self.findings.len(),
        });
    }

    pub fn start_phase(&mut self, phase: &str, detail: &str) {
        self.phase = phase.to_string();
        self.detail = detail.to_string();
        self.current_item.clear();
        self.emit();
    }

    pub fn add_total(&mut self, n: u32) {
        self.total = self.total.saturating_add(n);
    }

    pub fn advance(&mut self, detail: &str, item: &str) {
        if self.completed < self.total {
            self.completed += 1;
        }
        self.detail = detail.to_string();
        self.current_item = item.chars().take(140).collect();
        self.emit();
    }

    pub fn complete_stage(&mut self, module: &str) {
        if !self.modules_run.iter().any(|m| m == module) {
            self.modules_run.push(module.to_string());
        }
        self.completed = self
            .completed
            .saturating_add(1)
            .min(self.total.max(self.completed.saturating_add(1)));
        self.emit();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn has_finding(&self, rule_id: &str, name_contains: &str) -> bool {
        self.findings.iter().any(|f| {
            f.rule_id.as_deref() == Some(rule_id)
                && f.name
                    .to_ascii_lowercase()
                    .contains(&name_contains.to_ascii_lowercase())
        })
    }

    pub fn restrict_to_categories(&self) -> bool {
        self.request.mode == ScanMode::Custom && !self.request.categories.is_empty()
    }
}

impl<'a> FindingSink for ScanCtx<'a> {
    fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }
    fn issue(&mut self, issue: CollectionIssue) {
        if !self
            .issues
            .iter()
            .any(|x| x.module == issue.module && x.source == issue.source)
        {
            self.issues.push(issue);
        }
    }
}

/// Local sink for live inspection commands that do not run a full scan.
#[derive(Default)]
pub struct LocalSink {
    pub findings: Vec<Finding>,
    pub issues: Vec<CollectionIssue>,
}

impl FindingSink for LocalSink {
    fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }
    fn issue(&mut self, issue: CollectionIssue) {
        if !self
            .issues
            .iter()
            .any(|x| x.module == issue.module && x.source == issue.source)
        {
            self.issues.push(issue);
        }
    }
}

/// Path tokens extracted from a command line (quoted or unquoted).
pub fn command_paths(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut token = String::new();
        if chars[i] == '"' || chars[i] == '\'' {
            let quote = chars[i];
            i += 1;
            while i < chars.len() && chars[i] != quote {
                token.push(chars[i]);
                i += 1;
            }
            i += 1;
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                token.push(chars[i]);
                i += 1;
            }
        }
        if !token.is_empty() {
            out.push(token);
        }
    }
    out
}

/// First executable path from a command line, expanded.
pub fn first_command_path(command: &str) -> Option<String> {
    let tokens = command_paths(command);
    let first = tokens.first()?;
    Some(darkac_windows::helpers::expand_env(first))
}

/// Look for a token in a command line that points into a user-writable location.
pub fn command_user_writable_path(command: &str) -> Option<String> {
    for token in command_paths(command) {
        let expanded = darkac_windows::helpers::expand_env(&token);
        if expanded.contains('\\') && darkac_windows::helpers::is_user_writable_path(&expanded) {
            return Some(expanded);
        }
    }
    None
}

/// Lower-case base name of a path.
pub fn base_name(path: &str) -> String {
    path.replace('/', "\\")
        .rsplit('\\')
        .next()
        .unwrap_or(path)
        .to_string()
}

/// Append an execution-evidence paragraph to a finding.
pub fn add_evidence(
    f: &mut Finding,
    kind: &str,
    label: &str,
    value: impl Into<String>,
    source: impl Into<String>,
) {
    f.evidence.push(Evidence::new(kind, label, value, source));
}
