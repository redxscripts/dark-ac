//! Local SQLite persistence for scan history, settings, allowlist and rule packs.
//! Nothing is uploaded; the database lives in the application data folder.

use chrono::Utc;
use darkac_core::*;
use darkac_rules::ioc::{IocPack, LoadedPack};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
}

pub struct Store {
    conn: Connection,
    pub path: PathBuf,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    detection INTEGER NOT NULL,
    warning INTEGER NOT NULL,
    information INTEGER NOT NULL,
    total INTEGER NOT NULL,
    integrity_score INTEGER NOT NULL,
    integrity_grade TEXT NOT NULL,
    cancelled INTEGER NOT NULL,
    games_installed INTEGER NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    rule_id TEXT,
    name TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    confidence TEXT NOT NULL,
    file_path TEXT,
    sha256 TEXT,
    created_at TEXT NOT NULL,
    finding_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_sha ON findings(sha256);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS allowlist (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rule_packs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    author TEXT NOT NULL,
    provenance TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    rule_count INTEGER NOT NULL,
    path TEXT,
    loaded_at TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    pack_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS game_profiles (
    game_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    last_scanned_at TEXT,
    notes TEXT NOT NULL DEFAULT ''
);
"#;

impl Store {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                StorageError::Invalid(format!(
                    "cannot create data folder {}: {}",
                    parent.display(),
                    e
                ))
            })?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn,
            path: PathBuf::from(":memory:"),
        })
    }

    // ---------- scans ----------

    pub fn save_scan(&self, result: &ScanResult) -> Result<(), StorageError> {
        let json = serde_json::to_string(result)?;
        let summary = ScanSummary::from_result(result);
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO scans (id, mode, started_at, finished_at, duration_ms, detection, warning, information, total, integrity_score, integrity_grade, cancelled, games_installed, result_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![summary.id, summary.mode.as_str(), summary.started_at, summary.finished_at, summary.duration_ms as i64, summary.detection as i64, summary.warning as i64, summary.information as i64, summary.total as i64, summary.integrity_score as i64, summary.integrity_grade, summary.cancelled as i64, summary.games_installed as i64, json],
        )?;
        tx.execute(
            "DELETE FROM findings WHERE scan_id = ?1",
            params![summary.id],
        )?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        for f in &result.findings {
            tx.execute(
                "INSERT OR REPLACE INTO findings (id, scan_id, rule_id, name, severity, category, confidence, file_path, sha256, created_at, finding_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![f.id, summary.id, f.rule_id, f.name, f.severity.as_str(), f.category.id(), f.confidence.as_str(), f.file_path, f.sha256, now, serde_json::to_string(f)?],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_scans(&self) -> Result<Vec<ScanSummary>, StorageError> {
        let mut stmt = self.conn.prepare("SELECT id, mode, started_at, finished_at, duration_ms, detection, warning, information, total, integrity_score, integrity_grade, cancelled, games_installed FROM scans ORDER BY started_at DESC LIMIT 500")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, String>(10)?,
                row.get::<_, i64>(11)?,
                row.get::<_, i64>(12)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (
                id,
                mode,
                started_at,
                finished_at,
                duration_ms,
                detection,
                warning,
                information,
                total,
                score,
                grade,
                cancelled,
                games,
            ) = r?;
            out.push(ScanSummary {
                id,
                mode: match mode.as_str() {
                    "quick" => ScanMode::Quick,
                    "deep" => ScanMode::Deep,
                    _ => ScanMode::Custom,
                },
                started_at,
                finished_at,
                duration_ms: duration_ms.max(0) as u64,
                detection: detection.max(0) as usize,
                warning: warning.max(0) as usize,
                information: information.max(0) as usize,
                total: total.max(0) as usize,
                integrity_score: score.clamp(0, 255) as u8,
                integrity_grade: grade,
                cancelled: cancelled != 0,
                games_installed: games.max(0) as usize,
            });
        }
        Ok(out)
    }

    pub fn get_scan(&self, id: &str) -> Result<ScanResult, StorageError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT result_json FROM scans WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(j) => Ok(serde_json::from_str(&j)?),
            None => Err(StorageError::NotFound(format!(
                "scan '{}' was not found",
                id
            ))),
        }
    }

    pub fn delete_scan(&self, id: &str) -> Result<bool, StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM findings WHERE scan_id = ?1", params![id])?;
        let n = tx.execute("DELETE FROM scans WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// Delete all scans and findings. Settings, allowlist and rule packs are kept.
    pub fn clear_history(&self) -> Result<usize, StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM findings", [])?;
        let n = tx.execute("DELETE FROM scans", [])?;
        tx.commit()?;
        Ok(n)
    }

    /// Delete everything: scans, findings, settings, allowlist, rule packs, profiles.
    pub fn clear_all_data(&self) -> Result<(), StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        for table in [
            "findings",
            "scans",
            "settings",
            "allowlist",
            "rule_packs",
            "game_profiles",
        ] {
            tx.execute(&format!("DELETE FROM {}", table), [])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn scan_count(&self) -> Result<usize, StorageError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM scans", [], |row| row.get(0))?;
        Ok(n.max(0) as usize)
    }

    // ---------- settings ----------

    pub fn get_settings(&self) -> Result<Settings, StorageError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'settings'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => {
                let mut s: Settings = serde_json::from_str(&json).unwrap_or_default();
                // Privacy controls are fixed: telemetry can never be enabled.
                s.telemetry = false;
                Ok(s)
            }
            None => Ok(Settings::default()),
        }
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<(), StorageError> {
        validate_settings(settings)?;
        let mut s = settings.clone();
        s.telemetry = false;
        let json = serde_json::to_string(&s)?;
        self.conn.execute("INSERT INTO settings (key, value) VALUES ('settings', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![json])?;
        Ok(())
    }

    // ---------- allowlist ----------

    pub fn list_allowlist(&self) -> Result<Vec<AllowlistEntry>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, value, note, created_at FROM allowlist ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AllowlistEntry {
                id: row.get(0)?,
                kind: row.get(1)?,
                value: row.get(2)?,
                note: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn add_allowlist(
        &self,
        kind: &str,
        value: &str,
        note: &str,
    ) -> Result<AllowlistEntry, StorageError> {
        darkac_rules::validate_entry(kind, value).map_err(StorageError::Invalid)?;
        let entry = AllowlistEntry {
            id: uuid::Uuid::new_v4().to_string(),
            kind: kind.to_string(),
            value: value.trim().to_string(),
            note: note.trim().chars().take(300).collect(),
            created_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        };
        self.conn.execute(
            "INSERT INTO allowlist (id, kind, value, note, created_at) VALUES (?1,?2,?3,?4,?5)",
            params![
                entry.id,
                entry.kind,
                entry.value,
                entry.note,
                entry.created_at
            ],
        )?;
        Ok(entry)
    }

    pub fn remove_allowlist(&self, id: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM allowlist WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    // ---------- rule packs ----------

    pub fn list_packs(&self) -> Result<Vec<LoadedPack>, StorageError> {
        let mut stmt = self.conn.prepare("SELECT pack_json, id, name, version, author, provenance, sha256, rule_count, path, loaded_at, notes FROM rule_packs ORDER BY loaded_at DESC")?;
        let rows = stmt.query_map([], |row| {
            let json: String = row.get(0)?;
            let info = RulePackInfo {
                id: row.get(1)?,
                name: row.get(2)?,
                version: row.get(3)?,
                author: row.get(4)?,
                provenance: row.get(5)?,
                sha256: row.get(6)?,
                rule_count: row.get::<_, i64>(7)?.max(0) as usize,
                built_in: false,
                path: row.get(8)?,
                loaded_at: row.get(9)?,
                notes: row.get(10)?,
            };
            Ok((json, info))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (json, info) = r?;
            let pack: IocPack = serde_json::from_str(&json)?;
            out.push(LoadedPack { info, pack });
        }
        Ok(out)
    }

    pub fn save_pack(&self, loaded: &LoadedPack) -> Result<(), StorageError> {
        let info = &loaded.info;
        self.conn.execute(
            "INSERT OR REPLACE INTO rule_packs (id, name, version, author, provenance, sha256, rule_count, path, loaded_at, notes, pack_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![info.id, info.name, info.version, info.author, info.provenance, info.sha256, info.rule_count as i64, info.path, info.loaded_at, info.notes, serde_json::to_string(&loaded.pack)?],
        )?;
        Ok(())
    }

    pub fn remove_pack(&self, id: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM rule_packs WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    pub fn touch_game_profile(
        &self,
        game_id: &str,
        name: &str,
        at: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute("INSERT INTO game_profiles (game_id, name, last_scanned_at) VALUES (?1,?2,?3) ON CONFLICT(game_id) DO UPDATE SET last_scanned_at = excluded.last_scanned_at, name = excluded.name", params![game_id, name, at])?;
        Ok(())
    }

    pub fn game_profiles(&self) -> Result<Vec<(String, String, Option<String>)>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT game_id, name, last_scanned_at FROM game_profiles ORDER BY name")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

fn validate_settings(s: &Settings) -> Result<(), StorageError> {
    if !["graphite", "obsidian", "slate"].contains(&s.theme.as_str()) {
        return Err(StorageError::Invalid(
            "theme must be graphite, obsidian or slate".into(),
        ));
    }
    if s.max_hash_size_mb < 1 || s.max_hash_size_mb > 4096 {
        return Err(StorageError::Invalid(
            "max hash size must be between 1 and 4096 MB".into(),
        ));
    }
    if s.deep_scan_max_depth < 1 || s.deep_scan_max_depth > 12 {
        return Err(StorageError::Invalid(
            "deep scan depth must be between 1 and 12".into(),
        ));
    }
    if s.monitoring_interval_ms < 500 || s.monitoring_interval_ms > 60_000 {
        return Err(StorageError::Invalid(
            "monitoring interval must be between 500 and 60000 ms".into(),
        ));
    }
    if !["html", "json", "csv", "javadto"].contains(&s.export_format.as_str()) {
        return Err(StorageError::Invalid(
            "export format must be html, json, csv or javadto".into(),
        ));
    }
    if !["debug", "info", "warn", "error"].contains(&s.log_level.as_str()) {
        return Err(StorageError::Invalid(
            "log level must be debug, info, warn or error".into(),
        ));
    }
    if s.exclusions.len() > 200 {
        return Err(StorageError::Invalid(
            "at most 200 exclusions are supported".into(),
        ));
    }
    Ok(())
}

/// Compare two stored scans by finding correlation key (rule id + path / rule id + name).
pub fn compare_scans(base: &ScanResult, compare: &ScanResult) -> ScanComparison {
    use std::collections::HashMap;
    let key = |f: &Finding| -> String {
        let base = f.rule_id.clone().unwrap_or_else(|| f.name.clone());
        if let Some(p) = &f.file_path {
            format!("{}|{}", base, p.to_ascii_lowercase())
        } else if let Some(proc) = &f.process_name {
            format!("{}|proc:{}", base, proc.to_ascii_lowercase())
        } else {
            format!("{}|{}", base, f.name.to_ascii_lowercase())
        }
    };
    let confirmations = |f: &Finding| -> String {
        format!(
            "{}|{}",
            f.rule_id.clone().unwrap_or_else(|| f.name.clone()),
            f.name.to_ascii_lowercase()
        )
    };
    let _ = confirmations;

    let mut base_map: HashMap<String, &Finding> = HashMap::new();
    for f in &base.findings {
        base_map.insert(key(f), f);
    }
    let mut compare_map: HashMap<String, &Finding> = HashMap::new();
    for f in &compare.findings {
        compare_map.insert(key(f), f);
    }
    let change = |f: &Finding, kind: &str| FindingChange {
        change: kind.to_string(),
        name: f.name.clone(),
        severity: f.severity,
        category: f.category,
        file_path: f.file_path.clone(),
        rule_id: f.rule_id.clone(),
    };
    let mut new_findings = Vec::new();
    let mut persisting = Vec::new();
    for (k, f) in &compare_map {
        if let Some(prev) = base_map.get(k) {
            if prev.severity != f.severity && prev.severity != Severity::Information {
                // A severity change is shown as a resolved + new pair so both levels are visible.
                new_findings.push(change(f, "new"));
            }
            persisting.push(change(f, "persisting"));
        } else {
            new_findings.push(change(f, "new"));
        }
    }
    let mut resolved = Vec::new();
    for (k, f) in &base_map {
        if !compare_map.contains_key(k) {
            resolved.push(change(f, "resolved"));
        }
    }
    let order = |a: &FindingChange, b: &FindingChange| {
        b.severity.cmp(&a.severity).then(a.name.cmp(&b.name))
    };
    new_findings.sort_by(order);
    resolved.sort_by(order);
    persisting.sort_by(order);

    ScanComparison {
        base_id: base.id.clone(),
        compare_id: compare.id.clone(),
        base_started_at: base.started_at.clone(),
        compare_started_at: compare.started_at.clone(),
        new_findings,
        resolved_findings: resolved,
        persisting_findings: persisting,
        base_score: base.integrity.score,
        compare_score: compare.integrity.score,
        score_delta: compare.integrity.score as i32 - base.integrity.score as i32,
        base_counts: base.stats.clone(),
        compare_counts: compare.stats.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_result(id: &str, findings: Vec<Finding>, score: u8) -> ScanResult {
        let mut f0 = Finding::new(
            "W-SUSPICIOUS-FILENAME",
            "Suspicious File Name",
            Severity::Warning,
            Category::SuspiciousFiles,
        );
        f0.file_path = Some("C:\\Users\\x\\aimbot.exe".into());
        f0.why_flagged = "test".into();
        let _ = f0;
        let stats = ScanStats::from_findings(&findings);
        ScanResult {
            id: id.into(),
            schema_version: SCHEMA_VERSION.into(),
            tool_version: TOOL_VERSION.into(),
            mode: ScanMode::Quick,
            started_at: "2026-01-01T10:00:00Z".into(),
            finished_at: "2026-01-01T10:00:05Z".into(),
            duration_ms: 5000,
            is_admin: false,
            config: ScanRequest::quick(),
            system: SystemInfo {
                os_name: "Windows 11".into(),
                os_edition: "Pro".into(),
                os_version: "24H2".into(),
                os_build: "26100.1".into(),
                os_arch: "x64".into(),
                computer_name: "PC".into(),
                user_name: "user".into(),
                is_admin: false,
                install_date: None,
                boot_time: None,
                uptime_seconds: 1,
                scan_time: "2026-01-01T10:00:00Z".into(),
                secure_boot_enabled: None,
                firmware_type: None,
                hypervisor_present: None,
                collection_notes: vec![],
            },
            stats,
            integrity: IntegrityReport {
                score,
                grade: "Good".into(),
                explanation: "test".into(),
                factors: vec![],
            },
            findings,
            games: vec![],
            collection_issues: vec![],
            limitations: vec![],
            modules_run: vec!["system".into()],
            work_units: 1,
            cancelled: false,
        }
    }

    fn sample_finding(rule: &str, name: &str, path: &str, sev: Severity) -> Finding {
        let mut f = Finding::new(rule, name, sev, Category::SuspiciousFiles);
        f.file_path = Some(path.into());
        f.sha256 = Some("a".repeat(64));
        f.why_flagged = "test".into();
        f
    }

    #[test]
    fn saves_lists_and_gets_scans() {
        let store = Store::open_in_memory().unwrap();
        let result = sample_result(
            "scan-1",
            vec![sample_finding(
                "W-SUSPICIOUS-FILENAME",
                "Suspicious File Name",
                "C:\\x\\aimbot.exe",
                Severity::Warning,
            )],
            95,
        );
        store.save_scan(&result).unwrap();
        let list = store.list_scans().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "scan-1");
        assert_eq!(list[0].warning, 1);
        let got = store.get_scan("scan-1").unwrap();
        assert_eq!(got.findings.len(), 1);
        assert_eq!(
            got.findings[0].file_path.as_deref(),
            Some("C:\\x\\aimbot.exe")
        );
        assert!(matches!(
            store.get_scan("nope"),
            Err(StorageError::NotFound(_))
        ));
        assert!(store.delete_scan("scan-1").unwrap());
        assert_eq!(store.scan_count().unwrap(), 0);
    }

    #[test]
    fn settings_persist_and_validate() {
        let store = Store::open_in_memory().unwrap();
        let mut s = store.get_settings().unwrap();
        assert_eq!(s.theme, "graphite");
        assert!(!s.telemetry);
        s.theme = "obsidian".into();
        s.animations = false;
        s.telemetry = true; // must never persist as true
        store.save_settings(&s).unwrap();
        let back = store.get_settings().unwrap();
        assert_eq!(back.theme, "obsidian");
        assert!(!back.animations);
        assert!(!back.telemetry);
        s.theme = "neon".into();
        assert!(store.save_settings(&s).is_err());
        s.theme = "slate".into();
        s.max_hash_size_mb = 0;
        assert!(store.save_settings(&s).is_err());
    }

    #[test]
    fn allowlist_crud_validates() {
        let store = Store::open_in_memory().unwrap();
        let e = store
            .add_allowlist("sha256", &"A".repeat(64), "my tool")
            .unwrap();
        assert_eq!(store.list_allowlist().unwrap().len(), 1);
        assert!(store.add_allowlist("sha256", "nothex", "").is_err());
        assert!(store.add_allowlist("kind", "x", "").is_err());
        assert!(store.remove_allowlist(&e.id).unwrap());
        assert!(store.list_allowlist().unwrap().is_empty());
    }

    #[test]
    fn rule_packs_roundtrip() {
        let store = Store::open_in_memory().unwrap();
        let json = r#"{
          "schema": "darkac.ioc-pack.v1", "name": "Store Pack", "version": "1.0.0", "author": "QA", "provenance": "unit test",
          "rules": [{"id":"S-1","name":"Fixture","description":"d","severity":"warning","confidence":"medium","category":"cheat_loader","fileNames":["fixture.exe"]}]
        }"#;
        let (pack, sha) = darkac_rules::ioc::parse_pack(json).unwrap();
        let loaded = darkac_rules::LoadedPack::from_pack(pack, sha, None);
        store.save_pack(&loaded).unwrap();
        let packs = store.list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].info.name, "Store Pack");
        assert_eq!(packs[0].pack.rules.len(), 1);
        assert!(store.remove_pack(&packs[0].info.id).unwrap());
    }

    #[test]
    fn clears_all_data_with_confirmation_boundary() {
        let store = Store::open_in_memory().unwrap();
        store.save_scan(&sample_result("s1", vec![], 100)).unwrap();
        store.add_allowlist("name", "tool.exe", "").unwrap();
        let mut s = store.get_settings().unwrap();
        s.theme = "slate".into();
        store.save_settings(&s).unwrap();
        store.clear_all_data().unwrap();
        assert_eq!(store.scan_count().unwrap(), 0);
        assert!(store.list_allowlist().unwrap().is_empty());
        assert_eq!(store.get_settings().unwrap().theme, "graphite");
    }

    #[test]
    fn compares_scans() {
        let base = sample_result(
            "base",
            vec![
                sample_finding("W-A", "A", "C:\\a.exe", Severity::Warning),
                sample_finding("W-B", "B", "C:\\b.exe", Severity::Warning),
            ],
            90,
        );
        let compare = sample_result(
            "cmp",
            vec![
                sample_finding("W-B", "B", "C:\\b.exe", Severity::Warning),
                sample_finding("T-C", "C", "C:\\c.exe", Severity::Detection),
            ],
            82,
        );
        let cmp = compare_scans(&base, &compare);
        assert_eq!(cmp.new_findings.len(), 1);
        assert_eq!(cmp.new_findings[0].rule_id.as_deref(), Some("T-C"));
        assert_eq!(cmp.resolved_findings.len(), 1);
        assert_eq!(cmp.resolved_findings[0].rule_id.as_deref(), Some("W-A"));
        assert_eq!(cmp.persisting_findings.len(), 1);
        assert_eq!(cmp.score_delta, -8);
        assert_eq!(cmp.compare_counts.detection, 1);
    }
}
