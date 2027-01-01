//! Embedded 20-family detection capability catalogue.
//!
//! The catalogue is research and coverage documentation, not a detection engine:
//! each item states honestly whether DARK AC implements it. Only items marked
//! `active` or `partial` map to built-in rule IDs. Nothing here changes what the
//! scanner detects, and `not_implemented` items are never treated as clean.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const CATALOGUE_SCHEMA: &str = "darkac.detection-catalogue.v1";
/// Full catalogue JSON, compiled into the binary so it works fully offline.
pub const CATALOGUE_JSON: &str = include_str!("../data/detection_catalogue.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Active,
    Partial,
    NotImplemented,
}

impl CoverageStatus {
    pub fn label(self) -> &'static str {
        match self {
            CoverageStatus::Active => "Active",
            CoverageStatus::Partial => "Partial",
            CoverageStatus::NotImplemented => "Not implemented",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageCounts {
    pub total: usize,
    pub active: usize,
    pub partial: usize,
    pub not_implemented: usize,
}

impl CoverageCounts {
    fn add(&mut self, status: CoverageStatus) {
        self.total += 1;
        match status {
            CoverageStatus::Active => self.active += 1,
            CoverageStatus::Partial => self.partial += 1,
            CoverageStatus::NotImplemented => self.not_implemented += 1,
        }
    }

    pub fn covered(&self) -> usize {
        self.active + self.partial
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogueTotals {
    pub families: usize,
    pub items: usize,
    pub active: usize,
    pub partial: usize,
    pub not_implemented: usize,
    /// Number of distinct built-in rules mapped to at least one catalogue item.
    pub mapped_rules: usize,
}

impl CatalogueTotals {
    pub fn covered(&self) -> usize {
        self.active + self.partial
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusDefinition {
    pub status: CoverageStatus,
    pub label: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogueSource {
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogueItem {
    pub id: String,
    pub title: String,
    pub status: CoverageStatus,
    /// Built-in rule IDs that implement or partially cover this item. Empty for gaps.
    pub rule_ids: Vec<String>,
    pub data_sources: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogueFamily {
    pub id: String,
    pub number: u32,
    pub title: String,
    pub description: String,
    pub sources: Vec<CatalogueSource>,
    pub items: Vec<CatalogueItem>,
    /// Computed by [`load_catalogue`]; not stored in the JSON file.
    #[serde(default)]
    pub coverage: CoverageCounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectionCatalogue {
    pub schema: String,
    pub version: String,
    pub generated: String,
    pub title: String,
    pub description: String,
    pub status_definitions: Vec<StatusDefinition>,
    pub families: Vec<CatalogueFamily>,
    /// Computed by [`load_catalogue`]; not stored in the JSON file.
    #[serde(default)]
    pub coverage: CoverageCounts,
    /// Computed by [`load_catalogue`]; not stored in the JSON file.
    #[serde(default)]
    pub totals: CatalogueTotals,
}

/// Parse the embedded JSON and compute coverage counts for every family and in total.
pub fn load_catalogue(json: &str) -> Result<DetectionCatalogue, String> {
    let mut doc: DetectionCatalogue = serde_json::from_str(json)
        .map_err(|e| format!("invalid detection catalogue JSON: {}", e))?;
    let mut totals = CatalogueTotals {
        families: doc.families.len(),
        ..CatalogueTotals::default()
    };
    let mut mapped: HashSet<String> = HashSet::new();
    for family in &mut doc.families {
        let mut counts = CoverageCounts::default();
        for item in &family.items {
            counts.add(item.status);
            for rule_id in &item.rule_ids {
                if !mapped.contains(rule_id) {
                    mapped.insert(rule_id.clone());
                }
            }
        }
        totals.items += counts.total;
        totals.active += counts.active;
        totals.partial += counts.partial;
        totals.not_implemented += counts.not_implemented;
        family.coverage = counts;
    }
    doc.coverage = CoverageCounts {
        total: totals.items,
        active: totals.active,
        partial: totals.partial,
        not_implemented: totals.not_implemented,
    };
    totals.mapped_rules = mapped.len();
    doc.totals = totals;
    Ok(doc)
}

static EMBEDDED: OnceLock<DetectionCatalogue> = OnceLock::new();

/// The validated, embedded catalogue (parsed once).
pub fn catalogue() -> &'static DetectionCatalogue {
    EMBEDDED.get_or_init(|| {
        load_catalogue(CATALOGUE_JSON).expect("embedded detection catalogue JSON must be valid")
    })
}

/// Expected item counts per family in the research catalogue.
pub const EXPECTED_FAMILY_COUNTS: &[(&str, usize)] = &[
    ("F01", 70),
    ("F02", 50),
    ("F03", 50),
    ("F04", 40),
    ("F05", 40),
    ("F06", 65),
    ("F07", 45),
    ("F08", 35),
    ("F09", 30),
    ("F10", 30),
    ("F11", 40),
    ("F12", 30),
    ("F13", 55),
    ("F14", 30),
    ("F15", 20),
    ("F16", 30),
    ("F17", 20),
    ("F18", 20),
    ("F19", 25),
    ("F20", 35),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ruleset::BUILTIN_RULES;
    use std::collections::BTreeSet;

    #[test]
    fn embedded_catalogue_has_twenty_families_and_760_items() {
        let doc = catalogue();
        assert_eq!(doc.schema, CATALOGUE_SCHEMA);
        assert_eq!(doc.families.len(), 20);
        assert_eq!(doc.totals.families, 20);
        assert_eq!(doc.totals.items, 760);
        assert_eq!(doc.coverage.total, 760);
        assert_eq!(
            doc.coverage.active + doc.coverage.partial + doc.coverage.not_implemented,
            760
        );
        assert_eq!(EXPECTED_FAMILY_COUNTS.len(), 20);
        for (idx, family) in doc.families.iter().enumerate() {
            let (expected_id, expected_count) = EXPECTED_FAMILY_COUNTS[idx];
            assert_eq!(family.id, expected_id);
            assert_eq!(family.number as usize, idx + 1);
            assert_eq!(
                family.items.len(),
                expected_count,
                "{} item count",
                family.id
            );
            assert_eq!(family.coverage.total, expected_count);
        }
    }

    #[test]
    fn catalogue_ids_are_unique_and_sequential() {
        let doc = catalogue();
        let mut all = HashSet::new();
        for family in &doc.families {
            let number = family
                .id
                .strip_prefix('F')
                .and_then(|s| s.parse::<u32>().ok())
                .expect("family id must be Fnn");
            for (idx, item) in family.items.iter().enumerate() {
                let expected = format!("F{:02}-{:02}", number, idx + 1);
                assert_eq!(item.id, expected, "unexpected item id");
                assert!(all.insert(item.id.clone()), "duplicate item id {}", item.id);
                assert!(!item.title.trim().is_empty(), "{} has no title", item.id);
                assert!(!item.note.trim().is_empty(), "{} has no note", item.id);
                assert!(
                    !item.data_sources.is_empty(),
                    "{} has no data sources",
                    item.id
                );
                assert!(
                    item.data_sources.iter().all(|d| !d.trim().is_empty()),
                    "{} has an empty data source",
                    item.id
                );
            }
        }
        assert_eq!(all.len(), 760);
    }

    #[test]
    fn mapped_rules_exist_and_gaps_have_no_rules() {
        let doc = catalogue();
        let known: BTreeSet<&str> = BUILTIN_RULES.iter().map(|r| r.id).collect();
        let mut mapped: BTreeSet<&str> = BTreeSet::new();
        for family in &doc.families {
            for item in &family.items {
                match item.status {
                    CoverageStatus::NotImplemented => {
                        assert!(
                            item.rule_ids.is_empty(),
                            "{} is not implemented but maps rules",
                            item.id
                        );
                    }
                    CoverageStatus::Active | CoverageStatus::Partial => {
                        assert!(
                            !item.rule_ids.is_empty(),
                            "{} is covered but maps no rule",
                            item.id
                        );
                    }
                }
                let mut seen = HashSet::new();
                for rule_id in &item.rule_ids {
                    assert!(
                        known.contains(rule_id.as_str()),
                        "{} maps unknown rule id '{}'",
                        item.id,
                        rule_id
                    );
                    assert!(seen.insert(rule_id), "{} repeats rule {}", item.id, rule_id);
                    mapped.insert(rule_id.as_str());
                }
            }
        }
        assert_eq!(
            doc.totals.mapped_rules,
            mapped.len(),
            "mapped rule count mismatch"
        );
        for rule in BUILTIN_RULES {
            assert!(
                mapped.contains(rule.id),
                "built-in rule {} is not mapped to any catalogue item",
                rule.id
            );
        }
    }

    #[test]
    fn family_metadata_and_status_definitions_are_complete() {
        let doc = catalogue();
        let statuses: BTreeSet<&str> = doc
            .status_definitions
            .iter()
            .map(|s| match s.status {
                CoverageStatus::Active => "active",
                CoverageStatus::Partial => "partial",
                CoverageStatus::NotImplemented => "not_implemented",
            })
            .collect();
        assert_eq!(statuses.len(), 3);
        for family in &doc.families {
            assert!(!family.title.trim().is_empty());
            assert!(!family.description.trim().is_empty());
            assert!(
                !family.sources.is_empty(),
                "{} has no research sources",
                family.id
            );
            for source in &family.sources {
                assert!(!source.title.trim().is_empty());
                assert!(
                    source.url.starts_with("https://"),
                    "{} has a non-HTTPS source",
                    family.id
                );
            }
        }
        // Research citations should be real sources, not the 404 pages checked during research.
        for family in &doc.families {
            for source in &family.sources {
                assert!(
                    !source.url.contains("process-mitigation-policies")
                        && !source.url.contains("seccrypto/authenticode")
                        && !source.url.contains("measured-boot-and-tpm"),
                    "{} cites a known-missing URL {}",
                    family.id,
                    source.url
                );
            }
        }
    }

    #[test]
    fn serialised_shape_matches_frontend_contract() {
        let value = serde_json::to_value(catalogue()).unwrap();
        assert_eq!(value["schema"], CATALOGUE_SCHEMA);
        assert_eq!(value["totals"]["families"], 20);
        assert_eq!(value["totals"]["items"], 760);
        assert_eq!(value["totals"]["mappedRules"], 111);
        assert_eq!(value["totals"]["notImplemented"], 484);
        assert_eq!(value["coverage"]["active"], 69);
        assert_eq!(value["coverage"]["partial"], 207);
        assert_eq!(value["statusDefinitions"][0]["status"], "active");

        let family = &value["families"][0];
        assert_eq!(family["id"], "F01");
        assert_eq!(family["coverage"]["total"], 70);
        let item = &family["items"][0];
        assert!(item["ruleIds"].is_array());
        assert!(item["dataSources"].is_array());
        assert!(item["note"].is_string());

        let statuses: BTreeSet<&str> = value["families"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|f| f["items"].as_array().unwrap())
            .map(|i| i["status"].as_str().unwrap())
            .collect();
        assert_eq!(
            statuses,
            ["active", "not_implemented", "partial"]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn totals_match_family_sums() {
        let doc = catalogue();
        let sum_active: usize = doc.families.iter().map(|f| f.coverage.active).sum();
        let sum_partial: usize = doc.families.iter().map(|f| f.coverage.partial).sum();
        let sum_gap: usize = doc
            .families
            .iter()
            .map(|f| f.coverage.not_implemented)
            .sum();
        assert_eq!(doc.totals.active, sum_active);
        assert_eq!(doc.totals.partial, sum_partial);
        assert_eq!(doc.totals.not_implemented, sum_gap);
        assert_eq!(doc.coverage.covered(), sum_active + sum_partial);
        assert_eq!(doc.totals.covered(), doc.totals.active + doc.totals.partial);
        assert!(doc.totals.mapped_rules <= BUILTIN_RULES.len());
    }
}
